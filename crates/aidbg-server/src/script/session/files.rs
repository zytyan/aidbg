use rquickjs::{
    Ctx, Exception, Function, IntoJs, JsLifetime, Object, Promise, Runtime, TypedArray, Value,
    function::Opt,
    loader::{BuiltinLoader, BuiltinResolver, ImportAttributes, ModuleLoader, Resolver},
    module::{Declarations, Exports, ModuleDef},
};
use std::{
    cell::RefCell,
    fs, io,
    path::Path,
    sync::{
        OnceLock,
        mpsc::{self, Receiver, TryRecvError},
    },
};

const NATIVE: &str = "aidbg:files";
const MODULES: [(&str, &str); 3] = [
    ("node:fs", include_str!("fs.js")),
    ("node:fs/promises", include_str!("fs_promises.js")),
    ("node:path", include_str!("path.js")),
];

pub(super) fn install(runtime: &Runtime) {
    let mut resolver = BuiltinResolver::default().with_module(NATIVE);
    let mut scripts = BuiltinLoader::default();
    for (name, source) in MODULES
        .into_iter()
        .chain(super::runtime::MODULES.iter().copied())
    {
        resolver.add_module(name);
        scripts.add_module(name, source);
    }
    runtime.set_loader(
        SessionResolver(resolver),
        (ModuleLoader::default().with_module(NATIVE, Files), scripts),
    );
}

struct SessionResolver(BuiltinResolver);

impl Resolver for SessionResolver {
    fn resolve<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        base: &str,
        name: &str,
        attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<String> {
        if name == NATIVE && !MODULES.iter().any(|(module, _)| *module == base) {
            return Err(rquickjs::Error::new_resolving(base, name));
        }
        let resolved = self.0.resolve(ctx, base, name, attributes)?;
        if resolved.starts_with("aidbg:runtime/")
            && !super::runtime::MODULES.iter().any(|(m, _)| *m == base)
        {
            return Err(rquickjs::Error::new_resolving(base, name));
        }
        Ok(resolved)
    }
}

struct Files;

pub(super) enum Output {
    Frames(Vec<aidbg_model::Frame>),
    Locals(Vec<aidbg_model::Variable>),
    GlobalVar(Box<super::target::api::GlobalVariable>),
    LocalVar(Box<super::target::api::LocalVariable>),
    TypeGraph(Box<super::target::api::Graph>),
    DwarfPage(super::target::api::Types),
    Attachment(u64,Box<aidbg_engine::script::session::dwarf::AttachedDwarf>),
    VariableType(super::target::api::VariableType),
    Lookup(super::target::api::LookupReply),
    Snapshot(Box<super::target::api::Snapshot>),
    Bytes(Vec<u8>),
    Text(String),
    Entries(Vec<String>),
    Stat(fs::Metadata),
    Exists(bool),
    Unit,
}

impl<'js> IntoJs<'js> for Output {
    fn into_js(self, ctx: &Ctx<'js>) -> rquickjs::Result<Value<'js>> {
        match self {
            Self::Bytes(bytes) => TypedArray::<u8>::new(ctx.clone(), bytes)?.into_js(ctx),
            Self::Locals(v) => super::serde_qjs::Js(v).into_js(ctx),
            Self::Frames(v) => super::serde_qjs::Js(v).into_js(ctx),
            Self::GlobalVar(v) => super::serde_qjs::Js(*v).into_js(ctx),
            Self::LocalVar(v) => super::serde_qjs::Js(*v).into_js(ctx),
            Self::TypeGraph(v) => super::serde_qjs::Js(*v).into_js(ctx),
            Self::DwarfPage(v) => super::serde_qjs::Js(v).into_js(ctx),
            Self::Attachment(..) => unreachable!("attachments are installed before resolving JS promises"),
            Self::VariableType(v) => super::serde_qjs::Js(v).into_js(ctx),
            Self::Lookup(v) => super::serde_qjs::Js(v).into_js(ctx),
            Self::Snapshot(v) => super::serde_qjs::Js(v).into_js(ctx),
            Self::Text(text) => text.into_js(ctx),
            Self::Entries(entries) => entries.into_js(ctx),
            Self::Exists(exists) => exists.into_js(ctx),
            Self::Unit => ().into_js(ctx),
            Self::Stat(metadata) => {
                let result = Object::new(ctx.clone())?;
                result.set("size", metadata.len() as f64)?;
                result.set("file", metadata.is_file())?;
                result.set("directory", metadata.is_dir())?;
                result.into_js(ctx)
            }
        }
    }
}

fn operate(op: &str, path: &str, option: Option<i32>) -> io::Result<Output> {
    Ok(match op {
        "read" => {
            let bytes = crate::script_source::read_file(Path::new(path), 16 * 1024 * 1024)?;
            if option == Some(1) {
                Output::Text(String::from_utf8_lossy(&bytes).into_owned())
            } else {
                Output::Bytes(bytes)
            }
        }
        "readdir" => {
            let mut entries = Vec::new();
            let mut bytes = 0;
            for entry in fs::read_dir(path)? {
                let name = entry?.file_name().to_string_lossy().into_owned();
                bytes += name.len();
                if entries.len() >= 65536 || bytes > 4 * 1024 * 1024 {
                    return Err(io::Error::other("directory listing exceeds limit"));
                }
                entries.push(name);
            }
            Output::Entries(entries)
        }
        "stat" => Output::Stat(fs::metadata(path)?),
        "access" => {
            let mode =
                nix::unistd::AccessFlags::from_bits(option.unwrap_or(0)).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid access mode")
                })?;
            nix::unistd::access(Path::new(path), mode).map_err(io::Error::from)?;
            Output::Unit
        }
        "exists" => Output::Exists(Path::new(path).exists()),
        "realpath" => Output::Text(fs::canonicalize(path)?.to_string_lossy().into_owned()),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown filesystem operation",
            ));
        }
    })
}

struct Pending<'js> {
    receiver: Receiver<io::Result<Output>>,
    resolve: Function<'js>,
    reject: Function<'js>,
}

pub(super) struct Jobs<'js> {
    worker: OnceLock<io::Result<mpsc::SyncSender<BackgroundTask>>>,
    pending: RefCell<Vec<Pending<'js>>>,
    wake: std::sync::Arc<crate::wait::Wake>,
}

impl Jobs<'_> {
    pub fn new(wake: std::sync::Arc<crate::wait::Wake>) -> Self {
        Self {
            worker: OnceLock::new(),
            pending: RefCell::default(),
            wake,
        }
    }
}

// The only JavaScript references are the promise callbacks in Pending.
unsafe impl<'js> JsLifetime<'js> for Jobs<'js> {
    type Changed<'to> = Jobs<'to>;
}

pub(super) fn poll(ctx: &Ctx<'_>,state:&RefCell<super::State>) -> rquickjs::Result<()> {
    let jobs = ctx.userdata::<Jobs>().expect("filesystem jobs installed");
    // Release the borrow before calling JS promise functions.
    let mut ready = Vec::new();
    jobs.pending.borrow_mut().retain_mut(|job| {
        let result = match job.receiver.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return true,
            Err(TryRecvError::Disconnected) => Err(io::Error::other("background worker exited")),
        };
        ready.push((result, job.resolve.clone(), job.reject.clone()));
        false
    });
    drop(jobs);
    for (result, resolve, reject) in ready {
        let result=result.and_then(|value| {
            let Output::Attachment(generation,file)=value else{return Ok(value)};
            let mut s=state.borrow_mut();
            if s.lookup_generation!=generation {return Err(io::Error::other("debugger target changed"))}
            s.target_mut().and_then(|t|t.install_dwarf(*file)).map_err(|e|io::Error::other(e.to_string()))?;
            s.debug_info_changed();
            Ok(Output::Unit)
        });
        match result {
            Ok(value) => resolve.call::<_, ()>((value,))?,
            Err(err) => {
                reject.call::<_, ()>((Exception::from_message(ctx.clone(), &err.to_string())?,))?
            }
        }
    }
    Ok(())
}

pub(super) fn submit_snapshot<'js>(
    ctx: &Ctx<'js>,
    task: Box<dyn FnOnce() -> crate::Result<super::target::api::Snapshot> + Send>,
) -> rquickjs::Result<Promise<'js>> {
    submit(ctx, "aidbg-symbols", move || {
        task()
            .map(|v| Output::Snapshot(Box::new(v)))
            .map_err(|e| io::Error::other(e.to_string()))
    })
}

type BackgroundTask = Box<dyn FnOnce() + Send>;

pub(super) fn submit_lookup<'js>(
    ctx: &Ctx<'js>,
    task: impl FnOnce() -> crate::Result<super::target::api::LookupReply> + Send + 'static,
) -> rquickjs::Result<Promise<'js>> {
    submit_lookup_job(ctx, move || task().map(Output::Lookup))
}

#[cfg(test)]
pub(super) fn submit_lookup_text<'js>(
    ctx: &Ctx<'js>,
    task: impl FnOnce() -> crate::Result<String> + Send + 'static,
) -> rquickjs::Result<Promise<'js>> {
    submit_lookup_job(ctx, move || task().map(Output::Text))
}
pub(super) fn submit_lookup_job<'js>(
    ctx: &Ctx<'js>,
    task: impl FnOnce() -> crate::Result<Output> + Send + 'static,
) -> rquickjs::Result<Promise<'js>> {
    let jobs = ctx.userdata::<Jobs>().expect("filesystem jobs installed");
    let sender = jobs
        .worker
        .get_or_init(|| {
            let (sender, receiver) = mpsc::sync_channel::<BackgroundTask>(32);
            std::thread::Builder::new()
                .name("aidbg-lookup".into())
                .spawn(move || {
                    while let Ok(task) = receiver.recv() {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(task));
                    }
                })?;
            Ok(sender)
        })
        .as_ref()
        .map_err(|err| Exception::throw_message(ctx, &err.to_string()))?;
    submit_with(
        ctx,
        move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(task))
                .map_err(|_| io::Error::other("lookup failed"))?
                .map_err(|err| io::Error::other(err.to_string()))
        },
        |task| {
            sender.try_send(task).map_err(|err| match err {
                mpsc::TrySendError::Full(_) => {
                    io::Error::other("too many pending debugger lookups")
                }
                mpsc::TrySendError::Disconnected(_) => {
                    io::Error::other("debugger lookup worker exited")
                }
            })
        },
    )
}

pub(super) fn submit<'js>(
    ctx: &Ctx<'js>,
    name: &'static str,
    work: impl FnOnce() -> io::Result<Output> + Send + 'static,
) -> rquickjs::Result<Promise<'js>> {
    submit_with(ctx, work, |task| {
        std::thread::Builder::new()
            .name(name.into())
            .spawn(task)
            .map(|_| ())
    })
}

// Capture and submission run on the same session thread with no JS job
// between them. Check capacity before borrowing a live stop as well as at
// the ordinary submission boundary for unrelated filesystem work.
pub(super) fn check_capacity(ctx: &Ctx<'_>) -> rquickjs::Result<()> {
    let jobs = ctx.userdata::<Jobs>().expect("filesystem jobs installed");
    if jobs.pending.borrow().len() >= 16 {
        return Err(Exception::throw_range(ctx, "too many pending background operations"));
    }
    Ok(())
}

fn submit_with<'js>(
    ctx: &Ctx<'js>,
    work: impl FnOnce() -> io::Result<Output> + Send + 'static,
    dispatch: impl FnOnce(BackgroundTask) -> io::Result<()>,
) -> rquickjs::Result<Promise<'js>> {
    let jobs = ctx.userdata::<Jobs>().expect("filesystem jobs installed");
    let wake = jobs.wake.clone();
    check_capacity(ctx)?;
    let mut jobs = jobs.pending.borrow_mut();
    let (promise, resolve, reject) = Promise::new(ctx)?;
    let (send, receiver) = mpsc::sync_channel(1);
    dispatch(Box::new(move || {
        let _ = send.send(work());
        wake.notify();
    }))
    .map_err(|err| Exception::throw_message(ctx, &err.to_string()))?;
    jobs.push(Pending {
        receiver,
        resolve,
        reject,
    });
    Ok(promise)
}

impl ModuleDef for Files {
    fn declare<'js>(decl: &Declarations<'js>) -> rquickjs::Result<()> {
        decl.declare("sync")?
            .declare("asyncOperation")?
            .declare("cwd")?;
        Ok(())
    }

    fn evaluate<'js>(ctx: &Ctx<'js>, exports: &Exports<'js>) -> rquickjs::Result<()> {
        exports.export(
            "sync",
            Function::new(
                ctx.clone(),
                |ctx: Ctx<'js>, op: String, path: String, Opt(option): Opt<i32>| {
                    operate(&op, &path, option)
                        .map_err(|err| Exception::throw_message(&ctx, &err.to_string()))
                },
            )?,
        )?;
        exports.export(
            "asyncOperation",
            Function::new(
                ctx.clone(),
                |ctx: Ctx<'js>, op: String, path: String, Opt(option): Opt<i32>| {
                    submit(&ctx, "aidbg-fs", move || operate(&op, &path, option))
                },
            )?,
        )?;
        exports.export(
            "cwd",
            Function::new(ctx.clone(), |ctx: Ctx<'js>| {
                std::env::current_dir()
                    .map(|path| path.to_string_lossy().into_owned())
                    .map_err(|err| Exception::throw_message(&ctx, &err.to_string()))
            })?,
        )?;
        Ok(())
    }
}
