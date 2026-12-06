use crate::{Result, error};
use rquickjs::{Ctx, qjs};
use serde_json::Value;
use std::{cell::Cell, fs, path::Path};

pub(super) const DEFAULT_LIMIT: usize = 96 * 1024 * 1024;
const MIN_LIMIT: usize = 8 * 1024 * 1024;
const MAX_LIMIT: usize = 1024 * 1024 * 1024;

pub(super) struct Heap(Cell<usize>);

// The quota contains no JavaScript values or context references.
unsafe impl<'js> rquickjs::JsLifetime<'js> for Heap {
    type Changed<'to> = Heap;
}

impl Default for Heap {
    fn default() -> Self {
        Self(Cell::new(DEFAULT_LIMIT))
    }
}

impl Heap {
    pub(super) fn info(&self, ctx: &Ctx<'_>, limit: Option<usize>) -> Result<HeapInfo> {
        // This callback runs on the owning session thread, with the runtime locked
        // by Context::with. Use its raw API so we do not lock the runtime again.
        let runtime = unsafe { qjs::JS_GetRuntime(ctx.as_raw().as_ptr()) };
        let mut usage = std::mem::MaybeUninit::uninit();
        let used = unsafe {
            qjs::JS_ComputeMemoryUsage(runtime, usage.as_mut_ptr());
            usage.assume_init().malloc_size.max(0) as usize
        };
        let (total, available) = server_memory();
        let current = self.0.get();
        let max = available.map_or(current, |available| {
            used.saturating_add(available / 2).clamp(current, MAX_LIMIT)
        });
        let min = MIN_LIMIT.max(used);
        let limit = match limit {
            Some(limit) => {
                if !(min..=max).contains(&limit) {
                    return Err(error(format!(
                        "script heap limit must be in {min}..={max} bytes"
                    )));
                }
                unsafe { qjs::JS_SetMemoryLimit(runtime, limit as _) };
                self.0.set(limit);
                limit
            }
            None => current,
        };
        let count = |v: usize| -> Result<aidbg_model::JsInt> { Ok(i64::try_from(v)?.try_into()?) };
        Ok(HeapInfo {
            used_bytes: count(used)?,
            limit_bytes: count(limit)?,
            max_limit_bytes: count(max)?,
            additional_bytes: count(max - limit)?,
            server_total_bytes: total.map(count).transpose()?,
            server_available_bytes: available.map(count).transpose()?,
        })
    }
}

pub(super) fn failure(ctx: &Ctx<'_>, message: &str) -> Option<Value> {
    if !message.to_ascii_lowercase().contains("out of memory") {
        return None;
    }
    let mut info = serde_json::to_value(ctx.userdata::<Heap>()?.info(ctx, None).ok()?).ok()?;
    info["code"] = serde_json::Value::from("SCRIPT_OUT_OF_MEMORY");
    Some(info)
}

fn server_memory() -> (Option<usize>, Option<usize>) {
    let mut total = None;
    let mut available = None;
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let bytes = || {
                value
                    .split_whitespace()
                    .next()?
                    .parse::<usize>()
                    .ok()?
                    .checked_mul(1024)
            };
            match name {
                "MemTotal" => total = bytes(),
                "MemAvailable" => available = bytes(),
                _ => {}
            }
        }
    }
    if let Ok(groups) = fs::read_to_string("/proc/self/cgroup")
        && let Some(group) = groups.lines().find_map(|line| line.strip_prefix("0::/"))
        && let root = Path::new("/sys/fs/cgroup")
        && root.join("cgroup.controllers").is_file()
    {
        let path = root.join(group);
        let read = |path: &Path, name| {
            fs::read_to_string(path.join(name))
                .ok()?
                .trim()
                .parse::<usize>()
                .ok()
        };
        for path in path.ancestors().take_while(|path| path.starts_with(root)) {
            if let Some(limit) = read(path, "memory.max")
                && let Some(used) = read(path, "memory.current")
            {
                total = Some(total.map_or(limit, |total| total.min(limit)));
                let remaining = limit.saturating_sub(used);
                available = Some(available.map_or(remaining, |available| available.min(remaining)));
            }
        }
    }
    (total, available)
}

#[derive(serde::Serialize)]
pub(super) struct HeapInfo {
    used_bytes: aidbg_model::JsInt,
    limit_bytes: aidbg_model::JsInt,
    max_limit_bytes: aidbg_model::JsInt,
    additional_bytes: aidbg_model::JsInt,
    #[serde(serialize_with = "aidbg_model::nullable")]
    server_total_bytes: Option<aidbg_model::JsInt>,
    #[serde(serialize_with = "aidbg_model::nullable")]
    server_available_bytes: Option<aidbg_model::JsInt>,
}
