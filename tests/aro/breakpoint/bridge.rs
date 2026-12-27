// Compiled only in the test copy of aidbg-server. One TS module at a time.
// This read-only experiment targets exactly the Port fixture and a 64-bit ABI.
use super::*;
use aro_pipeline::{Compiler, Program, Types};

#[derive(Default)]
pub(super) struct Bench {
    programs: BTreeMap<String,Program>,
    generation: (u64,u64,u64),
    compile: Vec<[u64;4]>,
    prepare_ns: u64,
    checks: u32,
    vm: Vec<(u64,usize)>,
}

impl Bench {
    pub(super) fn prepare(&mut self, src:&str, keys:Option<&[String]>) -> Result<()> {
        if std::thread::current().name()!=Some("aidbg-check") {return Err(error("compiler thread"));}
        if !self.programs.contains_key(src) {
            let start=Instant::now();
            let elf=std::env::var("AIDBG_MVP_ELF")?;
            let mut compiler=Compiler::new(Types::from_fixture(Path::new(&elf))?);
            let body=src.trim().strip_prefix("#include <aidbg.h>").ok_or("include <aidbg.h>")?;
            // Only this virtual header. Never pass a user file path to the preprocessor.
            if body.contains('#') || !body.contains("int main(void)") {
                return Err(error("expected a single int main(void)"));
            }
            let unit=format!("typedef unsigned long uintptr_t; uintptr_t aidbg_arg(const char *);\n{body}");
            let (mut p,ns)=compiler.compile(&unit, std::env::var_os("ARO_DUMP").is_some())?;
            if p.words!=0 || !p.objects.is_empty() || p.extent!=0 {
                return Err(error("only the read-only input probe is supported"));
            }
            // The two fixture access plans read one Port or all 343 Ports.
            // Never infer the available range from an arbitrary live pointer.
            if p.inputs.iter().any(|(name,_)| name=="packet") {
                p.extent=if p.inputs.iter().any(|(name,_)|name=="count") {343*16} else {16};
            }
            self.programs.insert(src.into(),p);
            self.compile.push(ns);
            self.prepare_ns+=start.elapsed().as_nanos() as u64;
        }
        if let Some(keys)=keys {
            let inputs=&self.programs[src].inputs;
            for (k,_) in inputs {
                if !keys.contains(k) {return Err(error(format!("C_ARG_MISSING {k}")));}
            }
            if keys.len()!=inputs.len() {return Err(error("C_ARG_UNKNOWN"));}
        }
        Ok(())
    }

    pub(super) fn publish(mut self,s:&mut State) {
        self.generation=(s.generation,s.lookup_generation,s.type_revision);
        self.checks=self.compile.len() as u32;
        self.vm.reserve(256);
        s.bench=self;
    }
}

pub(super) type Args=(Option<i32>,String,BTreeMap<String,u64>);

pub(super) fn sample(s:&mut State, context:u64,(tid,src,args):Args)->Result<i32> {
    let start=Instant::now();
    if context!=0 {s.check_context(context,tid)?;}
    else if s.in_pause() {return Err(error("missing pause context"));}
    let b=&mut s.bench;
    if b.generation!=(s.generation,s.lookup_generation,s.type_revision) {return Err(error("C_PROGRAM_STALE"));}
    let program=b.programs.get(&src).ok_or("C_NOT_PRECOMPILED")?;
    let inputs=program.inputs.iter().map(|(k,_)|args.get(k).copied()
        .ok_or_else(||error(format!("C_ARG_MISSING {k}")))).collect::<Result<Vec<_>>>()?;
    if args.len()!=inputs.len() {return Err(error("C_ARG_UNKNOWN"));}
    let base=args.get("packet").copied().unwrap_or(0);
    let mut memory=if program.extent!=0 {
        if base==0 || args.get("count").is_some_and(|&n|n!=343) {return Err(error("bad Port array"));}
        let bytes=s.target.as_ref().ok_or_else(no_target)?.read(base,program.extent)?;
        s.execution.read(bytes.len() as u64);
        bytes
    } else {Vec::new()};
    let result=program.sample(base,&mut memory,&inputs)?;
    b.vm.push((start.elapsed().as_nanos() as u64,memory.len()));
    Ok(result)
}

pub(super) fn arm(s:&mut State)->Result<()> {
    s.require_outside_pause()?;
    aidbg_engine::trace::take_samples();
    let path=std::env::var("AIDBG_MVP_GO")?;
    std::fs::write(path,b"1")?;
    Ok(())
}

pub(super) fn stats(s:&mut State)->Result<String> {
    s.require_outside_pause()?;
    let b=&s.bench;
    Ok(serde_json::json!({"stop":aidbg_engine::trace::take_samples(),
        "prepare":b.prepare_ns,"compiled":b.compile,"before":b.checks,"vm":b.vm}).to_string())
}
