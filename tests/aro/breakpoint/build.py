"""Build an isolated aidbg with the callback experiment. No production source changes."""
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
from benchmark import root, work, prepare, library

out = root / "target/aro-breakpoint"
workspace = out / "workspace"
baseline = Path(os.environ.get("AIDBG_MVP_SOURCE", root)).resolve()


def overlay():
    workspace.mkdir(parents=True, exist_ok=True)
    for d in ["crates", "docs", "vendor", "build", ".cargo"]:
        shutil.copytree(baseline / d, workspace / d, dirs_exist_ok=True)
    for p in ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"]:
        shutil.copy2(baseline / p, workspace / p)
    server = workspace / "crates/aidbg-server"
    with (server / "Cargo.toml").open("a") as f:
        f.write(f'\n[dependencies.aro-pipeline]\npath = "{here.parent / "pipeline"}"\n')
    session = server / "src/script/session"
    oxc = workspace / "crates/aidbg-oxc/src"

    def edit(path, *replacements):
        source = path.read_text()
        for before, after in replacements:
            assert source.count(before) == 1, (path, before)
            source = source.replace(before, after)
        path.write_text(source)

    # Keep the same checker, callback control grants, VM loop and MCP workflow.
    # Only this copy understands evalC and the two fixture coordination hooks.
    with (workspace / "docs/debugger.d.ts").open("a") as f:
        f.write("""
export interface Thread { evalC(src:string, args?:object): Promise<number>; }
export interface Debugger {
    evalC(src:string, args?:object): Promise<number>;
    benchArm():void;
    benchStats():string;
}
""")
    edit(oxc / "compiler.rs",
         ("pub struct Report {", "pub struct Report {\n    pub eval_c:Vec<(Span,String,Option<Vec<String>>)>,"),
         ("pub fn session_compile(\n        &mut self,", "pub fn session_compile(\n        &mut self, mut prepare:impl FnMut(&str,Option<&[String]>)->Result<()>,"),
         ("        result.diagnostics.sort_by_key", """
        if result.diagnostics.is_empty() {
            for (span,source,keys) in std::mem::take(&mut result.eval_c) {
                if let Err(e)=prepare(&source,keys.as_deref()) {
                    result.error(src,span,"C_CHECK",e.to_string());
                }
            }
        }
        result.diagnostics.sort_by_key"""))
    edit(oxc / "check/expressions.rs",
         ('        let eval=matches!(key,"eval"', (here/"collect.rs").read_text()+'        let eval=matches!(key,"eval"'))
    shutil.copy2(here/"bridge.rs",session/"bench.rs")
    edit(session.with_suffix(".rs"), ("mod check;", "mod check;\nmod bench;"),
         ("struct State {", "struct State {\n    bench:bench::Bench,"))
    edit(session/"check.rs",
         ("pub(super) struct Submission {","pub(super) struct Submission {\n    pub bench:super::bench::Bench,"),
         ("compiler.session_compile(&script.src", "compiler.session_compile(|src,keys|script.bench.prepare(src,keys),&script.src"))
    edit(session/"worker.rs",
         ("State {\n        calling,", "State {\n        bench:Default::default(),calling,"),
         ("checker.submit(check::Submission {", "checker.submit(check::Submission {bench:Default::default(),"),
         ("let check::Submission {id, src", "let check::Submission {bench,id, src"),
         ("current.publish_types(namespace);", "current.publish_types(namespace);\n                            bench.publish(&mut current);"))
    edit(session/"host.rs",
         ('    async_context::install(&api,ctx)?;', '''    async_context::install(&api,ctx)?;
    bind_scoped(&api,state,"benchEval",bench::sample)?;
    bind0(&api,state,"benchArm",bench::arm)?;
    bind0(&api,state,"benchStats",bench::stats)?;'''))
    edit(session/"runtime/dbg.js",
         ("const threadMethods = {", (here/"bind.js").read_text()+"""
const threadMethods = {
    async evalC(src,args) {
        if (this.callback) this.checkBinding(); else this.check();
        return benchEval(this.tid,src,args);
    },"""),
         ("        get arch() {", """        async evalC(src,args) { return benchEval(undefined,src,args); },
        benchArm() { host.benchArm(); },
        benchStats() { return host.benchStats(); },
        get arch() {"""))
    edit(workspace / "crates/aidbg-engine/src/trace.rs",
         ("impl Stop {\n    fn audit(", (here/"timing.rs").read_text()+"\nimpl Stop {\n    fn audit("),
         ("state:&'static str) {\n        crate::audit::record", "state:&'static str) {\n        observe(self,tid,state);\n        crate::audit::record"))


if __name__ == "__main__":
    if (baseline / "crates/aidbg-c").exists():
        raise SystemExit("This historical overlay needs AIDBG_MVP_SOURCE pointing to a pre-evalC tree. "
                         "Use tests/extended_c_bench.py to measure the production server.")
    arch = sys.argv[1] if len(sys.argv) > 1 else platform.machine()
    if arch != platform.machine():
        out = out / arch
        workspace = out / "workspace"
    prepare()
    library(arch)
    overlay()
    subprocess.run(["cargo", "build", "--offline", "--release", "--target", arch+"-unknown-linux-musl",
                    "--bin", "aidbg-server", "--bin", "aidbg"], cwd=workspace, check=True, env=dict(
        os.environ, CARGO_TARGET_DIR=str(out/"cargo"), ARO_LIB_DIR=str(work/arch),
        CARGO_PROFILE_RELEASE_LTO="false", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16"))
