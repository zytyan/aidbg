"""Compare the same server build with and without a reachable, test-only scan.
Only the temporary copy has an additional command-line entry point.
"""
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
from benchmark import here, root, work, prepare, library

entry = '''
fn run_scan() -> aro_pipeline::Result<()> {
    use aro_pipeline::{Compiler, Fixture, Types};
    let path = std::path::PathBuf::from(std::env::args_os().nth(2).unwrap());
    let fixture = Fixture::start(&path)?;
    let mut compiler = Compiler::new(Types::from_fixture(&path)?);
    let source = std::fs::read_to_string(std::env::args_os().nth(3).unwrap())?;
    let (prog, _) = compiler.compile(&source, false)?;
    let mut buf = vec![0; fixture.target.size];
    let (sum, counts) = prog.execute(&fixture.target, &mut buf, true)?;
    assert_eq!(sum, fixture.expected);
    println!("sum={sum} {counts:?}");
    Ok(())
}

fn main() -> Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--test-aro")) {
        run_scan().unwrap();
        return Ok(());
    }
'''


def build(directory, arch, baseline):
    target = arch + "-unknown-linux-musl"
    command = ["cargo", "build", "--offline", "--release", "--target", target,
               "-p", "aidbg-server", "--bin", "aidbg-server"]
    if baseline:
        command.append("--locked")
    subprocess.run(command, cwd=directory, check=True, env=dict(
        os.environ, CARGO_TARGET_DIR=str(directory / "target"), ARO_LIB_DIR=str(work / arch)))
    return directory / "target" / target / "release/aidbg-server"


def with_pipeline(directory, arch, before):
    server = directory / "crates/aidbg-server"
    manifest = server / "Cargo.toml"
    with manifest.open("a") as f:
        f.write(f'\n[dependencies.aro-pipeline]\npath = "{here / "pipeline"}"\n')
    program = server / "src/bin/aidbg-server.rs"
    text = program.read_text()
    sig = "fn main() -> Result<()> {"
    assert text.count(sig) == 1
    program.write_text(text.replace(sig, entry))
    exe = build(directory, arch, False)
    after = exe.stat().st_size
    print(f"{arch} baseline={before} linked={after} delta={after-before} bytes", flush=True)
    shutil.copy2(exe, work / f"{arch}/server-with-scan")


if __name__ == "__main__":
    baseline = Path(os.environ.get("AIDBG_MVP_SOURCE", root)).resolve()
    if (baseline / "crates/aidbg-c").exists():
        raise SystemExit("Set AIDBG_MVP_SOURCE to the server tree from before evalC. "
                         "The current server already links the C frontend and optimizer.")
    arch = platform.machine()
    prepare()
    library(arch)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        directory = Path(tmp)
        for name in ["crates", "docs", "vendor", "build", ".cargo"]:
            shutil.copytree(baseline / name, directory / name)
        for name in ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"]:
            shutil.copy2(baseline / name, directory)
        before = build(directory, arch, True).stat().st_size
        with_pipeline(directory, arch, before)
