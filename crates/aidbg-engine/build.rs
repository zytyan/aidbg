fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    if std::env::var("CARGO_CFG_TARGET_OS")?.as_str() == "linux" {
        let taskstats = "src/script/session/taskstats.c";
        println!("cargo:rerun-if-changed={taskstats}");
        cc::Build::new().file(taskstats).compile("aidbg_taskstats");
    }
    Ok(())
}
