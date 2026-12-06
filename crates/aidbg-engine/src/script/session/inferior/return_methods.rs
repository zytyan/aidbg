//! Compare against a redirected return only in a throwaway, generated leaf.
//! This is deliberately not an API for running arbitrary callees.
use super::*;
use crate::rpc::RunProcessRequest;
use std::process::Command;

#[cfg(target_arch = "x86_64")]
const CALL: (&str, u64, &str) = ("call", 5, "mov (%rsp),%rax");
#[cfg(target_arch = "aarch64")]
const CALL: (&str, u64, &str) = ("bl", 4, "mov x0,x30");

fn set_pc(r: &mut libc::user_regs_struct, pc: u64) {
    #[cfg(target_arch = "x86_64")]
    {
        r.rip = pc;
    }
    #[cfg(target_arch = "aarch64")]
    {
        r.pc = pc;
    }
}

#[test]
#[ignore = "ptrace microbenchmark; needs native cc and an idle host"]
fn compare_return_methods() -> Result<()> {
    println!(
        "revision {} debug_assertions={}",
        option_env!("AIDBG_BUILD_REVISION").unwrap_or("unknown"),
        cfg!(debug_assertions)
    );
    println!(
        "host {}",
        String::from_utf8(Command::new("uname").arg("-nsrm").output()?.stdout)?.trim()
    );
    if let Ok(model) = std::fs::read_to_string("/proc/device-tree/model") {
        println!("model {}", model.trim_end_matches('\0'));
    } else if let Some(line) = std::fs::read_to_string("/proc/cpuinfo")?
        .lines()
        .find(|s| s.starts_with("model name"))
    {
        println!("{line}");
    }
    let dir = tempfile::tempdir()?;
    let fixture = dir.path().join("leaf");
    let src = dir.path().join("leaf.S");
    // The final callee reports its return address, as __builtin_return_address(0) does.
    let sizes = [0, 4, 16, 64, 256, 1024, 0];
    let mut code = ".text\n.global _start\n_start:\n".to_owned();
    for i in 0..sizes.len() {
        code.push_str(&format!("{} leaf{i}\n", CALL.0));
    }
    code.push_str("nop\n");
    for (i, n) in sizes.iter().enumerate() {
        code.push_str(&format!(
            "leaf{i}:\n.rept {n}\nnop\n.endr\n{}\nret\n",
            if i == sizes.len() - 1 { CALL.2 } else { "" }
        ));
    }
    std::fs::write(&src, code)?;
    assert!(
        Command::new("cc")
            .args(["-nostdlib", "-static", "-no-pie", "-Wl,-s,--build-id=none"])
            .arg(&src)
            .arg("-o")
            .arg(&fixture)
            .status()?
            .success()
    );
    let mut live = Live::launch(RunProcessRequest {
        path: fixture.to_str().unwrap().into(),
        ..Default::default()
    })?;
    let tid = live.pid;
    let pid = Pid::from_raw(tid);
    live.prepare_scratch(None)?;
    let pad = live.scratch.unwrap().code + RETURN_OFFSET;
    // Amortize this trap as if a permanent return slot were reserved.
    live.trace.patch(pad)?;
    let (start, sp) = regs::pc_sp(tid)?;
    let initial = ptrace::getregs(pid)?;
    println!(
        "fixture_sha256 {}",
        String::from_utf8(Command::new("sha256sum").arg(&fixture).output()?.stdout)?
            .split_whitespace()
            .next()
            .unwrap()
    );
    for round in 0..21 {
        for index in 0..sizes.len() {
            let i = (index + round) % sizes.len();
            let n = sizes[i];
            let pc = start + i as u64 * CALL.1;
            let dest = pc + CALL.1;
            let observe = i == sizes.len() - 1;
            for offset in 0..3 {
                let method = ["step", "scratch", "software"][(round + offset) % 3];
                let mut r = initial;
                set_pc(&mut r, pc);
                ptrace::setregs(pid, r)?;
                live.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Step);
                let begin = Instant::now();
                let deadline = begin + std::time::Duration::from_secs(5);
                if method == "step" {
                    loop {
                        assert!(matches!(
                            live.trace.step_one(tid, deadline)?,
                            Some(Stop::Step)
                        ));
                        if regs::pc_sp(tid)? == (dest, sp) {
                            break;
                        }
                    }
                } else {
                    let redirected = method == "scratch";
                    let target = if redirected { pad } else { dest };
                    if redirected {
                        assert!(matches!(
                            live.trace.step_one(tid, deadline)?,
                            Some(Stop::Step)
                        ));
                        #[cfg(target_arch = "x86_64")]
                        {
                            assert_eq!(live.trace.read_word(sp - 8, 8)?, dest);
                            live.trace.write_memory(sp - 8, &pad.to_le_bytes())?;
                        }
                        #[cfg(target_arch = "aarch64")]
                        {
                            let mut r = ptrace::getregs(pid)?;
                            assert_eq!(r.regs[30], dest);
                            r.regs[30] = pad;
                            ptrace::setregs(pid, r)?;
                        }
                    } else {
                        assert!(live.trace.patch_return(target)?);
                    }
                    live.trace.continue_until_stop(tid, deadline)?;
                    assert!(
                        matches!(live.trace.threads[&tid].stop, Some(Stop::Software { address }) if address == target)
                    );
                    let mut r = ptrace::getregs(pid)?;
                    set_pc(&mut r, dest);
                    if redirected {
                        #[cfg(target_arch = "x86_64")]
                        live.trace.write_memory(sp - 8, &dest.to_le_bytes())?;
                        #[cfg(target_arch = "aarch64")]
                        {
                            r.regs[30] = dest;
                        }
                    } else {
                        live.trace.remove_return_trap(dest, deadline)?;
                    }
                    ptrace::setregs(pid, r)?;
                    live.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Step);
                }
                assert_eq!(regs::pc_sp(tid)?, (dest, sp));
                let elapsed = begin.elapsed().as_nanos();
                if observe {
                    assert_eq!(
                        return_word(&ptrace::getregs(pid)?),
                        if method == "scratch" { pad } else { dest }
                    );
                } else if round > 0 {
                    println!("return_ns {n} {round} {method} {elapsed}");
                }
            }
        }
    }
    println!("observed return address: step=original scratch=changed software=original");
    live.trace.unpatch(pad)?;
    live.kill_and_detach(libc::SIGKILL)?;
    Ok(())
}
