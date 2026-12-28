use super::*;

/// Read the disposition at delivery time. The tracer can observe signals that
/// the process ignores, and a handler can be changed after attach (or reset
/// by the first delivery with SA_RESETHAND). SigBlk is a per-thread mask,
/// not a disposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disposition {
    Caught,
    Ignored,
    Default,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Delivery {
    Forward,
    HoldThread,
    HoldProcess,
}

fn disposition(ignored: Option<&str>, caught: Option<&str>, number: i32) -> Disposition {
    let Some(bit) = (1..=64).contains(&number).then(|| 1u64 << (number - 1)) else {
        return Disposition::Unknown;
    };
    let mask = |value: &str| u64::from_str_radix(value, 16).ok();
    match (ignored.and_then(mask), caught.and_then(mask)) {
        (Some(ignored), _) if ignored & bit != 0 => Disposition::Ignored,
        (_, Some(caught)) if caught & bit != 0 => Disposition::Caught,
        (Some(_), Some(_)) => Disposition::Default,
        _ => Disposition::Unknown,
    }
}

fn policy(number: i32, action: impl FnOnce() -> Disposition) -> Delivery {
    use libc::*;
    match number {
        // Kernel job control (including group-stop and SIGCONT) belongs to
        // the sender. SIGKILL has no interceptable signal-delivery stop.
        SIGKILL | SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU | SIGCONT
        | SIGCHLD | SIGURG | SIGWINCH
        // Do not turn a supervisor's normal shutdown into a watchdog kill.
        | SIGINT | SIGTERM | SIGHUP => Delivery::Forward,
        _ => match action() {
            Disposition::Caught | Disposition::Ignored => Delivery::Forward,
            // All remaining Linux defaults on supported architectures terminate
            // the process, with or without a core file.
            Disposition::Default => Delivery::HoldProcess,
            Disposition::Unknown => Delivery::HoldThread,
        },
    }
}

pub(super) fn delivery_number(stop: Stop) -> Option<i32> {
    match stop {
        Stop::Delivery(signal) => Some(signal as i32),
        Stop::UnnamedDelivery(number) => Some(number),
        _ => None,
    }
}

pub fn parse_signal(name:&str)->Result<i32>{
    let upper=name.trim().to_ascii_uppercase();
    let short=upper.strip_prefix("SIG").unwrap_or(&upper);
    if let Ok(n @ 1..=64)=short.parse::<i32>() {return Ok(n)}
    if let Ok(sig)=format!("SIG{short}").parse::<Signal>(){return Ok(sig as i32)}
    Err(error("Use a Linux signal name or number from 1 to 64, e.g. info signals SIGUSR1"))
}

impl Live {
    /// Report a snapshot, without opening a delivery stop or recording a
    /// decision. Re-evaluate the policy with the actual TID at delivery.
    pub fn signal_info(&self,filter:Option<&str>)->Result<String>{
        use std::fmt::Write;
        let only=filter.map(parse_signal).transpose()?;
        self.verify()?;
        let status=procfs::Status::read(&self.root)?;
        let ignored=status.field("SigIgn");
        let caught=status.field("SigCgt");
        let mut text=String::from("Signal      No  Disposition  aidbg on delivery\n");
        for n in 1..=64 {
            if only.is_some_and(|v|v!=n){continue}
            let name=Signal::try_from(n).map_or_else(|_|format!("SIG{n}"),|s|s.to_string());
            let action=disposition(ignored,caught,n);
            let label=match action{
                Disposition::Caught=>"caught",Disposition::Ignored=>"ignored",
                Disposition::Default=>"default",Disposition::Unknown=>"unknown",
            };
            let mode=match policy(n,||action){
                Delivery::Forward if n==libc::SIGKILL=>"kernel only",
                Delivery::Forward=>"forward",
                Delivery::HoldThread=>"hold thread",
                Delivery::HoldProcess=>"hold process",
            };
            writeln!(text,"{name:<11} {n:>2}  {label:<12} {mode}")?;
        }
        Ok(text)
    }

    pub(super) fn delivery(&self, tid: i32, number: i32) -> Delivery {
        let action=self.default_delivery(tid, number);
        crate::audit::record(||crate::audit::Event::Signal{tid,number,policy:match action {
            Delivery::Forward=>"forward",Delivery::HoldThread=>"hold_thread",Delivery::HoldProcess=>"hold_process"
        }});
        action
    }

    pub(super) fn default_delivery(&self, tid: i32, number: i32) -> Delivery {
        policy(number, || {
            let Ok(status) = procfs::Status::read(&procfs::task_path(&self.root, tid)) else {
                return Disposition::Unknown;
            };
            disposition(status.field("SigIgn"), status.field("SigCgt"), number)
        })
    }

    pub(in crate::script::session) fn unhandled_fault(&self,tid:i32,number:i32)->bool {
        self.default_delivery(tid,number)==Delivery::HoldProcess
    }

    pub fn fatal_pending(&self) -> bool { !self.fatal_stops.is_empty() }

    pub fn stopped_tids(&self) -> BTreeSet<i32> {
        let fatal = self.fatal_pending();
        self.trace.threads.iter().filter_map(|(&tid,t)| {
            (t.stop.is_some() && (fatal || t.control.held() || self.recovering_thread(tid))).then_some(tid)
        }).collect()
    }

    // The freeze is an overlay. Do not turn every sibling into a separately
    // owned pause. Once the last decision is made, normal dispatch resumes
    // temporary interrupts and preserves prior stops, signals and pending events.
    pub(super) fn hold_fault(&mut self, tid: i32) -> Result<()> {
        let identity = self.identity(tid)?;
        if self.fatal_stops.is_empty() {
            self.freeze_error = self.trace.freeze(Instant::now() + DEADLINE).err().map(|e| e.to_string());
        }
        if self.identity(tid).ok() == Some(identity) {
            self.fatal_stops.insert(tid, identity);
            self.hold(tid, Hold::Signal);
        }
        Ok(())
    }

    pub(super) fn refresh_faults(&mut self) {
        self.fatal_stops.retain(|tid, identity| self.trace.threads.get(tid)
            .is_some_and(|t| t.identity == *identity && t.stop.and_then(delivery_number).is_some()));
        if self.fatal_stops.is_empty() { self.freeze_error = None; }
    }

    pub(super) fn signal_event(&self, tid: i32, number: i32) -> Event {
        let fault = matches!(number, libc::SIGSEGV | libc::SIGBUS | libc::SIGILL | libc::SIGFPE)
            .then(|| ptrace::getsiginfo(Pid::from_raw(tid)).ok()
                .filter(|info| info.si_code > 0)
                .map(|info| unsafe { info.si_addr() } as u64))
            .flatten();
        Event::Signal { tid, number, fault }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_queries_accept_linux_names_and_numbers(){
        for name in ["SIGUSR1","usr1","10"]{assert_eq!(parse_signal(name).unwrap(),libc::SIGUSR1)}
        assert_eq!(parse_signal("64").unwrap(),64);
        for name in ["SIG","0","65","SIGUNKNOWN","1 2"]{assert!(parse_signal(name).is_err())}
    }

    #[test]
    fn status_masks_use_one_based_signal_numbers() {
        let ignored = Some("0000000000000001");
        let caught = Some("8000000000000400");
        assert_eq!(disposition(ignored, caught, 1), Disposition::Ignored);
        assert_eq!(disposition(ignored, caught, 11), Disposition::Caught);
        assert_eq!(disposition(ignored, caught, 64), Disposition::Caught);
        assert_eq!(disposition(ignored, caught, 12), Disposition::Default);
        assert_eq!(disposition(ignored, None, 12), Disposition::Unknown);
        assert_eq!(disposition(Some("invalid"), caught, 12), Disposition::Unknown);
        for number in [-1, 0, 65] {
            assert_eq!(disposition(ignored, caught, number), Disposition::Unknown);
        }
    }

    #[test]
    fn default_actions_and_unknown_dispositions() {
        for signal in [libc::SIGSEGV, libc::SIGILL, libc::SIGABRT, libc::SIGBUS, libc::SIGFPE,
                       libc::SIGTRAP, libc::SIGSYS, libc::SIGQUIT, libc::SIGXCPU, libc::SIGXFSZ,
                       libc::SIGUSR1, libc::SIGPIPE, 64] {
            assert_eq!(policy(signal, || Disposition::Default), Delivery::HoldProcess);
            assert_eq!(policy(signal, || Disposition::Unknown), Delivery::HoldThread);
            assert_eq!(policy(signal, || Disposition::Caught), Delivery::Forward);
            assert_eq!(policy(signal, || Disposition::Ignored), Delivery::Forward);
        }
        for signal in [libc::SIGCHLD, libc::SIGURG, libc::SIGWINCH, libc::SIGTERM,
                       libc::SIGINT, libc::SIGHUP, libc::SIGSTOP, libc::SIGCONT, libc::SIGTSTP,
                       libc::SIGTTIN, libc::SIGTTOU] {
            assert_eq!(policy(signal, || Disposition::Default), Delivery::Forward);
        }
    }
}
