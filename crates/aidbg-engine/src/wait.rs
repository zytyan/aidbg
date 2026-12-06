//! Wakeups are hints. Only the tracer that owns a TID consumes its wait status.
use crate::Result;
use nix::{
    errno::Errno,
    sys::{
        epoll::{Epoll, EpollCreateFlags, EpollEvent, EpollFlags, EpollTimeout},
        eventfd::{EfdFlags, EventFd},
        signal::{SigSet, Signal},
        signalfd::{SfdFlags, SignalFd},
    },
};
use std::{
    os::fd::{AsFd, BorrowedFd},
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Instant,
};

pub struct Wake(EventFd);

impl AsFd for Wake {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Wake {
    pub fn new() -> Result<Arc<Self>> {
        Ok(Arc::new(Self(EventFd::from_flags(
            EfdFlags::EFD_NONBLOCK | EfdFlags::EFD_CLOEXEC,
        )?)))
    }

    pub fn notify(&self) {
        // write(2) is signal-safe. EAGAIN means the fd is already readable.
        while matches!(self.0.write(1), Err(Errno::EINTR)) {}
    }

    pub fn clear(&self) -> Result<()> {
        loop {
            match self.0.read() {
                Ok(_) | Err(Errno::EAGAIN) => return Ok(()),
                Err(Errno::EINTR) => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }
}

pub struct Poller(Epoll);

impl AsFd for Poller {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.0.as_fd()
    }
}

impl Poller {
    pub fn new() -> Result<Self> {
        Ok(Self(Epoll::new(EpollCreateFlags::EPOLL_CLOEXEC)?))
    }

    pub fn add(&self, fd: impl AsFd, token: u64) -> Result<()> {
        self.0
            .add(fd, EpollEvent::new(EpollFlags::EPOLLIN, token))?;
        Ok(())
    }

    pub fn remove(&self, fd: impl AsFd) -> Result<()> {
        self.0.delete(fd)?;
        Ok(())
    }

    pub fn wait(&self, deadline: Option<Instant>) -> Result<Option<u64>> {
        let mut events = [EpollEvent::empty(); 1];
        loop {
            let timeout = deadline.map_or(EpollTimeout::NONE, |end| {
                let ms = end
                    .saturating_duration_since(Instant::now())
                    .as_nanos()
                    .div_ceil(1_000_000);
                EpollTimeout::try_from(ms.min(i32::MAX as u128) as i32).unwrap()
            });
            match self.0.wait(&mut events, timeout) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(events[0].data())),
                Err(Errno::EINTR) => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }
}

struct SignalHub {
    subscribers: Mutex<Vec<Weak<Wake>>>,
    unblock_child: bool,
}

static HUB: OnceLock<Arc<SignalHub>> = OnceLock::new();

/// Called by the standalone server before it creates any runtime threads.
pub fn start_server_notifications() -> Result<()> {
    let mut mask = SigSet::empty();
    mask.add(Signal::SIGCHLD);
    let unblock_child = !SigSet::thread_get_mask()?.contains(Signal::SIGCHLD);
    let fd = SignalFd::with_flags(&mask, SfdFlags::SFD_CLOEXEC)?;
    static INIT: Mutex<()> = Mutex::new(());
    let _init = INIT
        .lock()
        .map_err(|_| crate::error("notification setup failed"))?;
    if HUB.get().is_some() {
        return Err(crate::error("child notifications already initialized"));
    }
    mask.thread_block()?;
    let hub = Arc::new(SignalHub {
        subscribers: Mutex::default(),
        unblock_child,
    });
    let worker = hub.clone();
    let spawn = std::thread::Builder::new()
        .name("aidbg-sigchld".into())
        .spawn(move || {
            loop {
                match fd.read_signal() {
                    Ok(Some(_)) => {
                        worker
                            .subscribers
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .retain(|entry| {
                                if let Some(wake) = entry.upgrade() {
                                    wake.notify();
                                    true
                                } else {
                                    false
                                }
                            });
                    }
                    Err(Errno::EINTR) => continue,
                    result => {
                        eprintln!("reading SIGCHLD signalfd: {result:?}");
                        // Degrade to bounded polling instead of stranding waiters.
                        loop {
                            for wake in worker
                                .subscribers
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .iter()
                                .filter_map(Weak::upgrade)
                            {
                                wake.notify()
                            }
                            std::thread::sleep(std::time::Duration::from_millis(50));
                        }
                    }
                }
            }
        });
    if let Err(e) = spawn {
        if unblock_child {
            mask.thread_unblock()?
        }
        return Err(e.into());
    }
    let _ = HUB.set(hub);
    Ok(())
}

pub fn child_signal_mask() -> Option<SigSet> {
    if !HUB.get().is_some_and(|hub| hub.unblock_child) {
        return None;
    }
    let mut mask = SigSet::empty();
    mask.add(Signal::SIGCHLD);
    Some(mask)
}

pub struct Stops {
    pub wake: Arc<Wake>,
    pub poller: Poller,
    registration: Option<signal_hook_registry::SigId>,
}

impl Stops {
    pub fn new() -> Result<Self> {
        let wake = Wake::new()?;
        let poller = Poller::new()?;
        poller.add(&*wake, 0)?;
        let registration = if let Some(hub) = HUB.get() {
            let mut subscribers = hub.subscribers.lock().unwrap();
            subscribers.retain(|entry| entry.strong_count() != 0);
            subscribers.push(Arc::downgrade(&wake));
            None
        } else {
            // Embedded Rust callers cannot set signal masks in existing host threads.
            let signal = wake.clone();
            Some(unsafe {
                signal_hook_registry::register(nix::libc::SIGCHLD, move || signal.notify())
            }?)
        };
        Ok(Self {
            wake,
            poller,
            registration,
        })
    }
}

impl Drop for Stops {
    fn drop(&mut self) {
        if let Some(id) = self.registration.take() {
            signal_hook_registry::unregister(id);
        }
    }
}
