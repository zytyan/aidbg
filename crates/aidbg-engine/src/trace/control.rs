//! Logical ownership belongs to this incarnation of a traced thread. A
//! ptrace stop is an observation, not permission to continue the thread.
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hold {
    Attach,
    Debugger,
    Signal,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Callback { Active, Suppressed }

#[derive(Default)]
pub(crate) struct Control {
    pub hold: Option<Hold>,
    pub scope: Option<u64>,
    callback: Option<Callback>,
    pub handled: bool,
    pub sequences: BTreeSet<u64>,
}

impl Control {
    pub fn paused(&self) -> bool { self.hold.is_some() || self.scope.is_some() }
    pub fn callback(&self) -> bool { self.callback.is_some() }
    pub fn held(&self) -> bool { self.paused() || self.callback() }
    pub fn suppressed(&self) -> bool { self.callback == Some(Callback::Suppressed) }
    pub fn suppress(&mut self) {
        if self.callback() { self.callback = Some(Callback::Suppressed); }
    }
    pub fn begin_callback(&mut self) {
        debug_assert!(!self.callback());
        self.callback = Some(Callback::Active);
    }
    pub fn end_callback(&mut self) { self.callback = None; }
    pub fn advanced(&mut self) {
        self.handled = false;
        self.sequences.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_holds_and_callback() {
        let mut c = Control::default();
        c.hold = Some(Hold::Debugger);
        c.scope = Some(13);
        c.begin_callback();
        c.suppress();
        c.end_callback();
        assert!(!c.suppressed() && c.paused());
        c.scope = None;
        assert!(c.held());
        c.hold = None;
        assert!(!c.held());
        c.sequences.insert(3);
        c.handled = true;
        c.advanced();
        assert!(c.sequences.is_empty() && !c.handled);
    }
}
