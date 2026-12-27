//! Logical ownership belongs to this incarnation of a traced thread. A
//! ptrace stop is an observation, not permission to continue the thread.
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hold {
    Attach,
    Debugger,
    Signal,
}

#[derive(Default)]
pub(crate) struct Control {
    pub hold: Option<Hold>,
    pub scope: Option<u64>,
    event: bool,
    pub handled: bool,
    pub sequences: BTreeSet<u64>,
}

impl Control {
    pub fn paused(&self) -> bool { self.hold.is_some() || self.scope.is_some() }
    pub fn has_event(&self) -> bool { self.event }
    pub fn held(&self) -> bool { self.paused() || self.has_event() }
    pub fn begin_event(&mut self) {
        debug_assert!(!self.event);
        self.event = true;
    }
    pub fn end_event(&mut self) { self.event = false; }
    pub fn advanced(&mut self) {
        self.handled = false;
        self.sequences.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_holds_and_event() {
        let mut c = Control { hold: Some(Hold::Debugger), scope: Some(13), ..Default::default() };
        c.begin_event();
        assert!(c.has_event() && c.paused());
        c.end_event();
        assert!(!c.has_event() && c.paused());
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
