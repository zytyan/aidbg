use aidbg_model::session::StopEvent;
use std::collections::VecDeque;

pub(super) const QUEUE_LIMIT: usize = 256;
#[derive(Default)]
pub(super) struct Queue {
    sequence: u64,
    events: VecDeque<StopEvent>,
    dropped: u64,
}
impl Queue {
    pub fn reset(&mut self) {
        self.events.clear();
        self.dropped = 0;
    }
    pub fn len(&self) -> usize { self.events.len() }
    pub fn dropped(&self) -> u64 { self.dropped }
    pub fn push(&mut self, mut row: StopEvent) -> u64 {
        self.sequence += 1;
        row.sequence = Some(self.sequence);
        if self.events.len() == QUEUE_LIMIT {
            self.events.pop_front();
            self.dropped += 1;
        }
        self.events.push_back(row);
        self.sequence
    }
    pub fn pending(&self) -> impl Iterator<Item = &StopEvent> { self.events.iter() }
}
