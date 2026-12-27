use super::*;

// GDB display output only. C output belongs to the task that produced it.
pub(super) struct QueuedOutput {
    pub size: usize,
    row: SessionOutput,
}
impl std::ops::Deref for QueuedOutput {
    type Target = SessionOutput;
    fn deref(&self) -> &Self::Target { &self.row }
}
impl QueuedOutput {
    pub fn encoded(row: SessionOutput) -> Self { Self { size: row.json.len() + 16, row } }
    pub fn fmt(text: String) -> Self {
        Self::encoded(SessionOutput {
            control:false, json:json!({"kind":"fmt","text":text}).to_string().into_bytes(),
        })
    }
    pub fn into_wire(self) -> SessionOutput { self.row }
}

impl State {
    pub(super) fn push_output(
        queue: &mut VecDeque<QueuedOutput>,
        size: &mut usize,
        dropped: &mut bool,
        row: QueuedOutput,
    ) {
        if row.size > MAX_OUTPUT {
            *dropped = true;
            return;
        }
        while *size + row.size > MAX_OUTPUT {
            let Some(oldest) = queue.pop_front() else {
                *dropped = true;
                return;
            };
            *size -= oldest.size;
            *dropped = true;
        }
        *size += row.size;
        queue.push_back(row);
    }
}
