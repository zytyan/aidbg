use super::*;
fn encoded_size(row: &Output) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, row).expect("serializable output");
    count.0
}
impl Presentation {
    pub(super) fn page(&mut self, data: &mut SessionReply, tool: &str, structured: bool) {
        if tool == "status" {
            if !self.remainder.is_empty() {
                data.session
                    .get_or_insert_with(Default::default)
                    .more_output = true;
            }
        } else {
            let output = &mut data.output;
            let mut dropped = false;
            for row in output.drain(..) {
                let size = encoded_size(&row);
                self.remainder_bytes += size;
                self.remainder.push_back((row, size));
            }
            let mut used = 0;
            let budget = if structured {
                1024 * 1024
            } else {
                TEXT_BUDGET / 2
            };
            while let Some((row, bytes)) = self.remainder.front() {
                let size = if row.control
                    && matches!(
                        row.value.kind(),
                        Some(Kind::ScriptComplete | Kind::StopSummary)
                    ) {
                    0
                } else if structured {
                    *bytes
                } else {
                    row.value.text().map(str::len).unwrap_or(*bytes)
                };
                if size > 0 && used > 0 && used + size > budget {
                    break;
                }
                let (row, bytes) = self.remainder.pop_front().unwrap();
                self.remainder_bytes -= bytes;
                if structured
                    && matches!(
                        row.value.kind(),
                        Some(Kind::OperationResult | Kind::ScriptCancelled)
                    )
                {
                    continue;
                }
                used += size;
                output.push(row);
            }
            while self.remainder_bytes > 16 * 1024 * 1024 || self.remainder.len() > 65_536 {
                let (_, bytes) = self.remainder.pop_front().unwrap();
                self.remainder_bytes -= bytes;
                dropped = true;
            }
            if dropped {
                data.output_dropped = true;
            }
            if !self.remainder.is_empty() {
                data.session
                    .get_or_insert_with(Default::default)
                    .more_output = true;
            }
        }
    }
}
