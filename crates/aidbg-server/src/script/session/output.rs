use super::*;
use serde_json::value::RawValue;

// A queued snapshot owns no JS or target references. Only encode rows selected
// by take_page, including when a reply is requested during a paused callback.
pub(super) struct QueuedOutput {
    pub script_id: u64,
    pub control: bool,
    pub size: usize,
    body: Body,
}

enum Body {
    Encoded(Vec<u8>),
    Fmt(String),
    Console { text: String, values: Option<Box<RawValue>> },
}

const FMT: &[u8] = br#"{"kind":"fmt","text":"#;
const CONSOLE: &[u8] = br#"{"kind":"console","text":"#;
const VALUES: &[u8] = br#","values":"#;
const TRUNCATED: &[u8] = br#","truncated":true,"values":["#;

// Charge the exact compact JSON length before eviction, without allocating
// the escaped bytes. Non-ASCII UTF-8 bytes pass through serde_json unchanged.
fn quoted_len(text: &str) -> usize {
    2 + text.as_bytes().iter().map(|&byte| match byte {
        b'"' | b'\\' | 8 | 9 | 10 | 12 | 13 => 2,
        0..=31 => 6,
        _ => 1,
    }).sum::<usize>()
}

impl QueuedOutput {
    pub fn encoded(row: ScriptOutput) -> Self {
        Self { script_id:row.script_id, control:row.control, size:row.json.len()+16, body:Body::Encoded(row.json) }
    }

    pub fn fmt(script_id: u64, text: String) -> Self {
        let size = 16 + FMT.len() + quoted_len(&text) + 1;
        Self { script_id, control:false, size, body:Body::Fmt(text) }
    }

    pub fn console(script_id: u64, text: String, raw: Option<String>) -> Result<Self> {
        // jsonText already produced a data-only snapshot. Validate it once
        // without rebuilding a tree in QuickJS and then again in Rust.
        let values = raw.map(RawValue::from_string).transpose()?;
        let quoted = quoted_len(&text);
        let size = 16 + CONSOLE.len() + quoted + 1 + match &values {
            Some(data) => VALUES.len() + data.get().len(),
            None => TRUNCATED.len() + quoted + 1,
        };
        Ok(Self { script_id, control:false, size, body:Body::Console { text, values } })
    }

    pub fn into_wire(self) -> ScriptOutput {
        let mut json = Vec::new();
        match self.body {
            Body::Encoded(bytes) => json = bytes,
            Body::Fmt(text) => {
                json.reserve_exact(self.size - 16);
                json.extend_from_slice(FMT);
                serde_json::to_writer(&mut json, &text).unwrap();
                json.push(b'}');
            }
            Body::Console { text, values } => {
                json.reserve_exact(self.size - 16);
                json.extend_from_slice(CONSOLE);
                serde_json::to_writer(&mut json, &text).unwrap();
                if let Some(data) = values {
                    json.extend_from_slice(VALUES);
                    json.extend_from_slice(data.get().as_bytes());
                } else {
                    json.extend_from_slice(TRUNCATED);
                    serde_json::to_writer(&mut json, &text).unwrap();
                    json.push(b']');
                }
                json.push(b'}');
            }
        }
        debug_assert_eq!(self.size, json.len() + 16);
        ScriptOutput {script_id:self.script_id, control:self.control, json}
    }
}

impl State {
    pub(super) fn enqueue(&mut self, row: QueuedOutput) {
        Self::push_output(&mut self.output, &mut self.output_size, &mut self.output_dropped, row);
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn snapshots_charge_exact_wire_size_and_keep_console_data() {
        let text = (0..=127).map(char::from).collect::<String>() + "中文🚀";
        let raw = r#"[{"x":"\n\t","n":123},true,null]"#;
        let rows = [
            (QueuedOutput::fmt(1, text.clone()), json!({"kind":"fmt","text":text})),
            (QueuedOutput::console(2, text.clone(), Some(raw.into())).unwrap(),
                json!({"kind":"console","text":text,"values":serde_json::from_str::<Value>(raw).unwrap()})),
            (QueuedOutput::console(3, text.clone(), None).unwrap(),
                json!({"kind":"console","text":text,"truncated":true,"values":[text]})),
        ];
        for (row, expected) in rows {
            assert!(!matches!(row.body, Body::Encoded(_)));
            let charge = row.size;
            let wire = row.into_wire();
            assert_eq!(charge, wire.json.len() + 16);
            assert_eq!(serde_json::from_slice::<Value>(&wire.json).unwrap(), expected);
            let retry = QueuedOutput::encoded(wire);
            assert_eq!(retry.size, charge);
        }
        assert!(QueuedOutput::console(1, text, Some("[]}".into())).is_err());
    }

    #[tokio::test]
    async fn script_output_keeps_order_and_truncated_console_snapshot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let worker = Worker::start(dir.path().into(), "output-test".into())?;
        let reply = worker.request(Command::Script(RunScriptRequest {
            source: Some(crate::rpc::run_script_request::Source::Src(
                r#"fmt.print("before"); console.log("x".repeat(240001)); fmt.print("after");"#.into(),
            )),
            result_wait_ms: 5000,
            ..Default::default()
        }, None))?.receive().await?;
        // Truncated text also fills values[0], exceeding a single page.
        assert!(reply.session.as_ref().unwrap().has_more_output);
        let middle = worker.request(Command::Result(Ok(Value::Null)))?.receive().await?;
        assert!(middle.session.as_ref().unwrap().has_more_output);
        let last = worker.request(Command::Result(Ok(Value::Null)))?.receive().await?;
        assert!(!last.session.as_ref().unwrap().has_more_output);
        worker.shutdown();
        let rows = [reply, middle, last].iter().flat_map(|page| &page.script_output)
            .filter(|row| !row.control)
            .map(|row| serde_json::from_slice::<Value>(&row.json))
            .collect::<serde_json::Result<Vec<_>>>()?;
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["text"], "before");
        assert_eq!(rows[1]["truncated"], true);
        assert_eq!(rows[1]["values"][0], rows[1]["text"]);
        assert_eq!(rows[2]["text"], "after");
        Ok(())
    }

    #[test]
    fn bounded_queue_evicts_by_encoded_size() {
        let (mut queue, mut size, mut dropped) = (VecDeque::new(), 0, false);
        let overhead = QueuedOutput::fmt(1, String::new()).size;
        let n = MAX_OUTPUT - overhead;
        let text = "\n".repeat(n/2) + &"x".repeat(n%2);
        State::push_output(&mut queue, &mut size, &mut dropped, QueuedOutput::fmt(1,text));
        assert_eq!(size, MAX_OUTPUT);
        assert!(!dropped);
        State::push_output(&mut queue, &mut size, &mut dropped, QueuedOutput::fmt(2,"ok".into()));
        assert!(dropped);
        assert_eq!(size, overhead + 2);
        assert_eq!(queue.pop_front().unwrap().script_id, 2);
    }
}
