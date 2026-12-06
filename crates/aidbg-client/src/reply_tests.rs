fn document(v: serde_json::Value) -> super::SessionReply {
    serde_json::from_value(v).unwrap()
}
use super::*;
use serde_json::json;

#[test]
fn status_leaves_paginated_output_in_its_session() {
    let mut first = Presentation::default();
    let reply = document(
        json!({"output":[{"value":{"kind":"console","text":"x".repeat(TEXT_BUDGET)}},{"value":{"kind":"console","text":"rest"}}]}),
    );
    first.render(reply, "script_run", None, false, None);
    let empty = || document(json!({"output":[],"session":{"moreOutput":false}}));
    let status = first
        .render(empty(), "status", None, true, None)
        .structured_content
        .unwrap();
    assert_eq!(status["session"]["moreOutput"], true);
    assert!(status["output"].as_array().unwrap().is_empty());
    let other = Presentation::default()
        .render(empty(), "script_wait", None, true, None)
        .structured_content
        .unwrap();
    assert_eq!(other["session"]["moreOutput"], false);
    let next = first
        .render(empty(), "script_wait", None, true, None)
        .structured_content
        .unwrap();
    assert_eq!(next["output"][0]["value"]["text"], "rest");
    assert_eq!(first.remainder_bytes, 0);
}

#[test]
fn global_budget_preserves_stop_and_reports_utf8_clipping() {
    let reply = document(json!({
        "output": [
            {"value":{"kind":"console", "text":"火".repeat(TEXT_BUDGET)}},
            ], "session":{"moreOutput":true,
                "events":[{"sequence":1,"kind":"signal","tid":10,"paused":true,
                    "name":"SIGSEGV","faultAddress":"0x18"}]},
        "process_output":{"pid":10,"chunks":[["stdout","more"]],"more":true,"truncated":true}
    }));
    let result = Presentation::default().render(reply, "script_run", None, false, None);
    let text = &result.content[0].as_text().unwrap().text;
    assert!(text.len() <= TEXT_BUDGET);
    assert!(text.contains("Output truncated for display"));
    assert!(text.contains("Fault address: 0x18"));
    assert!(text.contains("output is buffered") && text.contains("dropped from its buffer"));
    assert!(result.structured_content.is_none());
}

#[test]
fn structured_output_has_a_resource_limit() {
    let reply = document(json!({
        "result":"x".repeat(STRUCTURED_BUDGET),
        "paused_stops":[{"tid":9,"reason":"signal","signalName":"SIGSEGV"}],
    }));
    let result = Presentation::default().render(reply, "script_run", None, true, None);
    let text = &result.content[0].as_text().unwrap().text;
    assert_eq!(result.is_error, Some(true));
    assert!(result.structured_content.is_none());
    assert!(text.contains("Structured output exceeded 2 MiB"));
    assert!(text.contains("SIGSEGV"));
    assert!(text.len() <= TEXT_BUDGET);
}

#[test]
fn snapshot_reports_omitted_threads_and_frame_limits() {
    let frame = json!({"pc":"0x1000","symbol":"f"});
    let thread = json!({"tid":1, "frames": vec![frame; 13]});
    let snapshot = json!({
        "threadCount":256,"threadsOmitted":224,
        "frameLimit":13,"threads":vec![thread; 32], "consistency":"all-stopped"
    });
    let output = snapshot_text(&snapshot);
    assert!(
        output.contains("Threads: 256")
            && output.contains("Thread capture limit omitted 224 threads")
    );
    assert!(output.contains("Frame capture limit reached"));
    assert!(output.len() < TEXT_BUDGET);
}

#[test]
fn full_queue_warning_preserves_all_pending_events_and_status_can_show_them_again() {
    let mut presentation = Presentation::default();
    let reply = || {
        document(json!({
            "event_queue_full": true,
            "session":{"events":[
                    {"sequence":5,"kind":"breakpoint","breakpointId":1,"tid":42,"paused":true},
                    {"sequence":6,"kind":"watchpoint","breakpointId":2,"tid":42,"paused":true}
                ]}
        }))
    };
    let ordinary = presentation.render(reply(), "ps", None, false, None);
    let text = &ordinary.content[0].as_text().unwrap().text;
    assert!(text.contains("Event queue full"));
    assert!(text.contains("breakpoint #1") && text.contains("watchpoint #2"));
    let repeat = presentation.render(reply(), "ps", None, false, None);
    assert!(
        !repeat.content[0]
            .as_text()
            .unwrap()
            .text
            .contains("breakpoint #1")
    );
    let status = presentation.render(reply(), "status", None, false, None);
    let text = &status.content[0].as_text().unwrap().text;
    assert!(text.contains("[event 5]") && text.contains("[event 6]"));
    assert!(!status.is_error.unwrap());
}

#[test]
fn diagnostic_in_both_formats() {
    let mut d = aidbg_model::ModelError::coded(
        aidbg_model::ErrorKind::Ambiguous,
        "AMBIGUOUS_SYMBOL",
        "ambiguous",
        Some("qualify the name"),
    );
    d.candidates.push("libfoo.so".into());
    for structured in [false, true] {
        let reply = SessionReply {
            error: Some(d.message.clone()),
            diagnostic: Some(d.clone()),
            ..Default::default()
        };
        let rendered = Presentation::default().render(reply, "gdb", None, structured, None);
        assert_eq!(rendered.is_error, Some(true));
        if structured {
            assert_eq!(rendered.structured_content.unwrap()["diagnostic"], json!(d));
        } else {
            let text = &rendered.content[0].as_text().unwrap().text;
            for s in ["AMBIGUOUS_SYMBOL", "qualify the name", "libfoo.so"] {
                assert!(text.contains(s));
            }
        }
    }
}

#[test]
fn completion_stays_with_full_page() {
    let mut reply = document(json!({"output":[
        {"script_id":1,"value":{"kind":"console","text":"x".repeat(TEXT_BUDGET)}},
        {"script_id":1,"value":{"kind":"script_complete"}},
        {"script_id":2,"value":{"kind":"console","text":"rest"}}
    ]}));
    reply.output[1].control = true;
    let mut p = Presentation::default();
    p.page(&mut reply, "script_wait", false);
    assert_eq!(reply.output.len(), 2);
    assert!(reply.session.unwrap().more_output);
    assert_eq!(p.remainder.len(), 1);
}
