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
fn deferred_snapshot_offers_resolution_by_id() {
    for structured in [true, false] {
        let reply = document(json!({"result":{"symbolStatus":"deferred","snapshotId":"abc","threads":[]}}));
        let r = Presentation::default().render(reply, "snapshot", None, structured, None);
        let text = if structured {
            r.structured_content.as_ref().unwrap()["prompts"][0].as_str().unwrap()
        } else { &r.content[0].as_text().unwrap().text };
        assert!(text.contains(r#"snapshot_symbols({snapshot_id: "abc"})"#));
    }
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

#[test]
fn check_failure_uses_the_actual_stop_state_and_keeps_all_locations() {
    for paused in [false, true] {
        let rows = [1,5].map(|col|json!({
            "code":"2339","source":"typescript","range":{"line":1,"column":col,"start":col-1},
            "source_line":"bad.a + bad.b","message":"Unknown field"
        }));
        let reply = SessionReply {
            result:json!({"status":"check_failed","script_id":4,"diagnostics":rows}),
            paused_threads:if paused {vec![11]} else {vec![]},
            ..Default::default()
        };
        let doc=structured_reply(vec![],&reply,"script_run",None).unwrap();
        let prompt=doc["prompts"][0].as_str().unwrap();
        assert!(prompt.contains("This script did not run"));
        assert_eq!(prompt.contains("Threads are paused"),paused);
        assert_eq!(doc["result"]["diagnostics"],json!(rows));
        let rendered=Presentation::default().render(reply,"script_run",None,false,None);
        let text=&rendered.content[0].as_text().unwrap().text;
        assert!(text.contains(prompt) && text.contains("script.ts:1:1") && text.contains("script.ts:1:5"));
        assert_eq!(text.matches("bad.a + bad.b").count(),1);
    }
}

#[test]
fn followups_use_the_buffered_script_even_after_a_different_call() {
    for structured in [false,true] {
        let mut p = Presentation::default();
        let reply = document(json!({
            "result":{"script_id":3,"status":"completed"},
            "output":[{"script_id":3,"value":{"kind":"console","text":"x".repeat(1_100_000)}},
                      {"script_id":3,"value":{"kind":"console","text":"more"}}]
        }));
        let r=p.render(reply,"script_run",None,structured,None);
        let expected="script_wait({script_id: 3, result_wait_ms: 0})";
        let text=if structured {r.structured_content.unwrap()["prompts"].to_string()}
            else {r.content[0].as_text().unwrap().text.clone()};
        assert!(text.contains(expected));
        let status=p.render(document(json!({})), "status",None,false,None);
        assert!(status.content[0].as_text().unwrap().text.contains(expected));
    }
}

#[test]
fn followups_distinguish_timeouts_and_input() {
    let wait = document(json!({"result":{"status":"wait_timeout","script_id":0},"running_scripts":[0]}));
    let mut p=Presentation::default();
    assert!(p.render(wait,"script_wait",None,false,None).content[0].as_text().unwrap().text
        .contains("script_wait({script_id: 0, result_wait_ms: 1000})"));
    let ask=document(json!({"waiting_inputs":[{"handler":"x\"7","payload":"question"}],
        "running_scripts":[7],"session":{"inputScripts":{"x\"7":7}}}));
    let reply=p.render(ask,"script_run",None,false,None);
    let text=&reply.content[0].as_text().unwrap().text;
    assert!(text.contains(r#"reply_to_ask({handler: "x\"7","#) && text.contains("reject_ask({handler:") && !text.contains("script_wait("),"{text}");
}

#[test]
fn completed_probe_history_cannot_hide_the_result_or_live_stops() {
    let mut p = Presentation::default();
    let mut events: Vec<_> = (1..=4096).map(|n| json!({
        "sequence":n, "kind":"breakpoint", "breakpointId":1, "tid":n%8+42, "paused":false
    })).collect();
    events.push(json!({"sequence":4097,"kind":"watchpoint","breakpointId":2,"tid":43,"paused":false,"after":"0x3"}));
    events.push(json!({"sequence":4098,"kind":"watchpoint","breakpointId":2,"tid":43,"paused":false,"after":"0x4"}));
    events.push(json!({"sequence":4099,"kind":"breakpoint","breakpointId":1,"tid":44,"paused":true}));
    let reply = || document(json!({"output":[{"value":{"kind":"fmt","text":"Deleted breakpoint 1"}}], "dropped_events":15353,
                                   "session":{"events":events}}));
    let render = |p: &mut Presentation, tool| p.render(reply(), tool, None, false, None)
        .content[0].as_text().unwrap().text.clone();
    let answer = render(&mut p, "gdb");
    assert!(answer.starts_with("Deleted breakpoint 1") && answer.contains("15353"),"{answer}");
    assert!(answer.contains("Thread 44 stopped: breakpoint #1"));
    assert!(answer.contains("4096 hits across 8 threads") && answer.contains("New value: 0x4"), "{answer}");
    assert!(answer.len()<1024);
    assert!(!render(&mut p, "gdb").contains("reported:"));
    assert!(render(&mut p, "status").contains("[event 4096]"));
    let raw=p.render(reply(), "status", None, true, None);
    assert_eq!(raw.structured_content.unwrap()["session"]["events"].as_array().unwrap().len(),4099);
}
