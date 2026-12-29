fn document(v: serde_json::Value) -> super::SessionReply {
    serde_json::from_value(v).unwrap()
}
use super::*;
use serde_json::json;

#[test]
fn status_leaves_paginated_output_in_its_session() {
    let mut first = Presentation::default();
    let reply = document(
        json!({"output":[{"value":{"kind":"fmt","text":"x".repeat(TEXT_BUDGET)}},{"value":{"kind":"fmt","text":"rest"}}]}),
    );
    first.render(reply, "gdb", None, false, None);
    let empty = || document(json!({"output":[],"session":{"moreOutput":false}}));
    let status = first
        .render(empty(), "status", None, true, None)
        .structured_content
        .unwrap();
    assert_eq!(status["session"]["moreOutput"], true);
    assert!(status["output"].as_array().unwrap().is_empty());
    let other = Presentation::default()
        .render(empty(), "gdb", None, true, None)
        .structured_content
        .unwrap();
    assert_eq!(other["session"]["moreOutput"], false);
    let next = first
        .render(empty(), "gdb", None, true, None)
        .structured_content
        .unwrap();
    assert_eq!(next["output"][0]["value"]["text"], "rest");
    assert_eq!(first.remainder_bytes, 0);
}

#[test]
fn global_budget_preserves_stop_and_reports_utf8_clipping() {
    let reply = document(json!({
        "output": [
            {"value":{"kind":"fmt", "text":"火".repeat(TEXT_BUDGET)}},
            ], "session":{"moreOutput":true,
                "events":[{"sequence":1,"kind":"signal","tid":10,"paused":true,
                    "name":"SIGSEGV","faultAddress":"0x18"}]},
        "process_output":{"pid":10,"chunks":[["stdout","more"]],"more":true,"truncated":true}
    }));
    let result = Presentation::default().render(reply, "gdb", None, false, None);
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
    let result = Presentation::default().render(reply, "gdb", None, true, None);
    let text = &result.content[0].as_text().unwrap().text;
    assert_eq!(result.is_error, Some(true));
    assert!(result.structured_content.is_none());
    assert!(text.contains("Structured output exceeded 2 MiB"));
    assert!(text.contains("SIGSEGV"));
    assert!(text.len() <= TEXT_BUDGET);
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
    let ordinary = presentation.render(reply(), "shell", None, false, None);
    let text = &ordinary.content[0].as_text().unwrap().text;
    assert!(text.contains("Event queue full"));
    assert!(text.contains("breakpoint #1") && text.contains("watchpoint #2"));
    let repeat = presentation.render(reply(), "shell", None, false, None);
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
fn stop_summary_stays_with_full_page() {
    let mut reply = document(json!({"output":[
        {"value":{"kind":"fmt","text":"x".repeat(TEXT_BUDGET)}},
        {"value":{"kind":"stop_summary","text":"paused"}},
        {"value":{"kind":"fmt","text":"rest"}}
    ]}));
    reply.output[1].control = true;
    let mut p = Presentation::default();
    p.page(&mut reply, "gdb", false);
    assert_eq!(reply.output.len(), 2);
    assert!(reply.session.unwrap().more_output);
    assert_eq!(p.remainder.len(), 1);
}

#[test]
fn c_diagnostics_survive_both_reply_formats() {
    let message="C_COMPILE: script.c:1:24: unknown identifier 'bad'";
    let make=||document(json!({"result":{
        "phase":"failed","terminal":true,"script_id":4,"file":"example.c","error":message,
        "records":[{"seq":1,"kind":"diagnostic","text":message}]
    }}));
    let mut p=Presentation::default();
    let structured=p.render(make(),"c_run",None,true,None).structured_content.unwrap();
    assert_eq!(structured["result"]["error"],message);
    let rendered=p.render(make(),"c_run",None,false,None);
    let text=&rendered.content[0].as_text().unwrap().text;
    assert!(text.contains("C #4 failed") && text.contains("example.c") && text.matches(message).count()==1, "{text}");
    assert!(!text.contains("script_wait("));
}

#[test]
fn c_listening_time_is_separate_from_a_single_hit_pause() {
    for hits in [0,7] {
        let page=document(json!({"result":{
            "script_id":4,"phase":"completed","terminal":true,"restored":true,
            "hits":{"observed":hits,"delivered":hits,"listen_us":291032,"longest_us":1689}
        }}));
        let reply=Presentation::default().render(page,"script_wait",None,false,None);
        let text=&reply.content[0].as_text().unwrap().text;
        assert!(text.contains("listening time 291.032 ms"),"{text}");
        assert_eq!(text.contains("longest hit pause 1689 µs"),hits>0,"{text}");
        assert_eq!(text.contains("0 hits"),hits==0,"{text}");
    }
}

#[test]
fn c_summary_reports_actual_native_calls_even_with_a_thread_selected() {
    for (tid,dispatched,hits,expected,hint) in [
        (None,0,0,"0 target calls",false),
        (Some(13),0,0,"0 target calls",true),
        (Some(13),0,1,"0 target calls",false),
        (Some(13),1,0,"target calls 1/1 returned",false),
    ]{
        let page=document(json!({"result":{
            "script_id":1,"phase":"completed","terminal":true,"restored":true,"rc":0,"tid":tid,
            "calls":{"dispatched":dispatched,"returned":dispatched},
            "hits":{"observed":hits,"delivered":hits,"longest_us":0},"pauses":{"requests":0}
        }}));
        let reply=Presentation::default().render(page,"c_run",None,false,None);
        let text=&reply.content[0].as_text().unwrap().text;
        assert!(text.contains(expected),"{text}");
        assert_eq!(text.contains("aidbg_run_in_target"),hint,"{text}");
    }
}

#[test]
fn c_event_summary_includes_unmatched_and_retained_stops() {
    let page=document(json!({"result":{
        "script_id":5,"phase":"completed","terminal":true,"restored":true,"rc":0,
        "hits":{"returns":0,"return_entries":1,"unreturned":1,"retained_signals":1,
                "syscall_stops":20,"unpaired_syscalls":3,"filtered_us":144,"watch_pc":"after_access"}
    }}));
    let reply=Presentation::default().render(page,"c_run",None,false,None);
    let text=&reply.content[0].as_text().unwrap().text;
    for expected in ["returns 0/1","1 unmatched","20 syscall stops","3 unpaired","144 µs filtered","Check status","after the access","previous sample"]{
        assert!(text.contains(expected),"{text}");
    }
}

#[test]
fn followups_use_the_result_cursor_and_preserve_stream_order() {
    let make=||document(json!({"result":{
        "script_id":3,"phase":"completed","terminal":true,"more":true,"next":7,"rc":2,
        "records":[{"kind":"stdout","text":"sta"},{"kind":"stdout","text":"rt"},
                   {"kind":"stderr","text":"warning"},{"kind":"stdout","text":"done"}]
    }}));
    let mut p=Presentation::default();
    let expected="script_wait({script_id:3, after:7, result_wait_ms:0})";
    let structured=p.render(make(),"script_wait",None,true,None).structured_content.unwrap();
    assert!(structured["prompts"].to_string().contains(expected));
    assert_eq!(structured["result"]["records"].as_array().unwrap().len(),4);
    let rendered=p.render(make(),"c_run",None,false,None);
    let text=&rendered.content[0].as_text().unwrap().text;
    assert!(text.contains("rc=2") && text.contains(expected),"{text}");
    assert!(text.find("start").unwrap()<text.find("warning").unwrap() && text.find("warning").unwrap()<text.find("done").unwrap());
    assert!(p.remainder.is_empty());
}

#[test]
fn followups_distinguish_wait_timeout_arming_and_pending_calls() {
    let mut p=Presentation::default();
    for status in ["wait_timeout","armed"] {
        let wait=document(json!({"result":{"phase":"observing","status":status,"script_id":7,
            "terminal":false,"active":{"round":1,"sites":["sample"],"remaining_ms":5},
            "calls":{"pending":"sample"},"next":1},"running_scripts":[7,8]}));
        let r=p.render(wait,"script_wait",None,false,None);
        let text=&r.content[0].as_text().unwrap().text;
        assert!(text.contains("script_wait({script_id:7,result_wait_ms:1000})") &&
            text.contains("script_cancel({script_id:7})") && text.contains("C #8 active"),"{text}");
        assert_eq!(text.contains("Trigger normal business activity"), status=="armed");
        assert!(text.contains("Do not resubmit") && text.contains("sample"));
    }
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
