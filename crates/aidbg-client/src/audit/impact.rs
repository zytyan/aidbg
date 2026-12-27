//! Offline only. Keep one span per stopped thread and counters per probe,
//! never a list of hits or an inferred wall-clock pause for the whole target.
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

type ProbeKey = (u64, u64, u64); // session, target generation, point
#[derive(Default)]
struct Probe {
    source: Option<(u64, u64)>,
    c_program: bool,
    after_script: u64,
    hits: u64,
    tids: BTreeSet<i64>,
    first_us: u64,
    last_us: u64,
    stopped_us: u64,
    paired: u64,
}

struct Stop {
    us: u64,
    record: u64,
    tid: i64,
    interrupt: bool,
    probes: Vec<ProbeKey>,
}

#[derive(Default)]
pub(super) struct Impact {
    generations: BTreeMap<u64, u64>,
    probes: BTreeMap<ProbeKey, Probe>,
    ended_scripts: BTreeSet<(u64, u64)>,
    stops: BTreeMap<(u64, u64), Stop>, // session, thread identity
    paired: u64,
    stopped_us: u64,
    requested: u64,
    interrupts: u64,
    interrupt_us: u64,
    longest: Option<(u64, i64, u64, u64)>,
}

impl Impact {
    pub(super) fn gap(&mut self) {
        self.stops.clear();
        // The missing records might include a target change or a new install.
        self.generations.clear();
        self.ended_scripts.clear();
    }

    pub(super) fn observe(&mut self, row: &Value, n: u64) {
        let session = row["session_id"].as_u64().unwrap_or_default();
        let generation = self.generations.get(&session).copied().unwrap_or_default();
        let probe = row["probe"].as_u64().map(|id| (session, generation, id));
        match row["event"].as_str() {
            Some("target") => {
                if let Some(generation) = row["generation"].as_u64() {
                    self.generations.insert(session, generation);
                }
            }
            Some("action") if matches!(row["action"].as_str(), Some("armed"|"probe"|"pending"|"once")) => {
                if let (Some(key), Some(script), Some(line)) = (probe, row["script"].as_u64(), row["line"].as_u64()) {
                    let point=self.probes.entry(key).or_default();
                    point.source=Some((script,line));
                    point.c_program=row["action"]=="armed";
                }
            }
            Some("script") if matches!(row["state"].as_str(), Some("completed"|"failed"|"cancelled")) => {
                if let Some(script) = row["script"].as_u64() {
                    self.ended_scripts.insert((session, script));
                }
            }
            Some("c_hit"|"callback") if matches!(row["state"].as_str(), Some("observed"|"begin")) => {
                let (Some(key), Some(tid), Some(us)) = (probe, row["tid"].as_i64(), row["us"].as_u64()) else { return };
                let p = self.probes.entry(key).or_default();
                if p.hits == 0 { p.first_us = us; }
                p.last_us = us;
                p.hits += 1;
                p.tids.insert(tid);
                if p.source.is_some_and(|(script,_)| self.ended_scripts.contains(&(session, script))) {
                    p.after_script += 1;
                }
                // Several watchpoints may share one stop. Attribute only the
                // hit thread's current span, never unrelated concurrent stops.
                if let Some((_, stop)) = self.stops.range_mut((session,0)..=(session,u64::MAX))
                    .find(|((_,identity),s)| s.tid==tid && row["identity"].as_u64().is_none_or(|i|i==*identity))
                    && !stop.probes.contains(&key) {
                    stop.probes.push(key);
                }
            }
            Some("thread") => {
                let interrupt = row["reason"] == "interrupt";
                if row["state"] == "requested" {
                    self.requested += u64::from(interrupt);
                    return;
                }
                let (Some(identity), Some(tid), Some(us)) =
                    (row["identity"].as_u64(), row["tid"].as_i64(), row["us"].as_u64()) else { return };
                let id = (session,identity);
                match row["state"].as_str() {
                    Some("stopped") => {
                        self.stops.insert(id, Stop { us, record:n, tid, interrupt, probes:Vec::new() });
                    }
                    Some("exited"|"vanished"|"resumed"|"listening"|"detached") => {
                        let Some(stop) = self.stops.remove(&id) else { return };
                        let Some(span) = us.checked_sub(stop.us) else { return };
                        self.paired += 1;
                        self.stopped_us += span;
                        if stop.interrupt {
                            self.interrupts += 1;
                            self.interrupt_us += span;
                        }
                        if self.longest.is_none_or(|(max,..)| span > max) {
                            self.longest = Some((span,tid,stop.record,n));
                        }
                        for key in stop.probes {
                            let p = self.probes.get_mut(&key).unwrap();
                            p.stopped_us += span;
                            p.paired += 1;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    pub(super) fn report(&self) -> usize {
        let ms = |us: u64| us as f64 / 1000.;
        println!("Paired stops {}, cumulative stopped thread-time {:.3} ms (overlapping threads add)", self.paired, ms(self.stopped_us));
        println!("Interrupt requests {}, paired interrupt stops {}, stopped thread-time {:.3} ms",
            self.requested, self.interrupts, ms(self.interrupt_us));
        if let Some((span,tid,from,to)) = self.longest {
            println!("Longest observed debugger stop {:.3} ms on TID {tid}, records {from}..{to}", ms(span));
        }
        let mut probes: Vec<_> = self.probes.iter().filter(|(_, p)| p.hits > 0).collect();
        probes.sort_by_key(|(_, p)| std::cmp::Reverse((p.hits, p.stopped_us)));
        for ((session, generation, id), p) in probes.iter().take(20) {
            let extension=if p.c_program {"c"} else {"ts"};
            let source = p.source.map_or_else(String::new, |(script,line)| format!(" script-{script}.{extension}:{line}"));
            let late = if p.after_script > 0 { format!(", {} hits after script ended", p.after_script) } else { String::new() };
            let tids = if p.tids.len()==1 { "TID" } else { "TIDs" };
            println!("Session {session} target {generation} probe {id}{source}: {} hits on {} {tids} over {:.3} ms, {} paired hit stops {:.3} ms{late}",
                p.hits, p.tids.len(), ms(p.last_us.saturating_sub(p.first_us)), p.paired, ms(p.stopped_us));
        }
        if probes.len()>20 { println!("{} additional probes omitted", probes.len()-20); }
        self.stops.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shared_stops_overlap_and_log_gaps() {
        let mut impact = Impact::default();
        let thread = |session, identity, state: &str, us| json!({
            "event":"thread", "session_id":session, "identity":identity, "tid":42,
            "state":state, "reason":"interrupt", "us":us
        });
        let hit = |probe| json!({"event":"callback","session_id":1,"tid":42,"state":"begin","probe":probe,"us":16});
        impact.observe(&thread(1,1,"requested",8),1);
        impact.observe(&thread(1,1,"stopped",10),2);
        impact.observe(&thread(2,1,"stopped",12),3);
        impact.observe(&hit(5),4);
        impact.observe(&hit(6),5);
        impact.observe(&thread(1,1,"resumed",20),6);
        impact.observe(&thread(2,1,"detached",32),7);
        impact.observe(&thread(1,2,"stopped",34),8);
        impact.gap();
        impact.observe(&thread(1,2,"listening",90),10);
        assert_eq!((impact.paired, impact.stopped_us), (2,30));
        assert_eq!((impact.requested, impact.interrupts, impact.interrupt_us), (1,2,30));
        for id in [5,6] {
            let probe = &impact.probes[&(1,0,id)];
            assert_eq!((probe.hits, probe.paired, probe.stopped_us), (1,1,10));
        }
    }
}
