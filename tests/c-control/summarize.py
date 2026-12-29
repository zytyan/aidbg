"""Aggregate actual tool logs. Answer correctness needs a separate evidence review."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
from statistics import median
from trials import EVENTS, LIBRARY, score

OBSERVATIONS={"table","trim","ingress","cadence","combined","quote","tariff"}
GENERAL={"array","file","struct","async","breakpoint","timeout"}
TRANSFER={"readings","ticket","calibration"}


def metric(row):
    turns=row["rounds"]
    if row["engine"]=="ds":
        assert row["effort"]=="low" and row["thinking_observed"]
        assert all(r["model"]=="deepseek-flash" for r in turns)
    usage=[r.get("usage",{}) for r in turns]
    # The Anthropic-compatible endpoint reports cache reads separately.
    def size(u):
        return u.get("prompt_tokens",sum(u.get(k) or 0 for k in
            ("input_tokens","cache_read_input_tokens","cache_creation_input_tokens")))
    calls=row["calls"]
    scripts=[a for a in calls if a["tool"]=="c_run"]
    languages=["C" for _ in scripts]
    a=row["audit"]
    return {
        "label":row["version"],"arm":row["arm"],"case":row["case"],
        "model":turns[0].get("model",row["engine"]),"effort":row["effort"],"answer":int(bool(row.get("answer"))),
        "live":int(row["live_ok"]),"entry":row["first_entry"],
        "first_script":languages[0] if languages else "-",
        "languages":"+".join(sorted(set(languages))) or "-",
        "local":int(row["used_local"]),"reg":int(row["used_reg"]),
        "rounds":len(turns),"tools":len(calls),"errors":row["error_calls"],
        "submissions":len(scripts),"code_chars":row["source_chars"],
        "errors_chars":row["failed_chars"],
        "first_input":size(usage[0]),"peak_input":max(map(size,usage)),
        "peak_growth":max(map(size,usage))-size(usage[0]),
        "outputs":sum(u.get("output_tokens",u.get("completion_tokens",0)) for u in usage),
        "first_ms":row["first_ms"],"wall_ms":row["wall_ms"],
        "hits":a["hits"],"longest_us":a["max_stop_us"],"total_thread_us":a["sum_stopped_thread_us"],
        "max_gap_ms":row["monitor"]["max_gap_ms"],"replies":row["monitor"]["replies"],
        "calls_counter":row["control"]["before_detach"][2],
        "target_calls":"+".join(i[0] for i in a["c_calls"]),
        "target_calls_ok":int(row["target_calls_ok"]) if "target_calls_ok" in row else "",
        "fixture":row["fixture_hash"][:12],"task":row["source_hash"][:12],
        "instructions":row["help_hash"][:12],"tools_hash":row["tools_hash"][:12],
        "client":row["binary_hashes"]["aidbg"][:12],"server":row["binary_hashes"]["aidbg-server"][:12],
    }


def show(data):
    print("set arm n answered live errors clean submissions peak_med growth_med wall_med_ms total_hits longest_us")
    for name,cases in [("faults",OBSERVATIONS),("common",GENERAL),("events",EVENTS),("library",LIBRARY),("transfer",TRANSFER)]:
        for arm in sorted(set(r["arm"] for r in data)):
            rr=[r for r in data if r["arm"]==arm and r["case"] in cases]
            if not rr:continue
            def col(k):return [int(r[k]) for r in rr]
            print(name,arm,len(rr),sum(col("answer")),sum(col("live")),sum(col("errors")),
                col("errors").count(0),sum(col("submissions")),median(col("peak_input")),
                median(col("peak_growth")),median(col("wall_ms")),sum(col("hits")),max(col("longest_us")))
            for r in rr:
                if str(r.get("target_calls_ok"))=="0":
                    print("Unexpected target calls",r["label"],r["case"],r["target_calls"] or "none")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("paths",type=Path,nargs="+",help="trial directories or a measurements CSV")
    p.add_argument("--fixture",type=Path,help="include only this exact fixture build")
    p.add_argument("--csv",type=Path)
    args=p.parse_args()
    fixture=hashlib.sha256(args.fixture.read_bytes()).hexdigest() if args.fixture else None
    data=[]
    for path in args.paths:
        if path.suffix==".csv":
            with path.open() as f:data.extend(csv.DictReader(f))
            continue
        for file in sorted(path.glob("*.json")):
            row=json.loads(file.read_text())
            if fixture and row["fixture_hash"]!=fixture:
                print("different fixture",file)
                continue
            data.append(metric(score(row)))
    assert data and len({(r["label"],r["case"]) for r in data})==len(data)
    if args.csv:
        with args.csv.open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=list(data[0]),lineterminator="\n")
            w.writeheader()
            w.writerows(data)
    show(data)
