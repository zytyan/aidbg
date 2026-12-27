"""Compare complete extended_c_models.py trials without printing source or model replies.

This checks the fixture, task and live-control evidence and reports the
measurements. Inspect the actual answers against the tool evidence separately.
"""
import argparse
import json
from pathlib import Path
import statistics

from extended_c_models import CASES, TRANSFER

# These functions each increment the fixture's independent call counter.
# A completed script, a single tool call, or a plausible printed value does
# not establish that a requested side effect happened exactly once.
BUSINESS={
    "file":["drv_cbb_get_optical_board_cfg_xml_filename"],
    "struct":["drv_opt_get_present_status"],
    "async":["start_async","wait_for_completion"],
    "calibration":["sample_curve"],
    "ticket":["book_counter","collect_counter"],
}


def check_actions(case,r,business):
    expected=BUSINESS.get(case,[])
    issues=[]
    if business!=len(expected):
        issues.append(f"fixture saw {business} calls, expected {len(expected)}")
    control=r["control"]
    if "after_detach" in control and control["before_detach"][2]!=control["after_detach"][2]:
        issues.append("business call count changed during detach")
    dispatched=r["audit"]["c_calls"]
    if dispatched:
        if [fn for fn,_,_ in dispatched]!=expected:
            issues.append("unexpected C call sequence")
        if any(tid!=r["target"] for _,tid,_ in dispatched):
            issues.append("C call on a different thread")
        if len({script for _,_,script in dispatched})!=1:
            issues.append("C calls split across submissions")
        if len(set(r["audit"].get("dispatch_executions",())))>1:
            issues.append("C calls split across tasks")
    runs=r["audit"]["c_runs"]
    if case=="extended" and not runs:
        issues.append("no completed C execution for C++ and RVA")
    if case=="frames" and not any(run["context"] for run in runs):
        issues.append("no completed C execution after capture")
    hits=int(case in ("breakpoint","frames"))
    if r["audit"]["hits"]!=hits:
        issues.append(f'{r["audit"]["hits"]} hits, expected {hits}')
    return issues


def first_entry(result):
    for call in result["calls"]:
        if call["tool"]=="gdb":
            return "GDB"
        if call["tool"]=="c_run":
            return "C"
    return "-"


def read(folder,suite=CASES):
    runs={}
    for case in suite:
        path=folder/(case+".json")
        item=json.loads(path.read_text())
        assert item["case"]==case,path
        runs[case]=item
    assert len({(r["fixture_hash"],r["help_hash"],r["engine"],r["effort"]) for r in runs.values()})==1,folder
    assert len({r.get("tools_hash") for r in runs.values()})==1,folder
    assert len({json.dumps(r.get("binary_hashes"),sort_keys=True) for r in runs.values()})==1,folder
    return runs


def report(folder,runs,strict=False):
    first=next(iter(runs.values()))
    versions={step["model"] for r in runs.values() for step in r["rounds"] if r["engine"]!="smoke"}
    if first["engine"]=="ds":
        assert versions and all("flash" in name.lower() for name in versions)
        assert all(r["effort"]=="low" and r["thinking_observed"] for r in runs.values())
    print(folder.name,sorted(versions) or [first["engine"]],first["effort"])
    print("| Case | Entry | First response ms | Total ms | Scripts | Errors | C runs | Business calls | Hits | Longest stop µs | Max request gap ms | Live |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    ok=True
    actions={}
    for case,r in runs.items():
        c,mon,a=r["control"],r["monitor"],r["audit"]
        initial=mon.get("initial",[0]*6)
        business=c["before_detach"][2]-initial[2] if "before_detach" in c else "?"
        attached=any(x["tool"]=="attach" and not x["failed"] and x["args"].get("pid")==r["target"] for x in r["calls"])
        live=bool(r["live_ok"] and attached and not c.get("error") and not a.get("gaps")
            and not c.get("active_probes") and c["after_detach"][1]>c["before_detach"][1]
            and c["after_detach"][3]==91)
        ok &= live
        issues=check_actions(case,r,business)
        if issues:
            actions[case]=issues
        row=[case,first_entry(r),r["first_ms"],r["wall_ms"],r["submitted"],r["error_calls"],
             len(a["c_runs"]),business,a["hits"],a["max_stop_us"],mon["max_gap_ms"],"ok" if live else "CHECK"]
        print("| "+" | ".join(map(str,row))+" |")
    for key in ("submitted","error_calls","wait_submissions","frame_submissions","pause_submissions"):
        print(key,sum(r[key] for r in runs.values()))
    print("Median duration ms",statistics.median(r["wall_ms"] for r in runs.values()))
    print("No final answer",[k for k,r in runs.items() if not r.get("answer")])
    print("C executed without a C requirement",[k for k,r in runs.items()
        if k not in ("extended","frames") and r["audit"]["c_runs"]])
    print("Single-submission business tasks",[k for k,r in runs.items()
        if k in BUSINESS and r["submitted"]==1 and k not in actions and r["audit"]["c_calls"]])
    print("Failed first script containing C",[k for k,r in runs.items() if r["first_c_success"] is False])
    print("Action count or dispatch mismatches",actions)
    return ok and (not strict or not actions)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--transfer",action="store_true",help="Read the transfer tasks instead of the primary tasks")
    p.add_argument("--strict-actions",action="store_true",
        help="Also fail on unexpected calls, wrong C dispatch or missing mandatory C execution")
    p.add_argument("folders",type=Path,nargs="+")
    baseline=None
    ok=True
    args=p.parse_args()
    for folder in args.folders:
        runs=read(folder,TRANSFER if args.transfer else CASES)
        identity={k:(r["fixture_hash"],r["source_hash"]) for k,r in runs.items()}
        if baseline is None:
            baseline=identity
        assert baseline==identity,f"Fixture or task changed in {folder}"
        ok &= report(folder,runs,args.strict_actions)
    if not ok:
        raise SystemExit("Inspect live checks and any unexpected actions above.")


if __name__=="__main__":
    main()
