"""Measure the C compiler and VM, actual hit pauses, calls and service progress.

Every round has a fresh client, server and service. Audit timestamps start
when ptrace observes the stop. The driver never sleeps inside a hit.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import platform
import statistics
import tempfile
import time

from extended_c import ARRAY, events, session
from session import assert_rc, output

HIT="""#include <aidbg.h>
int main(void) {
    unsigned n=0, sum=0;
    aidbg_listen {
        aidbg_breakpoint("check_site") {
            target_local item;
            target_local sequence;
            if (sequence!=n) return -2;
            sum+=item->id;
            if (++n==%d) break;
        }
        aidbg_timeout(10000ms) { break; }
    }
    return n==%d ? sum : -1;
}"""
NATIVE="""extern unsigned add_to(unsigned *,unsigned);
int main(void){unsigned n=37;unsigned r=add_to(&n,5);return r==42 ? n : -1;}"""
PAUSE="""#include <aidbg.h>
int main(void){aidbg_pause(one(%d),50){return aidbg_tid();}return -1;}"""
# The service advances completed_checks only after check_site returns. One
# complete scan before printing and a volatile load after resumption bracket
# a real hit, even if the server defers read slices during that hit.
READER="""#include <stdio.h>
extern Port ports[343];
extern volatile unsigned completed_checks;
int main(void) {
    unsigned scans=0;
    do {
        unsigned sum=0;
        for (unsigned i=0; i<343; ++i)
            if (ports[i].ready) sum+=ports[i].id;
        if (sum!=39066) return -1;
        if (++scans==1) puts("scanning");
    } while (completed_checks<%d);
    return 39066;
}"""
STAGES=("parse_us","lower_us","optimize_us","emit_us","resolve_us","types_us","queries","names","fields","alignments")
FIELDS=("script_id","compile_us","vm_us","map_us","bind_us","reads","bytes","shared_read","shared_written")


def metrics(page):
    return {k:page[k] for k in FIELDS}


def hit_stops(audit,sid):
    """Pair actual stop/resume events separately from task release bookkeeping."""
    active={}
    stops=[]
    for row in audit:
        identity=row.get("identity")
        if row["event"]=="thread":
            state=row["state"]
            if state=="stopped":
                active[identity]=(row["us"],None)
            elif state in ("resumed","exited","detached","listening","vanished"):
                start,hit=active.pop(identity,(None,None))
                if hit is not None:
                    assert state=="resumed",row
                    stops[hit]=row["us"]-start
        if row["event"]=="c_hit" and row["script"]==sid and row["state"]=="observed":
            assert identity in active,row
            start,hit=active[identity]
            assert hit is None
            active[identity]=(start,len(stops))
            stops.append(None)
    assert all(t is not None and t>=0 for t in stops),stops
    return stops


def arm_reader(c,index):
    page=c.c(READER%(index+1),result_wait_ms=0)
    deadline=time.monotonic()+4
    while time.monotonic()<deadline:
        assert not page["terminal"],page
        if output(page)=="scanning\n":
            return page["script_id"]
        time.sleep(.001)
        page=c.wait(page["script_id"],result_wait_ms=0)
    raise AssertionError(("missing first scan",page))


def heartbeat_gap(app):
    app.app.stdin.write(b"g")
    return int(app.line())


def high_water_kib(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmHWM:"):
            return int(line.split()[1])
    return None


def run(args,index,concurrent=False):
    samples=[]
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        with session(args.bins,args.fixture,root) as (c,app):
            def measured(kind,source,rc,**options):
                start=time.perf_counter_ns()
                page=c.c(source,**options)
                wall=(time.perf_counter_ns()-start)//1000
                assert_rc(page,rc)
                samples.append(dict(kind=kind,wall_us=wall,**metrics(page)))
                return page
            peaks={"attach":high_water_kib(app.server_pid)}
            heartbeat=app.send()[1]
            for i in range(args.arrays):
                kind="array_first" if i==0 else "array"
                if args.types_only:
                    measured(kind,"extern Port ports[343];int main(){return sizeof ports;}",5488)
                else:
                    page=measured(kind,ARRAY,0)
                    assert output(page)=="sum=39066\n" and page["reads"]==1 and page["bytes"]==5488,page
                    volatile=measured("volatile",ARRAY.replace("extern Port","extern volatile Port"),0)
                    assert output(volatile)=="sum=39066\n" and volatile["reads"]==572,volatile
            peaks["arrays"]=high_water_kib(app.server_pid)
            if not args.types_only:
                heartbeat_gap(app)
                before=app.send()[1]
                arm_start=time.perf_counter_ns()
                ready=c.c(HIT%(args.hits,args.hits),until="armed")
                arm_us=(time.perf_counter_ns()-arm_start)//1000
                assert ready["status"]=="armed",ready
                sid=ready["script_id"]
                readers=[]
                requests=[]
                for n in range(args.hits):
                    if n and args.interval_ms:time.sleep(args.interval_ms/1000)
                    if concurrent:
                        readers.append(arm_reader(c,n))
                    start=time.perf_counter_ns()
                    actual=app.send(b"h")[0]
                    requests.append((time.perf_counter_ns()-start)//1000)
                    assert actual==n+1,(actual,n)
                    if concurrent:
                        scanned=c.wait(readers[-1],result_wait_ms=3000)
                        assert_rc(scanned,39066)
                        assert scanned["reads"]>=2 and output(scanned)=="scanning\n",scanned
                done=c.wait(sid,result_wait_ms=3000)
                gap=heartbeat_gap(app)
                advances=app.send()[1]-before
                if (args.hits-1)*args.interval_ms>=50:
                    assert advances>0,("heartbeat stalled during observation",sid)
                assert_rc(done,sum((37,42)[i] if i<2 else i for i in range(args.hits)))
                assert done["hits"]["delivered"]==done["hits"]["observed"]==args.hits,done
                registers=done["hits"]["register_values"]
                frames=done["hits"]["frame_values"]
                assert registers+frames==2*args.hits,done
                samples.append(dict(kind="watch_reader" if concurrent else "watch",arm_us=arm_us,
                                    trigger_us=requests,reader_ids=readers,max_gap_us=gap,beats=advances,
                                    install_us=done["pauses"]["install_us"],register_values=registers,
                                    frame_values=frames,remove_us=done["pauses"]["remove_us"],**metrics(done)))
                for _ in range(4):
                    page=measured("pause",PAUSE%app.pid,app.pid)
                    samples[-1]["pause_us"]=page["pauses"]["total_us"]
                for kind in ("native_first","native"):
                    page=measured(kind,NATIVE,42,tid=app.pid)
                    assert page["calls"]["returned"]==1 and page["shared_written"]>0,page
            app.progress()
            beats=app.send()[1]-heartbeat
            assert beats>0 and not c.tool("status")["paused_threads"]
            peaks["finish"]=high_water_kib(app.server_pid)
        audit=events(root/"events.jsonl")
    for item in samples:
        sid=item["script_id"]
        compiled,=[e for e in audit if e["event"]=="c_compile" and e["script"]==sid]
        finished,=[e for e in audit if e["event"]=="c_execution" and e["script"]==sid and e["state"]=="completed"]
        item.update({k:compiled[k] for k in STAGES})
        item["logical_reads"]=finished["logical_reads"]
        if item["kind"] in ("array_first","array","volatile") and not args.types_only:
            assert item["logical_reads"]==572,item
            memory=[r for r in audit if r["event"]=="memory" and r.get("call")==finished["call"]]
            assert all(not r["write"] for r in memory)
            assert len(memory)==item["reads"] and sum(r["length"] for r in memory)==item["bytes"],item
        if item["kind"] in ("watch","watch_reader"):
            stops=hit_stops(audit,sid)
            releases=[e["elapsed_us"] for e in audit if e["event"]=="c_hit" and e["state"]=="released" and e["script"]==sid]
            assert len(stops)==len(releases)==args.hits,(stops,releases)
            if item["reader_ids"]:
                observed=[e["us"] for e in audit if e["event"]=="c_hit" and e["state"]=="observed" and e["script"]==sid]
                assert len(observed)==len(item["reader_ids"])==args.hits
                spans=[]
                for reader,hit in zip(item["reader_ids"],observed):
                    begin,end=[e for e in audit if e["event"]=="c_execution" and e["script"]==reader]
                    assert begin["state"]=="started" and end["state"]=="completed"
                    reads=[e["us"] for e in audit if e["event"]=="memory" and e.get("call")==end["call"]]
                    assert len(reads)==end["reads"] and min(reads)<=hit<=max(reads),(begin,hit,end,reads)
                    spans.append((begin["us"],hit,end["us"],len(reads)))
                item["overlap"]=spans
            item.update(first_us=releases[0],repeat_us=releases[1:],
                        middle_stop_us=stops[1:-1],last_stop_us=stops[-1],
                        first_stop_us=stops[0],repeat_stop_us=stops[1:])
    return dict(index=index,arch=platform.machine(),sizes=args.sizes,hashes=args.binary_hashes,server_hwm_kib=peaks,
                interval_ms=args.interval_ms,heartbeat_delta=beats,samples=samples)


def summary(rounds):
    print(rounds[0]["arch"],rounds[0]["sizes"],"bytes")
    for phase in ("attach","arrays","finish"):
        values=[r.get("server_hwm_kib",{}).get(phase) for r in rounds]
        if all(v is not None for v in values):
            print("server peak KiB",phase,"median/max",statistics.median(values),max(values))
    for kind in dict.fromkeys(item["kind"] for row in rounds for item in row["samples"]):
        entries=[s for row in rounds for s in row["samples"] if s["kind"]==kind]
        fields=[]
        for metric in ("wall_us","compile_us","bind_us","map_us","vm_us","logical_reads","reads","bytes",
                       "install_us","remove_us","first_us","repeat_us","first_stop_us","repeat_stop_us","pause_us",
                       "middle_stop_us","last_stop_us","arm_us","trigger_us","max_gap_us","register_values","frame_values"):
            data=sorted(v for item in entries if metric in item for v in (item[metric] if isinstance(item[metric],list) else [item[metric]]))
            if data:fields.append(f"{metric}={statistics.median(data):g}/{data[math.ceil(.95*len(data))-1]}")
        if kind=="watch_reader":
            fields.append("bracketed_hits="+str(sum(len(item["overlap"]) for item in entries)))
        print(kind,"median/p95"," ".join(fields))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("bins",type=Path)
    p.add_argument("fixture",type=Path)
    p.add_argument("report",type=Path)
    p.add_argument("--rounds",type=int,default=15)
    p.add_argument("--hits",type=int,default=16)
    p.add_argument("--interval-ms",type=int,default=45,
                   help="Minimum interval between breakpoint triggers, 0 for an unpaced audit stress test")
    p.add_argument("--arrays",type=int,default=4)
    p.add_argument("--paired",action="store_true",
                   help="Run each round with and without an overlapping independent 343-entry scan, alternating order")
    p.add_argument("--types-only",action="store_true",
                   help="Isolate first and repeated type queries with no target reads")
    p.add_argument("--summarize",action="store_true")
    args=p.parse_args()
    if args.paired and args.types_only:
        p.error("--paired requires real target reads")
    args.bins,args.fixture=args.bins.resolve(),args.fixture.resolve()
    if not args.summarize:
        if args.hits>343 or (args.hits-1)*args.interval_ms>8000:
            p.error("choose up to 343 entries and leave at least two seconds of the group deadline for overhead")
        args.sizes={name:(args.bins/name).stat().st_size for name in ("aidbg","aidbg-server")}
        if min(args.rounds,args.hits,args.arrays)<1 or args.interval_ms<0:
            p.error("use positive rounds, hits and arrays with a nonnegative interval")
        args.binary_hashes={name:hashlib.sha256(path.read_bytes()).hexdigest()
                            for name,path in (("aidbg",args.bins/"aidbg"),
                                              ("aidbg-server",args.bins/"aidbg-server"),("fixture",args.fixture))}
        with args.report.open("w") as f:
            for i in range(args.rounds):
                pair=(False,True) if i%2==0 else (True,False)
                for reader in (pair if args.paired else (False,)):
                    row=run(args,i,reader)
                    print(json.dumps(row),file=f,flush=True)
                print("round",i+1,flush=True)
    summary([json.loads(line) for line in args.report.read_text().splitlines()])


if __name__=="__main__":
    main()
