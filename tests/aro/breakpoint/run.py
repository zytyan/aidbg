"""Run an isolated, single-thread, software-breakpoint comparison over MCP."""
import argparse
import json
import math
import os
from pathlib import Path
import platform
import random
import subprocess
import sys
import tempfile
import time

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parents[1]))
from server_fixture import wait_for_socket
from session import Client, logs

CASES = ["empty", "ts_reg", "c_reg", "ts_one", "ts_field", "c_one", "ts_scan", "ts_loop", "c_scan"]
C_ARGS = {"reg": "{ seed, bias: 7 }", "one": "{ seed, packet }",
          "scan": "{ seed, count: 343, packet }"}


def source(case, count, detail=False):
    op = case.split("_")[-1]
    prepare = ""
    registers = """
        const r = await hit.thread.readRegisters();
        const packet = dbg.arch === "aarch64" ? r.x0 : r.rdi;
        const seed = Number(dbg.arch === "aarch64" ? r.x1 : r.rsi);
    """
    code = ""
    if case == "empty":
        registers = ""
        code = "const value = 1;"
    elif case == "c_recover":
        prepare = 'const sample = `' + (here/"reg.c").read_text() + '`;'
        code += """
        const args = seed === 100 ? { seed } : { seed, bias: 7 };
        let value = 0;
        try { value = await hit.thread.evalC(sample, args); }
        catch (e) {
            if (!String(e).includes("C_ARG_MISSING")) throw e;
            value = -1;
        }
        """
    elif case.startswith("c_"):
        prepare = 'const sample = `' + (here/(op+".c")).read_text() + '`;'
        code += 'const value = await hit.thread.evalC(sample, '+C_ARGS[op]+');'
    elif case == "ts_reg":
        code += 'const value = seed + 7;'
    elif case == "ts_one":
        code += 'const value = seed + dbg.memory.readUint32(packet + 4n);'
    elif case == "ts_field":
        prepare = 'const Port = m.fromDwarf("Port");'
        code += 'const value = seed + Port.at(packet).id.$read();'
    elif case == "ts_loop":
        prepare = 'const Port = m.fromDwarf("Port");'
        code += """
        let value = seed;
        for (let i=0; i<343; ++i) {
            const item = Port.at(packet + BigInt(i*16));
            if (item.ready.$read()) value += item.id.$read();
        }
        """
    elif case == "ts_scan":
        code += """
        const bytes = dbg.memory.readBytes(packet, 343 * 16);
        const ids = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        let value = seed;
        for (let i=0; i<343; ++i) {
            if (bytes[i*16+1] >> 3) value += ids.getUint32(i*16+4,true);
        }
        """
    else:
        raise ValueError(case)
    timing = ""
    if detail and case != "empty":
        prepare += "\nconst timings: number[] = [];"
        registers = "const start = dbg.monotonicMs();" + registers + "const ready = dbg.monotonicMs();"
        code += """
        const end = dbg.monotonicMs();
        timings.push(ready-start, end-ready);
        """
        timing = "console.log(JSON.stringify(timings));"
    return prepare + """
    const results: number[] = [];
    const done = createCompletion();
    const bp = dbg.softwareBreakpoint("hit", async hit => {
        try {
            """ + registers + code + """
            results.push(value);
            if (results.length === """ + str(count) + """) done.complete();
        } catch (e) {
            console.log("callback error", String(e));
            done.complete();
        }
    });
    try {
        dbg.benchArm();
        if (!await done.wait(5000)) throw Error("missing breakpoint");
    } finally { bp.remove(); }
    await sleep(5);
    console.log(JSON.stringify(results));
    console.log(dbg.benchStats());
    """ + timing


def expected(case,i):
    if case=="empty":
        return 1
    seed=100+i*3
    if case=="c_recover":
        return seed+7 if i else -1
    if case.endswith("reg"):
        return seed+7
    return seed + (39066 if case.endswith(("scan","loop")) else 37) + i


def negative(client):
    probe=source("c_one",3)
    for bad,reason in [
        (probe.replace("evalC(sample,", 'evalC(sample + String(seed),'),"C_NOT_PRECOMPILED"),
        (probe.replace("{ seed, packet }", "{ seed, pakcet: packet }"),"C_ARG_MISSING"),
        (probe.replace("{ seed, packet }", "{ seed, packet, extra: 1 }"),"C_ARG_UNKNOWN"),
        (probe.replace('aidbg_arg("seed")','aidbg_arg("wrong")'),"C_ARG_MISSING"),
        (probe.replace('aidbg_arg("seed")','aidbg_arg((const char *)0)'),"C_CHECK"),
    ]:
        reply=client.script(bad,invalid=True)
        assert reason in json.dumps(reply["result"]),reply
        assert not reply["paused_threads"] and not reply["signals"],reply
    for bad in ['{ seed: 1, bias: 0.5 }', '{ seed: 1, bias: 1n << 64n }', '{ seed: 1 }',
                '{ seed: 1, bias: -(1n << 63n) - 1n }', '{ seed: 1, bias: 9007199254740992 }']:
        probe='const sample = `'+(here/"reg.c").read_text()+'`;\n'
        reply=client.script(probe+'const args = '+bad+''';
        try { await dbg.thread(dbg.pid).evalC(sample, args); }
        catch (e) { console.log(String(e)); }
        ''')
        assert 'C_ARG_' in str(logs(reply)),reply


def edge_values(client):
    reply=client.script('const sample = `'+(here/"reg.c").read_text()+'''`;
        console.log(await dbg.thread(dbg.pid).evalC(sample, {bias:0n,seed:0xffff_ffff_0000_0007n}));
        console.log(await dbg.thread(dbg.pid).evalC(sample, {seed:-1, bias:2}));
    ''')
    assert logs(reply)==[[7],[1]],reply


def read_line(report,seq,count):
    deadline=time.monotonic()+4
    while time.monotonic()<deadline:
        line=report.readline()
        if line:
            kind,index,*values=line.split()
            assert kind==("bare" if not seq else "hit") and int(index)==seq and len(values)==count,line
            return list(map(int,values))
        time.sleep(0.001)
    raise RuntimeError(f"fixture no longer advancing after {seq} batches")


def benchmark(client, fixture, directory, args, output, round_id, rng):
    count=args.hits+1  # the final hit signals completion and is excluded from all timing
    go=directory/"go"
    report=directory/f"samples-{round_id}"
    resp=client.tool("run",path=str(fixture),arg=[str(go),str(report),str(count)],pause=False)
    assert not resp["paused_threads"],resp
    deadline=time.monotonic()+5
    while not report.exists() and time.monotonic()<deadline:
        time.sleep(.005)
    with report.open() as stream:
        bare=read_line(stream,0,count)
        if not round_id:
            negative(client)
            edge_values(client)
            assert not go.exists()
            print("compile-time rejections, runtime bounds and integer edges OK",flush=True)
        seq=0
        cases=list(args.cases)
        rng.shuffle(cases)
        for case in cases:
            script=source(case,count,args.detail)
            reply=client.script(script,result_wait_ms=10000)
            lines=logs(reply)
            assert not reply["paused_threads"] and not reply["signals"] and not reply["running_scripts"],reply
            detail=args.detail and case!="empty"
            assert len(lines)==2+int(detail) and all(len(row)==1 for row in lines),reply
            values,stat=[json.loads(row[0]) for row in lines[:2]]
            if detail:
                times=[round(n*1e6) for n in json.loads(lines[2][0])]
                assert len(times)==count*2 and min(times)>=0
                stat.update(registers=times[::2],payload=times[1::2])
            assert values==[expected(case,i) for i in range(count)],(case,values,reply)
            seq+=1
            wall=read_line(stream,seq,count)
            c=case.startswith("c_")
            assert len(stat["stop"])==count,(case,stat,wall)
            assert len(stat["compiled"])==stat["before"]==int(c),stat
            assert len(stat["vm"])==(count-int(case=="c_recover") if c else 0),stat
            if c:
                size={"c_reg":0,"c_one":16,"c_scan":5488,"c_recover":0}[case]
                assert all(n==size for _,n in stat["vm"]),stat
            record=dict(case=case,round=round_id,wall=wall,bare=bare,**stat)
            output.write(json.dumps(record,separators=(",",":"))+"\n")
            output.flush()
        # The same target must make progress without any callback after removal.
        go.write_text("1")
        after=read_line(stream,seq+1,count)
        status=client.tool("status")
        assert not any(status[k] for k in ("dropped_events","paused_threads","signals","event_queue_full")),status
        assert status["pending_events"]==count*len(cases),status
        assert len(after)==count
        if round_id%10==0: print("finished round",round_id+1,flush=True)
    reply=client.script('const sample = `'+(here/"reg.c").read_text()+'''`;
        console.log(await dbg.evalC(sample, {seed:1, bias:2}));
    ''')
    assert logs(reply)==[[3]],reply
    client.script("await dbg.kill();")


def run(args):
    with tempfile.TemporaryDirectory(prefix="aidbg-callback-") as tmp:
        directory=Path(tmp)
        fixture=directory/"fixture"
        subprocess.run(["g++","-std=c++17","-O1","-gdwarf-5",here/"fixture.cc","-o",fixture],check=True)
        socket=directory/"server.sock"
        with args.output.open("w") as output:
            server=subprocess.Popen([args.bin/"aidbg-server","--socket",socket,"--state-dir",tmp],
                env=dict(os.environ,AIDBG_MVP_ELF=str(fixture),AIDBG_MVP_GO=str(directory/"go")))
            client=None
            try:
                wait_for_socket(server,socket)
                client=Client(str(args.bin/"aidbg"),str(socket),os.urandom(20).hex())
                rng=random.Random(131)
                for i in range(args.rounds):
                    benchmark(client,fixture,directory,args,output,i,rng)
            finally:
                try:
                    if client: client.close()
                finally:
                    server.terminate()
                    server.wait(timeout=10)


def percentile(nums,q):
    return sorted(nums)[math.ceil(len(nums)*q)-1]/1000


def compare(rows):
    """Compare within each fixture, giving each round one vote."""
    cases={}
    for row in rows:
        cases.setdefault(row["case"],{})[row["round"]]=row["wall"]
    for c,ts in [("c_reg","ts_reg"),("c_one","ts_one"),("c_one","ts_field"),
                 ("c_scan","ts_scan"),("c_scan","ts_loop")]:
        if c not in cases or ts not in cases:
            continue
        rounds=sorted(cases[c].keys() & cases[ts].keys())
        print(f"{c} - {ts} paired median (us), C faster in rounds",end="")
        for tag,measure in [("first",lambda v:v[0]),("repeat",lambda v:sorted(v[1:-1])[(len(v)-3)//2])]:
            delta=[measure(cases[c][r])-measure(cases[ts][r]) for r in rounds]
            print(f"  {tag} {percentile(delta,.5):+.1f} ({sum(d<0 for d in delta)}/{len(rounds)})",end="")
        print()


def summary(path):
    rows=[json.loads(line) for line in path.read_text().splitlines()]
    detail=any("payload" in r for r in rows)
    print("microseconds P50/P95   target first    target repeat    trace first    trace repeat   compile+types   bound+VM",
          "  registers   payload first    payload repeat" if detail else "")
    for case in sorted({row["case"] for row in rows}):
        group=[r for r in rows if r["case"]==case]
        def pair(values):
            return "-" if not values else "/".join(f"{percentile(values,q):.1f}" for q in (.5,.95))
        stats=[]
        for key in ("wall","stop"):
            stats.extend((pair([r[key][0] for r in group]),pair([t for r in group for t in r[key][1:-1]])))
        stats.extend((pair([r["prepare"] for r in group if r["compiled"]]),
                      pair([t for r in group for t,_ in r["vm"][:-1]])))
        if detail:
            stats.extend((pair([t for r in group for t in r.get("registers",[])[:-1]]),
                          pair([r["payload"][0] for r in group if "payload" in r]),
                          pair([t for r in group for t in r.get("payload",[])[1:-1]])))
        print(f"{case:12} {len(group):3}"," ".join(f"{x:>16}" for x in stats))
    compare(rows)


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--rounds",type=int,default=40)
    ap.add_argument("--hits",type=int,default=32)
    ap.add_argument("--cases",nargs="+",choices=CASES+["c_recover"],default=CASES)
    ap.add_argument("--detail",action="store_true",help="extra clocks in TS, use in a separate run")
    ap.add_argument("--bin",type=Path,default=here.parents[2]/"target/aro-breakpoint/cargo"/(platform.machine()+"-unknown-linux-musl")/"release")
    ap.add_argument("--output",type=Path,default=Path(platform.machine()+".jsonl"))
    ap.add_argument("--summary",action="store_true")
    args=ap.parse_args()
    if not (2<=args.hits<=64 and args.rounds>=1): ap.error("invalid sample size")
    if not args.summary: run(args)
    summary(args.output)
