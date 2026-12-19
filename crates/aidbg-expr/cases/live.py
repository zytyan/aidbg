"""Optional real-project regression. Pass the cache prepared by tests/real-projects/live."""
from contextlib import ExitStack
from types import SimpleNamespace
import json, os, sys, subprocess, tempfile, time
from pathlib import Path
from statistics import median
from compare import Client, BIN, ROOT, wait_for_socket, evaluate, logs
sys.path.insert(0,str(ROOT/'tests/real-projects/live'))
from run import Lab, CASES

def check(client,lab):
    target='worker' if lab.case=='N02' else 'cache'
    client.tool("attach",pid=lab.pids[target],scratchpad=False)
    def read(command):
        result=evaluate(client,command)
        print(command,'=>',result[:220],flush=True)
        assert not result.startswith("ERROR"), result
        lab.check()
        return result
    try:
        if lab.case=="N02":
            # M103 used to exhaust the read budget. Re-evaluate on the same
            # image and check the actual peer, without timing MCP transport.
            history = Path(__file__).with_name('observed.tsv').read_text().splitlines()
            command = next(row.split('\t')[5] for row in history if row.startswith('M103\t'))
            assert command.startswith('p ') and command.endswith('->peer[2]')
            expr = command[2:] + '.max_conns'
            sample = client.script(f'''
const t = dbg.thread(dbg.pid);
for (let i = 0; i < 6; i++) {{
    const start = dbg.monotonicMs();
    const value = (await t.eval({json.dumps(expr)})).value;
    console.log(String(value), dbg.monotonicMs() - start);
}}
''', result_wait_ms=8000)
            rows = logs(sample)
            assert len(rows) == 6 and all(row[0] == '1' for row in rows), sample
            print('M103 first / repeated field read median (ms)', rows[0][1], median(row[1] for row in rows[1:]))
            lab.check()
            read("info types ^ngx_http_upstream_srv_conf_t$")
            read("ptype /o ngx_http_upstream_srv_conf_t")
            assert "ngx_cycle_s" in read("ptype ngx_cycle")  # M449, variable not type
            assert logs(client.script('console.log(m.fromDwarf("ngx_http_upstream_srv_conf_t").$size);',result_wait_ms=8000))==[[120]]
            assert read("p ngx_http_module.index")=="7"
            assert read("p ngx_http_module.index + ngx_http_module.index")=="14"
            assert read('printf "%u %u", ngx_http_module.index, ngx_http_upstream_module.ctx_index')=="7 2"
            assert read("p ngx_http_upstream_module.ctx_index")=="2"
            prefix=("set $ctx=(ngx_http_conf_ctx_t*)ngx_cycle->conf_ctx[ngx_http_module.index]; "
                    "set $um=(ngx_http_upstream_main_conf_t*)$ctx->main_conf[ngx_http_upstream_module.ctx_index]; ")
            assert int(read(prefix+"p $um->upstreams.nelts"))>0
            prefix+=("set $uscf=((ngx_http_upstream_srv_conf_t **)$um->upstreams.elts)[0]; "
                     "set $peers=(ngx_http_upstream_rr_peers_t *)$uscf->peer.data; ")
            assert int(read(prefix+"p $peers->number"))==3
            # The next request should still have the typed nginx peer pointer.
            assert read("p $peers->number")=="3"
            assert read("p $peers->peer[2].max_conns")=="1"
            assert read("p $peers->peer[2].conns")=="1"
            assert read(prefix+'set $p=$peers->peer; printf "%u %u %u", $p->max_conns, $p->next->max_conns, $p->next->next->max_conns')=='1 1 1'
        else:
            assert read("p settings.reqs_per_event")=="4"
            assert read("p settings.reqs_per_event * 2 - settings.reqs_per_event")=="4"
            read("ptype /o conn")
            assert "conn" in read("ptype conns")  # M446
            # Verbatim scan from DS Flash. It should run across null slots and
            # leave the final index available to a later tool call.
            scan = read(r"""set $i=45
while $i<60
if conns[$i]
printf "idx=%d sfd=%d state=%d rbytes=%d rcurr-rbuf=%ld ev_flags=%d ev_events=%d\n", $i, conns[$i]->sfd, conns[$i]->state, conns[$i]->rbytes, conns[$i]->rcurr-conns[$i]->rbuf, conns[$i]->ev_flags, conns[$i]->event.ev_events
end
set $i=$i+1
end""")
            assert "idx=" in scan and "ev_events=" in scan and "Error:" not in scan, scan
            assert read("p $i")=="60"
            for i in range(3,64):
                if evaluate(client,f"p conns[{i}] != 0")=="1" and evaluate(client,f"p conns[{i}]->rbuf != 0")=="1":
                    read(f"set $i={i}; p conns[$i]->rcurr-conns[$i]->rbuf")
                    read(f"p (unsigned int)conns[{i}]->rbytes")
                    break
            else:raise AssertionError("no live connection")
    finally:
        client.tool("gdb",command="detach")
    time.sleep(.4)
    lab.finish()

def main(cache):
    with tempfile.TemporaryDirectory(prefix='expr-live-') as tmp:
        socket=tmp+'/expr.sock'
        server=subprocess.Popen([BIN/'aidbg-server','--socket',socket,'--listen','127.0.0.1:0','--state-dir',tmp])
        try:
            wait_for_socket(server,socket)
            os.environ['AIDBG_TRACER_PID']=str(server.pid)
            for case in ('N02','M02'):
                with ExitStack() as stack:
                    root=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="expr-service-")))
                    lab=Lab(SimpleNamespace(case=case,control=False,cache=cache),root,stack)
                    lab.start()
                    work=CASES[case](lab)
                    stack.callback(work.close)
                    next(work)
                    lab.check()
                    client=Client(BIN/'aidbg',socket,'integration-'+os.urandom(16).hex())
                    stack.callback(client.close)
                    check(client,lab)
        finally:
            server.terminate()
            server.wait(timeout=10)
if __name__=='__main__':main(Path(sys.argv[1]))
