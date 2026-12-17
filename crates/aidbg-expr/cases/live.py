"""Optional real-project regression. Pass the cache prepared by tests/real-projects/live."""
from contextlib import ExitStack
from types import SimpleNamespace
import os, sys, subprocess, tempfile, time
from pathlib import Path
from compare import Client, BIN, ROOT, wait_for_socket, evaluate, logs
sys.path.insert(0,str(ROOT/'tests/real-projects/live'))
from run import Lab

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
            read("info types ^ngx_http_upstream_srv_conf_t$")
            read("ptype /o ngx_http_upstream_srv_conf_t")
            assert logs(client.script('console.log(m.fromDwarf("ngx_http_upstream_srv_conf_t").$size);',result_wait_ms=8000))==[[120]]
            assert read("p ngx_http_module.index")=="7"
            assert read("p ngx_http_upstream_module.ctx_index")=="2"
            prefix=("set $ctx=(ngx_http_conf_ctx_t*)ngx_cycle->conf_ctx[ngx_http_module.index]; "
                    "set $um=(ngx_http_upstream_main_conf_t*)$ctx->main_conf[ngx_http_upstream_module.ctx_index]; ")
            assert int(read(prefix+"p $um->upstreams.nelts"))>0
            prefix+=("set $uscf=((ngx_http_upstream_srv_conf_t **)$um->upstreams.elts)[0]; "
                     "set $peers=(ngx_http_upstream_rr_peers_t *)$uscf->peer.data; ")
            assert int(read(prefix+"p $peers->number"))==3
            assert read(prefix+'set $p=$peers->peer; printf "%u %u %u", $p->max_conns, $p->next->max_conns, $p->next->next->max_conns')=='1 1 1'
        else:
            assert read("p settings.reqs_per_event")=="4"
            read("ptype /o conn")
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
                    client=Client(BIN/'aidbg',socket,'integration-'+os.urandom(16).hex())
                    stack.callback(client.close)
                    check(client,lab)
        finally:
            server.terminate()
            server.wait(timeout=10)
if __name__=='__main__':main(Path(sys.argv[1]))
