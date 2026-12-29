"""Exercise the production checker, script worker and engine on a disposable service."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import re
import select
import shutil
import signal
import subprocess
import tempfile
import time
from server_fixture import wait_for_socket
from session import Client, assert_rc, output

ON_STACK = "on_stack(1,2,3,4,5,6,7,8,9,10,11,12)"
ABI = """extern int on_stack(int,int,int,int,int,int,int,int,int,int,int,int);
int main(void){return """+ON_STACK+";}"
FLOAT = """extern double mix_fp(double,float,double,float,double,double,double,double,double,double);
int main(void){return mix_fp(1,2,3,4,5,6,7,8,9,10);}"""
ARRAY = r"""#include <stdio.h>
extern Port ports[343];
int main(void) {
    unsigned sum = 0;
    for (unsigned i = 0; i < 343u; ++i)
        if (ports[i].ready) sum += ports[i].id;
    printf("sum=%u\n", sum);
    return 0;
}"""
FILENAME = r"""#include <stdio.h>
extern int drv_cbb_get_optical_board_cfg_xml_filename(char *, unsigned int);
int main(void) {
    char name[64] = {0};
    int rc = drv_cbb_get_optical_board_cfg_xml_filename(name, sizeof name);
    if (rc != 0) {
        printf("get filename failed, rc=%d\n", rc);
        return rc;
    }
    printf("filename=%.64s\n", name);
    return 0;
}"""
OPTICAL = r"""#include <stdio.h>
typedef struct { unsigned int package_type, panel_port, lane_bit_map; } OptIf;
extern int drv_opt_get_present_status(unsigned int, const OptIf *, unsigned int *);
int main(void) {
    OptIf port = {15, 1, 0xffffffffu};
    unsigned int present = 0;
    int rc = drv_opt_get_present_status(0x01ffffu, &port, &present);
    if (rc != 0) {
        printf("get status failed, rc=%d\n", rc);
        return rc;
    }
    printf("present=%u\n", present);
    return 0;
}"""
ASYNC = r"""#include <stdio.h>
extern unsigned start_async(unsigned *);
extern unsigned wait_for_completion(void);
int main(void) {
    unsigned value = 37;
    if (!start_async(&value)) return 1;
    if (!wait_for_completion()) return 2;
    printf("value=%u\n", value);
    return 0;
}"""


TYPE_QUERIES=("ptype /o Packet", "ptype /o demo::Node", "whatis check_site", "whatis packet.port->id", "info scope check_site")

def packet_evidence(text):
    # GDB shows the declared storage type's byte size even for bitfields.
    fields=re.findall(r"/\*\s*\+?(\d+)(?::\s*(\d+))?\s*\|\s*(\d+)\s*\*/\s*([^;{}\n]+);",text)
    layout=[(int(off),int(bit) if bit else None,int(size),re.sub(r"\s+|demo::","",decl))
            for off,bit,size,decl in fields]
    sizes=re.findall(r"total size(?: \(bytes\))?:\s*(\d+)",text)
    assert "1-byte padding" in text and "2-byte hole" in text,text
    assert sizes and re.search(r"void\s*\(Port\s*\*\s*(?:item)?,\s*unsigned int(?: sequence)?\)",text),text
    assert re.search(r"(?m)^(?:type = )?unsigned int\s*$",text),text
    for arg in ("item","sequence"):
        assert re.search(rf"(?:argument|Symbol) {arg}\b",text),text
    return layout,list(map(int,sizes))

def native_gdb(executable):
    if not shutil.which("gdb"):
        print("No native gdb on this test host")
        return
    args = ["gdb", "-q", "-nx", "-batch"]
    for command in ("set debuginfod enabled off", "set confirm off",
                    *TYPE_QUERIES, "show architecture", "p check_site", "x/3i dispatch_check",
                    "b ready", "run",
                    "p "+ON_STACK, "p mix_fp(1,2,3,4,5,6,7,8,9,10)", "p calls", "continue"):
        args += ["-ex", command]
    out = subprocess.run(args+[executable], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, timeout=20, text=True)
    assert out.returncode == 0 and "$2 = 650" in out.stdout and "$3 = 55" in out.stdout and "$4 = 1" in out.stdout, out.stdout
    assert re.search(r"\$1 = \{void \(.+\)\} 0x[0-9a-f]+ <check_site",out.stdout),out.stdout
    assert ("aarch64" if platform.machine()=="aarch64" else "i386:x86-64") in out.stdout,out.stdout
    assert re.search(r"<dispatch_check[^>]*\+\d+>",out.stdout),out.stdout
    print(platform.machine(), "native GDB confirmed stack range, alignment, 12 integers and 10 FP arguments")
    return packet_evidence(out.stdout)


class API(Client):
    def __init__(self, bins, sock, audit, token, resume=False):
        self.bins,self.sock,self.token,self.root=bins,sock,token,audit.parent
        self.counter = 0
        self.process = subprocess.Popen([bins/"aidbg", "mcp", "--audit-log", audit], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        info = self.rpc("initialize", protocolVersion="2024-11-05", capabilities={},
                        clientInfo={"name":"extended-c","version":"1"})
        self.instructions = info["instructions"]
        self.write({"jsonrpc":"2.0","method":"notifications/initialized"})
        connected = self.rpc("tools/call", name="connect", arguments={
            "socket": str(sock), "session": token, "new_session": not resume, "output_format": "structured"})
        assert connected["structuredContent"]["resumed"] == resume, connected

    def reconnect(self):
        self.close()
        self.__init__(self.bins,self.sock,self.root/"resumed.jsonl",self.token,resume=True)

    def eval(self, src, expected, stream=None, *, thread=True):
        result = self.c(src, **({"tid": self.tid} if thread else {}))
        assert_rc(result, expected)
        if stream is not None:
            expected_streams = [("stdout",stream)] if isinstance(stream,str) else stream
            assert [(row["kind"],row["text"]) for row in result["records"]
                    if row["kind"] in ("stdout","stderr")] == expected_streams, result
        return result["script_id"]

    def rejects(self, src, code, *, thread=False):
        page = self.c(src, invalid=True, **({"tid": self.tid} if thread else {}))
        assert code in page["error"] and not page["calls"]["dispatched"], (src, page)
        assert page["phase"] == "failed" and page["restored"], page
        return page

class Fixture:
    def __init__(self, server, executable):
        self.executable = executable
        self.server_pid = server.pid
        self.app = subprocess.Popen([executable,str(server.pid)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,bufsize=0)
        self.pid = self.app.pid
        fields = self.line().split()
        assert fields[0]==b"ready",fields
        self.ports, self.word, self.base, self.size = [int(v,0) for v in fields[1:]]
        assert self.size==5488
        self.files = len(list(Path(f"/proc/{self.pid}/fd").iterdir()))
        self.status = self.send()

    def line(self):
        assert select.select([self.app.stdout],[],[],5)[0], ("fixture stalled",self.pid)
        data = self.app.stdout.readline()
        assert data,("fixture exited",self.app.poll())
        return data

    def send(self, cmd=b"?"):
        self.app.stdin.write(cmd)
        self.status = list(map(int,self.line().split()))
        assert len(self.status)==6 and self.status[3]==91, self.status
        return self.status

    def progress(self, interval=.025):
        start = self.send()[1]
        time.sleep(interval)
        assert self.send()[1]>start, ("worker stopped",self.status)

    def maps(self):
        return [line for line in Path(f"/proc/{self.pid}/maps").read_text().splitlines()
                if "memfd:aidbg-c" in line or "/dev/shm/aidbg-c-" in line]

    def clean(self, *, retained=False):
        assert len(self.maps())==(5 if retained else 0),self.maps()
        assert len(list(Path(f"/proc/{self.pid}/fd").iterdir())) == self.files
        assert "TracerPid:\t0\n" in Path(f"/proc/{self.pid}/status").read_text()
        self.progress()

    def close(self):
        if self.app.poll() is None:
            self.app.kill()
        self.app.wait(timeout=5)


@contextmanager
def session(bins, executable, root, *, scratch=True, trace=None, retained=False, env=None):
    sock=root/"session.sock"
    token=os.urandom(24).hex()
    cmd=[bins/"aidbg-server","--socket",sock,"--state-dir",root]
    if trace:
        # -D keeps the same server pid. The fixture grants ptrace to that pid only.
        cmd=["strace","-D","-qq","-f","-s","32","-o",trace,"-e",
             "trace=ptrace,process_vm_readv,process_vm_writev",*cmd]
    server=subprocess.Popen(cmd,env=env)
    try:
        wait_for_socket(server,sock)
        audit=root/"events.jsonl"
        c=API(bins,sock,audit,token)
        c.server=server
        app=Fixture(server,executable)
        try:
            app.progress()
            c.tool("attach",pid=app.pid,scratchpad=scratch)
            c.tid = app.pid
            app.progress()
            yield c,app
            status=c.tool("status")
            assert not status["paused_threads"]
            if retained:
                assert (status["session"].get("target") or {}).get("pid")!=app.pid,status
            elif status["session"]["target"]["state"]!="core":
                c.gdb("detach")
            app.clean(retained=retained)
            app.app.stdin.write(b"q")
            assert app.app.wait(timeout=3)==0
        finally:
            c.close()
            app.close()
    finally:
        server.terminate()
        server.wait(timeout=5)
def check_abi(c,app):
    start=app.send()[2]
    c.eval(ABI,650)
    c.eval(FLOAT,55)
    c.gdb(f"thread {app.pid}")
    call = c.tool("gdb", command="call "+ON_STACK)
    assert "650" in str(call["output"]), call
    assert app.send()[2]==start+2
    assert not app.maps()
    for site,cmd in [("canary_site",b"z"),("low_stack_site",b"s")]:
        src = '#include <aidbg.h>\n' + ABI.replace("return "+ON_STACK+";",
            f'aidbg_listen {{ aidbg_breakpoint("{site}"){{return {ON_STACK};}} aidbg_timeout(3000ms) {{ break; }} }}return -1;')
        probe=c.c(src,tid=app.pid,until="armed")
        assert probe["status"]=="armed",probe
        assert app.send(cmd)[2]==start+3
        result=c.wait(probe["script_id"])
        if cmd==b"z":
            assert_rc(result,650)
        else:
            assert "C_NATIVE_STACK" in result["error"] and "not started" in result["error"],result
        assert result["restored"]
    c.eval("extern int running_tid(void); int main(void){return running_tid();}",app.pid)
    app.progress()
    print("Native stack, ABI arguments, canaries, guard page refusal and explicit TID passed")

def read_audit(path,*resumed):
    """Read raw client streams, including the consecutive streams in --audit.

    This fixture always starts at sequence one. A new client replays the
    engine ring. The entire earlier prefix must still be there, unchanged.
    """
    previous=[]
    errors=[]
    for part in (path,*resumed):
        last=None
        rows=[]
        for item in map(json.loads,part.read_text().splitlines()):
            kind=item["kind"]
            if (kind=="start")!=(last is None or last=="end"):
                errors.append(f"invalid audit boundary {last} -> {kind}")
            last=kind
            if kind=="engine":
                row=item["data"]
                expected=len(rows)+1
                if row["seq"]!=expected and len(errors)<3:
                    errors.append(f'expected seq {expected}, got {row["seq"]} ({row["event"]})')
                rows.append(row)
            elif kind=="gap":
                errors.append(f'gap={item["data"]}')
            elif kind=="end":
                if not rows:
                    errors.append("empty engine stream")
                if rows[:len(previous)]!=previous:
                    errors.append(f"reconnect did not replay the first {len(previous)} events exactly")
                previous,rows=rows,[]
        if last!="end":
            errors.append(f"missing end, last={last}, rows={len(rows)}")
            if rows:previous=rows
    return previous,errors


def events(path,*resumed):
    rows,errors=read_audit(path,*resumed)
    if errors:
        raise AssertionError(f"incomplete audit {path}: {errors}")
    return rows
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("binaries",type=Path)
    parser.add_argument("executable",type=Path)
    parser.add_argument("--abi",action="store_true")
    parser.add_argument("--gdb",action="store_true")
    parser.add_argument("--audit",type=Path,
        help="Save both raw client streams in order, including replayed events after reconnect")
    parser.add_argument("--trace",action="store_true")
    args=parser.parse_args()
    bins,executable=args.binaries.resolve(),args.executable.resolve()
    reference=native_gdb(executable) if args.gdb else None
    with tempfile.TemporaryDirectory(prefix="aidbg-ext-") as tmp:
        root=Path(tmp)
        try:
            if not args.abi:
                with tempfile.TemporaryDirectory(prefix="aidbg-private-") as trial:
                    env=dict(os.environ,AIDBG_LISTEN_TIMEOUT_MS="80")
                    with session(bins,executable,Path(trial),scratch=False,env=env) as (c,app):
                        quiet=c.c('int main(){aidbg_listen(once){aidbg_breakpoint("check_site"){return -1;}}return 42;}')
                        assert_rc(quiet,42)
                        assert quiet["records"][0]["remaining_ms"]==80 and quiet["elapsed_ms"]>=80,quiet
                        check_private(c,app)
            with session(bins,executable,root) as (c,app):
                check_abi(c,app)
                if not args.abi:
                    check_live(c,app)
                    check_library(c,app)

                    check_debug_init(c,app)
                    check_controls(c,app)
                    check_workflow(c,app)
                    check_event_examples(c,app,reference)
                    check_breakpoint_scopes(c,app)
                    check_safety(c,app)
                    check_output(c,app)
                    check_definitions(c,app)
                    check_live_boundaries(c,app)
                    check_cancel(c,app)
                    check_pause(c,app)
                    check_pause_locals(c,app)
                    check_observers(c,app)
            if args.trace and not args.abi:
                check_transfers(bins,executable,root)
        finally:
            if args.audit:
                with args.audit.open("xb") as out:
                    for f in (root/"events.jsonl",root/"resumed.jsonl"):
                        if f.exists(): out.write(f.read_bytes())

def check_private(c,app):
    count=app.send()[2]
    # A copy, a local array and conditional strings all used to demand a
    # mapping. Neither a reader nor an all-thread observer needs one.
    src=r'''#include <stdio.h>
        extern Packet packet;
        int main(void){
            Packet copy=packet;
            unsigned ids[2]={copy.id,copy.port->next->id};
            printf("%s %u\n",ids[0]>100 ? "above" : "ok",ids[0]);
            return ids[0]+ids[1];
        }'''
    watch=c.c('''#include <aidbg.h>
        int main(void) {
            unsigned seq[2]={0};
            int n=0;
            aidbg_listen {
                aidbg_breakpoint("check_site") {
                    target_local item;
                    target_local sequence;
                    Port *next=item->next;
                    if (!next || next->id!=sequence+1) return -2;
                    seq[n++]=sequence;
                    if (n==2) return seq[0]+seq[1];
                }
                aidbg_timeout(4000ms) { break; }
            }
            return -1;
        }''',until="armed")
    assert watch["status"]=="armed" and watch["role"]=="observer",watch
    assert watch["records"][0]["remaining_ms"]==4000,watch
    reader=c.c(src)
    assert_rc(reader,165)
    assert reader["role"]=="reader" and output(reader)=="above 123\n",reader
    app.send(b"B")
    result=c.wait(watch["script_id"])
    assert_rc(result,3)
    assert result["hits"]["delivered"]==2,result
    for page in [reader,result]:
        assert page["tid"] is None and page["map_us"]==page["shared_read"]==page["shared_written"]==0,page
        assert not page["calls"]["dispatched"] and page["restored"],page
    c.eval("int main(){char x[8]={0};return *x;}",0,thread=False)
    c.eval(src,165,"above 123\n",thread=True)
    # A thread filter must never turn local operations into real libc calls.
    for kwargs in ({},{"tid":app.pid}):
        local=c.c(r'''#include <string.h>
            #include <stdio.h>
            #include <unistd.h>
            #include <time.h>
            #include <stdlib.h>
            extern unsigned target_word;
            int main(void) {
                char buf[12];
                struct timespec now, interval={0,1000000};
                if(clock_gettime(CLOCK_MONOTONIC,&now) || nanosleep(&interval,0))return -1;
                if(sleep(0) || usleep(5000) || time(NULL)<=0)return -2;
                int n=snprintf(buf,sizeof buf,"x=%u",target_word);
                if(n!=4 || strlen(buf)!=4 || strcmp(buf,"x=91") || strncmp(buf,"x",1))return -3;
                return atoi(strchr(buf,'=')+1);
            }''',**kwargs)
        assert_rc(local,91)
        assert local["role"]=="reader" and local["elapsed_ms"]>=6,local
        assert local["shared_read"]==local["shared_written"]==local["map_us"]==0,local
        assert not local["calls"]["dispatched"] and not local["pauses"]["new_stops"],local
    c.rejects('#include <stdlib.h>\nint main(){return aidbg_run_in_target(atoi("37"));}',"C_THREAD_REQUIRED")
    c.rejects("int main(){static int keep=1;return keep;}","C_SHARED_UNAVAILABLE")
    c.rejects(FILENAME,"C_THREAD_REQUIRED")
    assert not app.maps() and app.send()[2]==count
    app.progress()
    print("Private reader and all-thread observer ran together without a scratchpad or mapping")


def check_library(c,app):
    count=app.send()[2]
    # A local result can be a pointer into shared script storage. The C
    # argument and the explicit outer target call each run exactly once.
    page=c.c(r'''#include <string.h>
        #include <stdlib.h>
        extern int take_literal(const char *);
        int main(void) {
            char text[]="name=aidbg"; int i=0;
            if (!aidbg_run_in_target(take_literal(strchr(text+i++,'=')+1)))return -1;
            return i+atoi("4")+aidbg_run_in_target(atoi("37"));
        }''',tid=app.pid)
    assert_rc(page,42)
    assert page["calls"]["dispatched"]==page["calls"]["returned"]==2,page
    if platform.libc_ver()[0]=="glibc":
        # Exercise the loader's actual choice, never call an IFUNC resolver as
        # the declared function. A definition with no bound slot must fail.
        page=c.c('extern int fixture_sum(int); int main(){return aidbg_run_in_target(fixture_sum(25));}',tid=app.pid)
        assert_rc(page,42)
        assert page["calls"]["dispatched"]==page["calls"]["returned"]==1,page
        # The selected implementation, chosen_sum(int), has DWARF.
        c.rejects("extern double fixture_sum(double); int main(){return fixture_sum(1.0);}","C_ABI",thread=True)
        c.rejects("extern int fixture_unused(int); int main(){return fixture_unused(1);}","IFUNC",thread=True)
        page=c.c(r'''#include <string.h>
            int main(void){
                char buf[8]={0};
                if (aidbg_run_in_target(memcpy(buf,"abc",4))!=buf) return 1;
                if (aidbg_run_in_target(strlen(buf))!=3) return 2;
                if (aidbg_run_in_target(strcmp(buf,"abc"))) return 3;
                return aidbg_run_in_target(strncmp(buf,"ab!",2));
            }''',tid=app.pid)
        assert_rc(page,0)
        assert page["calls"]["dispatched"]==page["calls"]["returned"]==4,page
    for body in ['snprintf((char *)&target_word,4,"abc");',
                 'strcpy((char *)&target_word,"ab");',
                 'clock_gettime(CLOCK_MONOTONIC,(struct timespec *)&target_word);']:
        src='#include <stdio.h>\n#include <string.h>\n#include <time.h>\nextern unsigned target_word; extern unsigned record_count(void); int main(){char tmp[8]; record_count();'+body+'return tmp[0];}'
        c.rejects(src,"C_WRITE_DENIED",thread=True)
    c.rejects('extern int missing_forced(int); int main(){return aidbg_run_in_target(missing_forced(1));}',"C_BIND",thread=True)
    c.rejects('#include <unistd.h>\nint main(){volatile unsigned n=11;return sleep(n);}',"C_LIMIT")
    sid=c.c('#include <unistd.h>\nint main(){sleep(9);return 1;}',result_wait_ms=0)["script_id"]
    await_phase(c,sid,"sleeping")
    app.progress()
    c.tool("script_cancel",script_id=sid)
    result=c.wait(sid,result_wait_ms=2000)
    assert result["phase"]=="cancelled" and result["restored"] and not result["calls"]["dispatched"],result
    assert app.send()[2]==count
    app.progress()
    print("VM libc, cancellable sleep, checked destinations and per-call target binding passed")


def check_debug_init(c,app):
    start=app.send()[2]
    c.eval('''extern demo::Node ports[343]; int main(){
        unsigned tail=ports[1].id;
        demo::Node item={3,7,5,9,0};
        Port partial={.id=5,.kind=1};
        return tail+item.kind+item.flags+item.ready+item.id+partial.kind+partial.id+partial.ready;
    }''',72)
    c.eval('int main(){struct OptIf p={15u,1u,0xffffffffu};return p.package_type+p.panel_port+(p.lane_bit_map==~0u);}',17)
    c.eval('int main(){OptIf zero{}, p{15u,1u,0xffffffffu};return zero.package_type+p.package_type+p.panel_port+(p.lane_bit_map==~0u);}',17,thread=False)
    c.eval('int main(){struct OptIf p; p.package_type=15; p.panel_port=1; return p.package_type+p.panel_port;}',16)
    c.eval("int main(){struct Packet p={'A',42,0};return p.tag+p.id;}",107)
    c.eval("int main(){static OptIf p={.panel_port=2}; return p.panel_port;}",2,thread=False)
    c.eval("int main(){return ((struct OptIf){.lane_bit_map=10,.package_type=1}).lane_bit_map;}",10)
    c.eval("int plus(const demo::Node *p){return p->id+1;} extern demo::Node ports[343]; int main(){return plus(ports);}",38,thread=False)
    c.eval("int plus(const demo::Node *p){return p->id+1;}",None,thread=False)
    c.eval("extern demo::Node ports[343];int main(){return plus(ports+1);}",43,thread=False)
    c.rejects('#include <stdlib.h>\nint main(){unsigned *p=malloc(4); *p=37; return 0;}',"pass &value",thread=True)
    assert app.send()[2]==start
    # DS used the actual DWARF tag without restating the C layout.
    c.eval('''extern int drv_opt_get_present_status(unsigned, const struct OptIf *, unsigned *);
        int main(void){
            struct OptIf p={15u,1u,0xffffffffu};
            unsigned present=0;
            int rc=drv_opt_get_present_status(0x01ffffu,&p,&present);
            if (rc==0) printf("present=%u",present);
            return rc;
        }''',0,"present=1")
    assert app.send()[2]==start+1
    c.eval("struct LocalPair {unsigned z, a; };",None,thread=False)
    c.eval('int main(){LocalPair pair={7,2};return pair.z+pair.a*10;}',27,thread=False)
    print("DWARF positional initialization, named writes and one native call passed")


def check_live(c,app):
    c.eval(ARRAY,0,"sum=39066\n",thread=False)
    c.eval(ARRAY.replace("extern Port","extern volatile Port"),0,"sum=39066\n",thread=False)
    c.eval('extern "C++" std::vector<int> ids; int main(void){return sizeof ids + _Alignof(ids);}',32,thread=False)
    c.eval('extern demo::Node ports[343]; extern const std::vector<int> ids; int main(){return ports[0].id+sizeof ids;}',61,thread=False)
    c.eval('''typedef demo::Node PortAlias;
        extern demo::Node ports[343];
        int main(void) {
            const demo::Node *p=(const demo::Node *)&ports[0];
            return sizeof(std::vector<int>) + p->next->id;
        }''',66,thread=False)
    c.eval('typedef demo::Node PortAlias; int main(){return sizeof(PortAlias);}',16,thread=False)
    c.rejects('int main(){return sizeof(demo::NoSuchClass);}',"C_TYPE")
    c.eval(f'extern "C++" const demo::Node table[343]@{app.executable.name}+0x{app.ports-app.base:x}; int main(void){{return table[0].id+table[1].id;}}',79,thread=False)
    c.eval(f'''#define NODE demo::Node
        #define AT_PORTS @{app.executable.name}+0x{app.ports-app.base:x}
        #define INDEX 1
        extern const NODE table[343] AT_PORTS;
        int main(void){{return table[INDEX].id;}}''',42,thread=False)
    c.eval('extern struct Mixed mixed[343]; int main(){return mixed[0].id+mixed[0].flag+mixed[0].flag;}',45,thread=False)
    # A field which was never requested from the lazy type provider must
    # still prevent reading the whole array if that field is volatile.
    c.eval('extern struct Mixed mixed[343]; int main(){int n=0; for(int i=0;i<2;i++) n+=mixed[i].id; return n;}',79,thread=False)
    c.eval('extern unsigned status_words[47]; int main(){int n=0; for(int i=0;i<3;i++) n+=status_words[i]; return n;}',42,thread=False)
    c.eval('extern struct WideRow wide_rows[343]; int main(){int n=0; for(int i=342;i>=0;--i)n+=wide_rows[i].id;return n;}',343*171,thread=False)
    c.eval("extern struct Packet packet; int main(){return packet.id + packet.port->next->id;}",165,thread=False)
    c.eval(f"extern unsigned located@{app.executable.name}+0x{app.word-app.base:x}; int main(){{return located;}}",91,thread=False)
    assert not app.maps()
    # First use of persistent storage may set up a process mapping. No
    # thread filter or caller is implied. Subsequent readers stay private.
    c.eval("unsigned first_total=38;",None,thread=False)
    assert not app.maps()
    watch=c.c('''#include <aidbg.h>
        extern unsigned first_total;
        int main(void) {
            int first=0;
            aidbg_listen {
                aidbg_breakpoint("check_site") {
                    target_local sequence;
                    first_total+=sequence;
                    if (first) return first==aidbg_tid() ? -2 : first_total;
                    first=aidbg_tid();
                }
                aidbg_timeout(4000ms) { break; }
            }
            return -1;
        }''',until="armed")
    assert watch["status"]=="armed" and watch["role"]=="exclusive" and watch["tid"] is None,watch
    assert len(app.maps())==5
    # Both senders are created after the first mapping and probe setup.
    app.send(b"B")
    page=c.wait(watch["script_id"])
    assert_rc(page,41)
    assert page["hits"]["delivered"]==2 and page["shared_written"]>0,page
    assert page["restored"] and not page["calls"]["dispatched"] and page["tid"] is None,page
    read=c.c('extern Packet packet; int main(){Packet p=packet; return p.id;}')
    assert_rc(read,123)
    assert read["role"]=="reader" and read["shared_read"]==read["shared_written"]==read["map_us"]==0,read
    c.eval("extern unsigned first_total; int main(){return ++first_total;}",42,thread=False)
    c.tool("c_clear")
    c.eval(FILENAME,0,"filename=optics.xml\n")
    c.eval(FILENAME.replace("extern int", 'extern "C" int'),0,"filename=optics.xml\n")
    c.eval("#include <string.h>\n"+FILENAME.replace("char name[64] = {0};","char name[64]; memset(name, 0, sizeof name);"),0,"filename=optics.xml\n")
    c.eval(OPTICAL,0,"present=1\n")
    c.eval(OPTICAL.replace("typedef struct {","struct OptIf {").replace("} OptIf;","};"),0,"present=1\n")
    c.eval(ASYNC,0,"value=45\n")
    c.eval("extern Port *find_port(unsigned);int main(){return find_port(0)->next->id;}",42)
    c.eval('extern int take_literal(const char*);int main(){return take_literal("aidbg");}',1)
    app.send(b"1")
    c.eval(FILENAME,0,"filename="+"x"*64+"\n")
    app.send(b"2")
    c.eval(FILENAME,-3,"get filename failed, rc=-3\n")
    c.eval(OPTICAL,131074,"get status failed, rc=131074\n")
    app.send(b"0")
    app.progress()
    print("343 entries, DWARF, RVA, out parameters, async and literal storage passed")
def check_controls(c,app):
    count=app.send()[2]
    for code,source,thread in [
        ("C_MAIN_SIGNATURE","int main(int x){return x;}",False),
        ("C_THREAD_REQUIRED",FILENAME,False),
        ("C_THREAD_REQUIRED",ABI,False),
        ("C_WRITE_DENIED","extern unsigned target_word; int main(){int x[2]={0}; target_word=x[0];}",False),
        ("C_GLOBAL_EXISTS","unsigned target_word=999;",False),
        ("C_WRITE_DENIED","extern unsigned target_word; int main(){target_word=7;}",False),
        ("C_WRITE_DENIED","#include <string.h>\nextern unsigned target_word; int main(){memset(&target_word,0,sizeof target_word);}",True),
        ("C_WRITE_DENIED","extern unsigned target_word; extern unsigned record_count(void); int main(){unsigned *p=&target_word; record_count(); *p=7;}",True),
        ("C_STACK_OVERFLOW",f"extern unsigned record_count(void); int before_limit; int main(){{record_count();char space[{os.sysconf('SC_PAGE_SIZE')+1}];return space[0];}}",True),
        ("C_STATIC_FULL",f"unsigned char huge[{os.sysconf('SC_PAGE_SIZE')+1}];",False),
        ("C_ABI","extern double record_count(void); int main(){return record_count();}",True),
        ("C_ABI","extern unsigned add_to(char*,unsigned); int main(){char v=0;return add_to(&v,1);}",True),
        ("C_ABI","extern unsigned *read_heap(void); int main(){return read_heap()!=0;}",True),
        ("C_LOCATION_INVALID","extern unsigned data@none.so+0x100; int main(){return data;}",False),
    ]:
        c.rejects(source,code,thread=thread)
    c.eval("unsigned before_limit=1;",None,thread=False)
    assert app.send()[2]==count
    app.progress()
    print("Permission, signature, location, control and capacity refusals with no user calls")

def c_example(text,key):
    matches=[src for src in re.findall(r'```c\n(.*?)```',text,re.S) if key in src]
    assert len(matches)==1,(key,len(matches))
    return matches[0]

def check_workflow(c,app):
    intro=c.instructions
    assert "c_run" in intro and "script_run" not in intro
    assert 'until:"armed"' not in intro and 'aidbg_bt(3)' in intro
    assert "C++" not in intro and "PortLimits limits = {0};" in intro
    assert 'extern Port ports[];' in intro and 'c->state == conn_closed' in intro
    # Keep at least 70% of the default help in copyable examples.
    blocks=re.findall(r'^```(?:c)?\n(.*?)^```',intro,re.M|re.S)
    assert sum(len(block.encode()) for block in blocks)*10 >= len(intro.encode())*7
    assert all("int main(void)" in src for src in re.findall(r'```c\n(.*?)```',intro,re.S))
    [first]=re.findall(r'^c_run\(\{src:"([^"]+)"\}\)$',blocks[0],re.M)
    c.eval(first,123,thread=False)
    c.eval(c_example(intro,"extern Port ports[];"),0,"ready=229\n",thread=False)
    c.eval(c_example(intro,"conn_closed"),1,thread=False)
    c.rejects("extern Port ports[]; int main(void){return ports[343].id;}","C_BOUNDS")
    c.rejects("extern Port ports[]; int main(void){return sizeof ports;}","C_CHECK")
    before=app.send()[0]
    match=c_example(intro,"target_local sequence;")
    watch=c.c(match,until="armed")
    assert watch["status"]=="armed",watch
    sid=watch["script_id"]
    assert c.wait(sid,after=0,result_wait_ms=0)["records"][0]["kind"]=="armed"
    c.eval(ARRAY,0,"sum=39066\n",thread=False)
    app.send(b"h")
    if before%343 >= 2 and before%343%3 == 0:
        before+=1
        app.send(b"h")
    got=c.wait(sid)
    assert_rc(got,0)
    assert got["hits"]["listen_us"]>=got["hits"]["longest_us"]>0,got
    assert f"tid={app.pid} seq={before} id=" in output(got) and "timeout" not in output(got),got
    assert c.wait(sid)==got
    writer=c_example(intro,"aidbg_watchpoint(")
    wrong_width=writer.replace("before=%lu after=%lu","before=%u after=%u")
    refused=c.c(wrong_width,until="armed",invalid=True)
    assert "Use %lu" in refused["error"] and refused["pauses"]["install_us"]==0,refused
    before=app.send()[0]
    watch=c.c(writer,until="armed")
    assert watch["status"]=="armed",watch
    app.send(b"h")
    sample=c.wait(watch["script_id"])
    assert_rc(sample,0)
    assert f"before={before} after={before+1}" in output(sample) and "timeout" not in output(sample),sample
    for block in (match,writer):
        # A quiet service should follow only the timeout branch.
        src=re.sub(r", (3000|1000)\) \{", ", 75) {",block).replace("aidbg_timeout(3s)", "aidbg_timeout(75ms)")
        armed=c.c(src,until="armed")
        assert armed["status"]=="armed",armed
        page=c.wait(armed["script_id"])
        assert_rc(page,1)
        assert output(page)=="timeout\n" and page["restored"] and not page["hits"]["delivered"],page
        assert page["hits"]["listen_us"]>=70000 and page["hits"]["longest_us"]==0,page
    c.eval(c_example(intro,"aidbg_pause(one(").replace("3142",str(app.pid)),0,thread=False)
    limits=c_example(intro,"PortLimits limits")
    calls=app.send()[2]
    c.eval(limits,0,"index=1 value=5 max=4 over=1\n")
    c.eval(limits.replace("!= 42","!= 9999"),1,"no match\n")
    assert app.send()[2]==calls+1
    for section,count in [("guide",2),("c",3)]:
        text=c.text("docs",section=section)
        if section=="guide":
            assert limits in text
        src=c_example(text,'aidbg_breakpoint("ready")')
        group=c.c(src,until="armed")
        assert group["active"]["sites"]==["check_site","ready"],group
        for _ in range(count):
            app.send(b"h")
        page=c.wait(group["script_id"])
        assert_rc(page,0)
        assert page["hits"]["delivered"]==count and page["restored"] and not page["active"],page
    app.progress()
    print("Quick Start samples, live wait, independent reader and replay passed")

def check_event_examples(c,app,reference):
    commands="; ".join(TYPE_QUERIES)
    expected=([(0,None,1,"chartag"),(1,None,4,"unsignedintid"),(5,None,8,"Port*port"),
               (0,None,1,"unsignedcharkind"),(1,0,4,"unsignedintflags:3"),(1,3,4,"unsignedintready:5"),
               (4,None,4,"unsignedintid"),(8,None,8,"Node*next")],[14,16])
    if reference is not None: assert reference==expected,reference
    via_tool=c.gdb(commands)
    assert packet_evidence(via_tool)==expected,via_tool
    arch="aarch64" if platform.machine()=="aarch64" else "i386:x86-64"
    assert arch in c.gdb("show architecture; info threads")
    printed=c.gdb("ptype /o Packet; whatis packet; p sizeof(Packet); info scope check_site; p check_site")
    match=re.search(r"\{void \(Port \*item, unsigned int sequence\)\} (0x[0-9a-f]+) <check_site>",printed)
    assert match and c.gdb("p/x $").strip()==match[1],printed
    assert match[1] in c.gdb("info address check_site")
    assert c.gdb("p/x &check_site").strip()==match[1]
    assert c.gdb("p/x check_site").strip()==match[1]
    words=c.gdb("p/x status_words").strip()
    assert words.startswith("{") and words.endswith("}") and len(words.split(","))==47,words
    code=c.gdb("x/3i dispatch_check")
    rows=re.findall(r"(0x[0-9a-f]+) <dispatch_check(?:\+(0x[0-9a-f]+))?>",code)
    assert len(rows)==3 and not rows[0][1],code
    for address,offset in rows[1:]:
        assert int(address,16)-int(rows[0][0],16)==int(offset,16),code
        assert f"dispatch_check+{offset}" in c.gdb(f"info symbol {address}"),code
    page=c.c('#include <aidbg.h>\nint main(void){return aidbg_gdb("'+commands+'");}')
    assert_rc(page,0)
    assert packet_evidence(output(page))==expected,page
    assert not page["pauses"]["new_stops"] and not page["calls"]["dispatched"],page
    signals=c.gdb("info signals")
    assert re.search(r"SIGUSR1\s+10\s+caught\s+forward",signals),signals
    assert re.search(r"SIGKILL\s+9\s+default\s+kernel only",signals),signals
    signal=c.gdb("info signal SIGUSR1")
    assert "target_signal(SIGUSR1," in signal and "SIGUSR2" not in signal,signal
    page=c.c('#include <aidbg.h>\nint main(void){return aidbg_gdb("info signals 10");}')
    assert_rc(page,0)
    assert output(page).strip() in signal and not page["pauses"]["new_stops"],page
    # These standalone examples share the session's 100 ms/s stop budget.
    # Start a fresh window after the quick start and leave room for a full
    # 50 ms hit, including on slow runners. Never retry a failed example.
    app.progress(1.0)
    spent_us=0
    def check_progress(page):
        nonlocal spent_us
        hits,pauses=page["hits"],page["pauses"]
        spent_us+=hits["total_us"]+hits["filtered_us"]+hits["return_internal_us"]
        spent_us+=pauses["install_us"]+pauses["remove_us"]+pauses["total_us"]
        if spent_us>=40_000:
            app.progress(1.0)
            spent_us=0
        else:
            app.progress()

    # Use both real TIDs. One dispatch calls check_site, then a direct call
    # to check_site finishes the group.
    peer=next(t.name for t in Path(f"/proc/{app.pid}/task").iterdir() if t.name!=str(app.pid))
    src=c_example(c.instructions,"++dispatches").replace("3142, 3143",f"{app.pid}, {peer}")
    group=c.c(src,until="armed")
    assert group["active"]["sites"]==["dispatch_check","check_site"],group
    app.send(b"k")
    app.send(b"h")
    page=c.wait(group["script_id"])
    assert_rc(page,0)
    assert output(page)=="checks=2 dispatches=1\n" and page["hits"]["delivered"]==3,page
    check_progress(page)

    # Submit each complete Quick Start program as printed.
    reg="w0" if platform.machine()=="aarch64" else "eax"
    sequence=app.send()[0]
    for key,trigger,fields in [
        ("aidbg_arg(0)",b"h",(f"tid={app.pid} pc=",f"seq={sequence}\n","id=")),
        ("aidbg_return(",b"k",(f"tid={app.pid} {reg}=42",)),
        ("target_signal(",b"u",("signo=10",f"sender={app.pid}")),
        ("aidbg_catch_syscall(",b"o",("/dev/null rc=","failed=0")),
    ]:
        src=c_example(c.instructions,key).replace("eax",reg)
        armed=c.c(src,until="armed",tid=app.pid)
        assert armed["status"]=="armed",armed
        app.send(trigger)
        page=c.wait(armed["script_id"])
        assert_rc(page,0)
        assert all(s in output(page) for s in fields) and page["restored"],page
        check_progress(page)
    reference_text=c.text("docs",section="c")
    def example(key):
        return c_example(reference_text,key)
    # These complete examples appear in both documents. Run each only once.
    for key in ("p ports[i].id","usleep(100000)","snprintf(text,","aidbg_run_in_target(atoi(text))",
                "aidbg_foreach(t in aidbg_threads()","aidbg_frame(1,"):
        assert c_example(c.instructions,key)==example(key),key
    c.eval(example("p ports[i].id"),0,"42\n37\n91\n",thread=False)
    sample=c.c(example("usleep(100000)"))
    assert_rc(sample,0)
    first,last=map(int,output(sample).strip().split(" -> "))
    assert last>first and not sample["calls"]["dispatched"] and not sample["pauses"]["new_stops"],sample
    c.eval(example("snprintf(text,"),0,"word=91 (2 digits)\n",thread=False)
    c.eval(example("aidbg_run_in_target(atoi(text))"),0,"local=37 target=37\n")
    for key,fields in [
        ('aidbg_gdb("ptype /o Packet',("total size","tag","port","unsigned int","argument item","argument sequence")),
        ("x/1uw &target_word",(": 91\n",'"ready"\n123\n0x')),
        ("aidbg_foreach(t in aidbg_threads()", (f"tid={app.pid} ",)),
    ]:
        page=c.c(example(key))
        assert_rc(page,0)
        assert not page["pauses"]["new_stops"] and all(f in output(page) for f in fields),page
    for key,trigger,rc,expected in [
        ("aidbg_breakpoint(site, software)",b"h",0,"pc="),
        ("frame 1; info locals; p caller_key",b"k",0,"caller_key"),
        ("aidbg_frame(1,",b"k",42,"caller_key"),
        ("aidbg_watchpoint(",b"h",0," -> "),
        ("aidbg_return(",b"k",42,""),
        ("target_signal(",b"u",0,"signal=10"),
        ("aidbg_catch_syscall(",b"o",0,"openat /dev/null"),
    ]:
        src=example(key)
        if platform.machine()=="aarch64": src=src.replace('aidbg_reg("eax")','aidbg_reg("w0")')
        armed=c.c(src,until="armed",tid=app.pid)
        assert armed["status"]=="armed",armed
        app.send(trigger)
        page=c.wait(armed["script_id"])
        assert_rc(page,rc)
        assert expected in output(page) and page["hits"]["delivered"]==1 and page["restored"],page
        check_progress(page)
    if spent_us:
        app.progress(1.0)
    print("C guide metadata, threads, caller, software point, watch, return, signal and syscall examples passed")

def check_breakpoint_scopes(c,app):
    header="#include <aidbg.h>\n"
    for body,code,hint in [
        ('if(aidbg_wait(100)){if(aidbg_hit("check_site"))return 1;}',"C_CHECK","aidbg_listen"),
        ('while(aidbg_wait(100)){if(aidbg_hit("check_site"))break;}',"C_CHECK","aidbg_listen"),
        ('aidbg_breakpoint("ready",100){break;}',"C_CONTROL","aidbg_listen"),
        ('aidbg_listen{if(1)aidbg_breakpoint("ready"){break;}}',"C_CONTROL","aidbg_listen"),
        ('aidbg_listen{aidbg_breakpoint("ready"){}aidbg_breakpoint("ready"){}}',"C_CONTROL","distinct"),
        ('aidbg_listen{aidbg_breakpoint("ready",hardware,software){}}',"C_CONTROL","hardware or software"),
    ]:
        page=c.rejects(header+"int main(void){"+body+"return 0;}",code)
        assert hint in page["error"] and not page["hits"]["observed"],page
        assert not any(r["kind"]=="armed" for r in page["records"]),page

    # Resolving a site at compile time must not install it. Two successive
    # scopes can reuse an entry, but the first group must have been retired.
    src=header+'''extern volatile unsigned target_word;
        int main(void) {
            unsigned first=0;
            if(target_word!=91) aidbg_listen { aidbg_breakpoint("on_stack"){return -1;} aidbg_timeout(1000ms) { break; } }
            aidbg_listen {
                aidbg_breakpoint("check_site"){
                    target_local sequence;
                    first=sequence;
                    break;
                }
                aidbg_timeout(2000ms) { break; }
            }
            aidbg_listen {
                aidbg_breakpoint("ready"){return -2;}
                aidbg_breakpoint("check_site"){
                    target_local sequence;
                    if(sequence==first+1)continue;
                    return sequence==first+2 ? 0 : -3;
                }
                aidbg_timeout(2000ms) { break; }
            }
            return -4;
        }'''
    first=c.c(src,until="armed")
    assert first["active"]["sites"]==["check_site"],first
    sid=first["script_id"]
    app.send(b"h")
    second=c.wait(sid,after=first["next"],result_wait_ms=1500)
    assert second["active"]["round"]==2 and second["active"]["sites"]==["ready","check_site"],second
    app.send(b"h")
    app.send(b"h")
    page=c.wait(sid)
    assert_rc(page,0)
    assert [r["sites"] for r in page["records"] if r["kind"]=="armed"]==[["check_site"],["ready","check_site"]]
    assert page["hits"]["delivered"]==3 and page["restored"] and not page["active"],page
    assert not c.tool("status")["paused_threads"]
    app.progress()
    print("Rejected obsolete forms, skipped branches and consecutive breakpoint scopes passed")


def check_safety(c,app):
    c.eval("unsigned sample_total=0;",None,thread=False)
    c.rejects("unsigned sample_total=2;","C_GLOBAL_EXISTS")
    step="extern unsigned sample_total;int main(void){return ++sample_total;}"
    c.eval(step,1)
    c.reconnect()
    c.tid=app.pid
    c.eval(step,2)
    assert "sample_total" in c.tool("c_clear")["result"]["removed"]
    c.rejects(step,"C_WRITE_DENIED",thread=True)
    app.send(b"f")
    app.progress()

def await_phase(c, script_id, phase):
    until=time.monotonic()+4
    while time.monotonic()<until:
        page=c.wait(script_id,result_wait_ms=0)
        if page["phase"]==phase:
            return page
        assert not page["terminal"],page
        time.sleep(.003)
    raise AssertionError((phase,page))


def check_cancel(c,app):
    count=app.send()[2]
    app.app.stdin.write(b"D")
    assert app.line().strip()==b"sleeping"
    time.sleep(.025)
    before="extern unsigned record_count(void);int main(void){return record_count();}"
    sid=c.c(before,tid=app.pid,result_wait_ms=0)["script_id"]
    preparing=await_phase(c,sid,"preparing_call")
    assert preparing["calls"]["dispatched"]==0,preparing
    c.tool("script_cancel",script_id=sid)
    result=c.wait(sid,result_wait_ms=2000)
    assert result["phase"]=="cancelled" and result["restored"],result
    assert result["calls"]["dispatched"]==result["calls"]["returned"]==0,result
    assert int(app.line().split()[2])==count
    app.progress()

    after="""extern int slow(unsigned);extern unsigned record_count(void);
    int main(void){slow(250);return record_count();}"""
    sid=c.c(after,tid=app.pid,result_wait_ms=0)["script_id"]
    calling=await_phase(c,sid,"calling")
    assert calling["calls"]["dispatched"]==1
    for _ in range(2):
        cancelling=c.tool("script_cancel",script_id=sid)["result"]
        assert cancelling["cancel_requested"] and not cancelling["restored"],cancelling
    assert "C_TARGET_BUSY" in c.c(before,tid=app.pid,invalid=True)["error"]
    assert c.wait(sid,result_wait_ms=1)["wait_timeout"]
    result=c.wait(sid,result_wait_ms=3000)
    assert result["phase"]=="cancelled" and result["restored"],result
    assert result["calls"]["dispatched"]==result["calls"]["returned"]==1,result
    assert c.tool("script_cancel",script_id=sid)["result"]==result
    assert app.send()[2]==count+1
    app.progress()
    write_loop="""int main(void) {
        volatile unsigned words[4]={0};
        for(unsigned i=0;;i++) words[i%4]=i;
    }"""
    pending=c.c(write_loop,tid=app.pid,result_wait_ms=0)
    sid=pending["script_id"]
    await_phase(c,sid,"running")
    result=c.tool("script_cancel",script_id=sid)["result"]
    if not result["terminal"]: result=c.wait(sid,result_wait_ms=2000)
    assert result["phase"]=="cancelled" and result["restored"],result
    c.eval("int main(void){unsigned words[4]={1,2,3,4};return words[3];}",4)
    app.progress()
    print("Cancellation before and after native dispatch and during shared writes preserved the exact call count")


def check_pause(c,app):
    app.app.stdin.write(b"l")
    a,b=app.pid,int(app.line())
    prefix="#include <aidbg.h>\n"
    invalid=c.c(prefix+f'int main(){{aidbg_pause(one({a}),50){{return aidbg_reg("missing_reg");}}return 1;}}',invalid=True)
    assert "C_REGISTER" in invalid["error"] and invalid["pauses"]["requests"]==0,invalid
    assert_rc(c.c(prefix+f'int main(){{aidbg_pause(one({a}),50){{return aidbg_reg("$pc")!=0 && aidbg_reg("sp")!=0;}}return 0;}}'),1)
    # A matching single stop may dispatch exactly once. Selector mismatch
    # and all multi-thread pauses must reject the operation before dispatch.
    call=prefix+f"""extern int running_tid(void);
        int main(void){{
            aidbg_pause(one({a}), 50){{ return running_tid(); }}
            return -1;
        }}"""
    mismatch=c.c(call,tid=b,invalid=True)
    assert "C_CALL_SCOPE" in mismatch["error"] and mismatch["restored"],mismatch
    assert mismatch["calls"]["dispatched"]==0,mismatch
    blocked=c.c(call.replace(f"one({a})",f"some({a},{b})"),tid=a,invalid=True)
    assert blocked["restored"] and blocked["calls"]["dispatched"]==0 and blocked["pauses"]["requests"]==0,blocked
    result=c.c(call,tid=a)
    assert_rc(result,a)
    assert result["calls"]["dispatched"]==result["calls"]["returned"]==1,result
    assert result["pauses"]["outstanding"]==0,result
    body=f"""int main(void){{
        int n=0; aidbg_pause(some({a},{b}), 50) {{
            aidbg_thread({a}) {{ n+=aidbg_tid()=={a}; }}
            aidbg_thread({b}) {{ n+=aidbg_tid()=={b}; }}
        }}
        return n;
    }}"""
    page=c.c(prefix+body)
    assert_rc(page,2)
    metrics=page["pauses"]
    assert metrics["requests"]==metrics["entered"]==1 and metrics["members"]==[a,b],page
    assert metrics["outstanding"]==0 and metrics["new_stops"]==2,page
    page=c.c(prefix+body.replace(f"some({a},{b})","all"))
    assert_rc(page,2)
    assert page["pauses"]["new_stops"]>=3,page
    app.send(b"j")
    missing=c.c(prefix+body,invalid=True)
    assert not missing["pauses"]["entered"] and missing["restored"],missing
    app.progress()
    # Exhaust only the temporary grant, then check that business still advances.
    timed=c.c(prefix+f"""extern volatile unsigned target_word;
        int main(void){{unsigned x=0;
        aidbg_pause(one({a}), 3){{for(int i=0;i<500000;i++) x+=target_word;}}
        return x;}}""",invalid=True)
    assert timed["restored"] and "C_PAUSE_TIMEOUT" in timed["error"],timed
    assert timed["pauses"]["outstanding"]==0,timed
    app.progress()
    print("some/all membership, stale TID and explicit pause deadline restored the service")



def check_pause_locals(c,app):
    app.app.stdin.write(b"P")
    a,b=map(int,app.line().split())
    prefix="#include <aidbg.h>\n#include <stdio.h>\n"
    try:
        first=prefix+f"""int main(void) {{
            int saved;
            aidbg_pause(one({a}), 75) {{
                target_local meter_row;
                target_local meter_loss;
                target_local meter_bins;
                target_local meter_port;
                target_local meter_code;
                saved=meter_row.amount+meter_loss+meter_bins[1][1]+meter_port->id;
                printf("%s %u %zu\\n",meter_code,(unsigned)meter_row.lane,sizeof meter_bins);
            }}
            return saved;
        }}"""
        page=c.c(first)
        assert_rc(page,28-7+8+42)
        assert output(page)=="A0 4 16\n" and page["pauses"]["new_stops"]==1,page
        # Select A, B, A during one stop. Re-entering A must never read B's frame.
        group=prefix+f"""int main(void){{
            int total=0;
            aidbg_pause(some({a},{b}), 75){{
                aidbg_thread({a}){{target_local meter_port; total+=meter_port->id;}}
                aidbg_thread({b}){{target_local meter_port; total+=meter_port->id;}}
                aidbg_thread({a}){{target_local meter_loss; total+=meter_loss;}}
            }}
            return total;
        }}"""
        for source in (group,group.replace(f"some({a},{b})","all")):
            page=c.c(source)
            assert_rc(page,42+2-7)
            assert page["pauses"]["requests"]==page["pauses"]["entered"]==1,page
        # The main thread is inside read(), never poll_meter. A matching
        # declaration in another live thread cannot supply its value.
        mismatch=c.c(first.replace(f"one({a})",f"one({app.pid})"),invalid=True)
        assert "C_LOCAL_UNAVAILABLE" in mismatch["error"] and mismatch["restored"],mismatch
        assert not output(mismatch) and not c.tool("status")["paused_threads"],mismatch
    finally:
        app.send(b"J")
    app.progress()
    print("Explicit pauses captured signed locals, matrices, fields, strings and separate thread frames")


def check_observers(c,app):
    prefix = "#include <aidbg.h>\n#include <stdio.h>\n"
    def arm(src,**kwargs):
        page=c.c(prefix+src,until="armed",**kwargs)
        assert page["status"]=="armed",page
        return page["script_id"]
    def finish(sid):
        page=c.tool("script_wait",script_id=sid,result_wait_ms=5000,error=True)["result"]
        assert page["terminal"] and page["restored"] and page["active"] is None,page
        h=page["hits"]
        assert h["observed"]==h["delivered"]+h["discarded"],page
        return page

    # A fault inside a two-site hit must remove the whole group, without
    # taking the concurrent reader's output or affecting its ownership.
    src=r'''int main(void){
        aidbg_listen {
            aidbg_breakpoint("ready"){return 2;}
            aidbg_breakpoint("check_site"){
                puts("inside");
                return printf("%s",(char*)1);
            }
            aidbg_timeout(4000ms) { break; }
        }
        return -1;
    }'''
    sid=arm(src)
    reader=c.c(prefix+'''extern volatile unsigned heartbeat;
        int main(){puts("independent");while(heartbeat!=0){} return 1;}''',result_wait_ms=0)["script_id"]
    await_phase(c,reader,"running")
    blocked=c.c("extern unsigned target_word;int main(){return target_word;}",invalid=True)
    assert "C_TARGET_BUSY" in blocked["error"],blocked
    assert "C_TARGET_BUSY" in c.c(prefix+src,invalid=True)["error"]
    assert "C_TARGET_BUSY" in c.c(prefix+"int main(){aidbg_pause(all, 10){} return 0;}",invalid=True)["error"]
    app.send(b"h")
    page=finish(sid)
    assert "C_READ" in page["error"] and output(page)=="inside\n" and page["hits"]["delivered"]==1,page
    assert not c.wait(reader,result_wait_ms=0)["terminal"]
    c.tool("script_cancel",script_id=reader)
    page=finish(reader)
    assert page["phase"]=="cancelled" and output(page)=="independent\n",page
    app.progress()

    # Bind a specific worker, call the same site on the main thread and
    # then retire the worker. A stale filter cannot follow a reused TID.
    app.app.stdin.write(b"l")
    worker=int(app.line())
    sid=arm(src,tid=worker)
    app.send(b"h")
    assert c.wait(sid,result_wait_ms=0)["phase"]=="waiting"
    app.send(b"j")
    page=finish(sid)
    assert page["phase"]=="stale" and "C_THREAD_STALE" in page["error"] and not page["hits"]["observed"],page
    app.progress()

    # A two-hit burst fits the queue. A larger one can serialize, but the
    # result must either be complete or explicitly report the overrun.
    for cmd,count in ((b"B",2),(b"H",5)):
        sid=arm(f'''int main(void){{
            int seen=0, sum=0;
            aidbg_listen {{
                aidbg_breakpoint("check_site") {{
                    target_local sequence;
                    sum+=sequence;
                    for(int j=0;j<8;++j) if(!aidbg_tid()) return -2;
                    if(++seen=={count}) return sum;
                }}
                aidbg_timeout(3000ms) {{ break; }}
            }}
            return -1;
        }}''')
        app.send(cmd)
        result=finish(sid)
        if count>2 and result["phase"]=="failed":
            assert "C_CAPTURE_OVERRUN" in result["error"] and result["hits"]["discarded"],result
        else:
            assert_rc(result,count*(count+1)//2)
            assert result["hits"]["delivered"]==count and result["hits"]["discarded"]==0,result
            assert result["hits"]["register_values"]+result["hits"]["frame_values"]==count,result
        app.progress()
        print("Simultaneous entries",count,result["phase"],result["hits"])
    print("Observer fault, read isolation, TID retirement and new thread coverage passed")


def check_output(c,app):
    c.eval(r'''int main(void){
        printf("a"); fflush(stderr); printf("b");
        if(fflush(stdout))return 1;
        printf("c"); fflush(NULL); printf("d");
        fputs("e",stderr); return fflush(stderr);
    }''',0,[("stdout","ab"),("stdout","c"),("stdout","d"),("stderr","e")],thread=False)
    # Compare the exact bytes and printf return counts with the native ABI.
    source=r'''#include <stdio.h>
int main(void) {
    int total=0;
    for (int w=-7;w<=7;w+=7) {
        for (int p=-1;p<=5;p++) {
            total+=printf("%*.*s|%+0*.*d|%#*.*x|%*.*g|%*.*f\n",
                w,p,"abcdefgh",w,p,-42,w,p,71u,w,p,0.000012345,w,p,2.25);
        }
    }
    return total > 0 ? 0 : 1;
}'''
    with tempfile.TemporaryDirectory(prefix="aidbg-printf-") as tmp:
        binary=Path(tmp)/"output"
        subprocess.run([os.environ.get("CC","cc"),"-std=c17","-x","c","-","-o",binary],
                       input=source.encode(),check=True)
        native=subprocess.check_output([binary])
    c.eval(source.replace("return total > 0 ? 0 : 1;","return total;"),
           len(native),native.decode(),thread=False)
    before=app.send()[2]
    c.rejects('''extern unsigned record_count(void);
int main(void){
    record_count();
    printf("%.*s",sizeof(int),"hello");
}''',"C_FORMAT",thread=True)
    assert app.send()[2]==before
    c.eval(r' int main(){return printf("中文%c%c%c",0,27,255);}',9,r"中文\x00\x1b\xff",thread=False)
    c.eval('''extern int running_tid(void); int main(){
        putchar(0xe4); running_tid(); putchar(0xb8); running_tid(); putchar(0xad); return 0;
    }''',0,"中")
    c.eval('''extern char *page_end_string(void); int main(){
        return printf("%s %.0s",page_end_string(),(char*)1);
    }''',2,"X ")
    bad=c.c('int main(){puts("before fault");printf("%s",(char*)1);}',invalid=True)
    assert "C_READ" in bad["error"] and bad["restored"] and output(bad)=="before fault\n",bad
    c.rejects('extern unsigned record_count(void);int main(){record_count();printf("%s",17);}',"C_FORMAT",thread=True)
    count=app.send()[2]
    # Paging and replay must not dispatch the function a second time.
    src=r'''extern unsigned record_count(void);
        int main(void) {
            printf("%u\n",record_count());
            for(int i=0;i<12;++i) printf("%04096d",i);
            fprintf(stderr,"end");
            return 0;
        }'''
    first=page=c.c(src,tid=app.pid)
    assert_rc(page,0)
    assert page["more"],page
    rows=page["records"][:]
    while page["more"]:
        after=page["next"]
        page=c.wait(page["script_id"],after=after,result_wait_ms=0)
        assert page["next"]>after and not page["dropped"]
        rows.extend(page["records"])
    assert [row["seq"] for row in rows]==list(range(1,page["next"]+1))
    assert output({"records":rows})==f"{count+1}\n"+"".join(f"{i:04096d}" for i in range(12))
    assert output({"records":rows},"stderr")=="end"
    assert c.wait(page["script_id"],after=0)==first
    assert app.send()[2]==count+1
    print("Native printf parity, invalid reads, paged output and replay passed")


def check_definitions(c,app):
    c.tool("c_clear")
    count=app.send()[2]
    c.eval("unsigned aidbg_samples=10;",None,thread=False)
    increment="extern unsigned aidbg_samples; int main(){return ++aidbg_samples;}"
    c.eval(increment,11,thread=False)
    c.eval(increment,12,thread=False)
    c.rejects("unsigned rejected=1;unsigned aidbg_samples=3;","C_GLOBAL_EXISTS")
    c.rejects("extern int aidbg_samples;int main(){return ++aidbg_samples;}","C_DECLARATION",thread=True)
    c.eval("unsigned rejected=2;",None,thread=False)
    c.eval("unsigned hits=4; static int total=3; int extra(void){return ++total;}",None,thread=False)
    c.eval("int main(){return extra();}",4,thread=False)
    c.eval("int main(){return extra();}",5,thread=False)
    # Release the retained pointer in the target before clearing its storage.
    c.eval("extern unsigned hits; extern void retain(unsigned *); int main(){retain(&hits);}",0)
    c.eval("extern unsigned hits; int main(){return hits;}",4,thread=False)
    c.eval("extern unsigned use_retained(void); int main(){return use_retained();}",5)
    c.eval("extern unsigned hits; extern void retain(unsigned *); int main(){retain(0);return hits;}",5)
    # The string can only be reached via the saved pointer in the next
    # submission. Readers with no such grant cannot access the reservation.
    c.eval('const char *saved_label; int main(){saved_label="aidbg";}',0,thread=False)
    c.eval("extern const char *saved_label; int main(){return puts(saved_label)<0;}",0,"aidbg\n",thread=False)
    c.rejects("extern const char *saved_label; int main(){((char *)saved_label)[0]=0;}","C_WRITE_DENIED")
    c.eval("extern const char *saved_label; extern int take_literal(const char *); int main(){return take_literal(saved_label);}",1)
    address=app.send()[-1]
    assert address>0
    c.rejects(f"int main(){{char data[4];return *(char*){address}UL;}}","C_BOUNDS")
    c.tool("c_clear")
    c.rejects(f"int main(){{return *(char*){address}UL;}}","C_BOUNDS")
    c.eval("unsigned aidbg_samples=20;",None,thread=False)
    c.eval(increment,21,thread=False)
    bad=c.c("int main(){return extra();}",tid=app.pid,invalid=True)
    assert not bad["calls"]["dispatched"]
    c.tool("c_clear")
    assert app.send()[2]==count
    print("Transactional definitions, static storage, native retention, clear and redeclare passed")


def check_live_boundaries(c,app):
    # Exercise the last aligned word of each page in a real target. The
    # fixture records the exact address the native function received.
    page=os.sysconf("SC_PAGE_SIZE")
    n=page//4
    decl=f"unsigned aidbg_edge[{n}];"
    extern="extern "+decl
    call="extern unsigned add_to(unsigned *, unsigned);"
    c.tool("c_clear")
    c.eval(decl,None,thread=False)
    before=app.send()[2]
    local=extern+call+f"""int main(void) {{
        unsigned data[{n}];
        data[0]=13;
        data[{n-1}]=37;
        add_to(&data[{n-1}],5);
        return data[0]+data[{n-1}];
    }}"""
    c.eval(local,55)
    layout=app.maps()
    assert [m.split()[1] for m in layout]==["---s","rw-s","---s","rw-s","---s"],layout
    ranges=[tuple(int(v,16) for v in m.split()[0].split("-")) for m in layout]
    base=ranges[0][0]
    assert ranges==[(base+i*page,base+(i+1)*page) for i in range(5)]
    assert app.send()[-1]==ranges[1][1]-4
    c.eval(extern+call+f"""int main(void) {{
        aidbg_edge[0]=17;
        aidbg_edge[{n-1}]=90;
        return add_to(&aidbg_edge[{n-1}],9);
    }}""",99)
    assert app.send()[-1]==ranges[3][1]-4
    c.rejects("unsigned char over_static;","C_STATIC_FULL")
    c.rejects(call+f"int main(void){{unsigned a[{n+1}];return add_to(a,1);}}","C_STACK_OVERFLOW",thread=True)
    assert app.send()[2]==before+2
    # The offset is a runtime value. Neither a store straddling the last
    # byte nor a one-past load may reach the guard page or the native call.
    for offset,bad in [(page-1,"*(unsigned *)(a+i)=3;"),(page,"if(a[i]) return 1;")]:
        code=call+f"""extern volatile unsigned target_word;
        int main(void) {{
            unsigned char a[{page}];
            unsigned long i=target_word+{offset-91};
            {bad}
            return add_to((unsigned *)a,1);
        }}"""
        c.rejects(code,"C_BOUNDS",thread=True)
    assert app.maps()==layout and app.send()[2]==before+2
    c.eval(local,55)
    assert app.send()[-1]==ranges[1][1]-4 and app.status[2]==before+3
    c.eval(extern+f"int main(void){{return aidbg_edge[0]+aidbg_edge[{n-1}];}}",116)
    c.tool("c_clear")
    app.progress()
    print(f"Full {page} B stack and statics, native tail writes and guard boundaries passed")


def check_transfers(bins,executable,root):
    folder=root/"trace"
    folder.mkdir(mode=0o700)
    trace=folder/"syscalls"
    with session(bins,executable,folder,trace=trace) as (c,app):
        # Only count transfers while mapped. The bootstrap path buffer
        # may have used the same VA before the shared region was reserved.
        c.eval(FILENAME,0,"filename=optics.xml\n")
        first=int(app.maps()[0].split("-")[0],16)
        end=int(app.maps()[-1].split()[0].split("-")[1],16)
        assert end-first==5*os.sysconf("SC_PAGE_SIZE")
        offset=trace.stat().st_size
        count=app.send()[2]
        c.eval(FILENAME,0,"filename=optics.xml\n")
        c.eval(OPTICAL,0,"present=1\n")
        c.eval(ASYNC,0,"value=45\n")
        c.eval("unsigned persistent=99; extern unsigned add_to(unsigned *,unsigned); int main(){return add_to(&persistent,1);}",100)
        c.eval("extern unsigned persistent; int main(){return persistent;}",100)
        c.eval(ARRAY,0,"sum=39066\n",thread=False)
        length=trace.stat().st_size-offset
        assert app.send()[2]==count+5 and first <= app.status[-1] < end
        with trace.open("rb") as f:
            f.seek(offset)
            lines=f.read(length).decode().splitlines()
    reads=[]
    control=0
    for line in lines:
        spans=[]
        if "process_vm_" in line:
            spans=re.findall(r"iov_base=(0x[\da-f]+), iov_len=(\d+)",line)
            assert len(spans)==1,line
            if "process_vm_readv" in line:
                reads.append((int(spans[0][0],16),int(spans[0][1])))
        m=re.search(r"ptrace\(PTRACE_(?:PEEK|POKE)(?:DATA|TEXT), \d+, (0x[\da-f]+),",line)
        if m: spans.append((m[1],"8"))
        for base,n in spans:
            addr=int(base,16)
            assert addr+int(n)<=first or addr>=end,line
        if "ptrace(PTRACE_CONT" in line:control+=1
    assert reads.count((app.ports,app.size))==1 and control>=5,(reads,control)
    print("strace checked five native dispatches, async and globals. Shared payload transfers=0")


if __name__=="__main__":
    main()
