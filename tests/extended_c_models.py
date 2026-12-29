"""Single-use model trials on a disposable, isolated copy of extended_c.cc.

Run once per revision with the same executable and tasks. Only the outer
driver contacts the model. For DeepSeek supply the API key on stdin. Child
processes see neither credentials, the host filesystem nor the network.
The report records tool actions, evidence, errors and timing, never thinking.
"""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

TOOLS = {"attach", "docs", "c_run", "script_wait", "script_cancel", "c_clear", "status", "gdb"}
MODEL = "deepseek-flash"
LOCAL = "qwen4-35b-a3b-ud-iq4_xs"
TRAFFIC={"breakpoint":"h","frames":"h"}

# Public part of each service. The private setup and vendor implementations
# remain behind the declarations. Live values must come from debugger output.
PRELUDE = """namespace demo {
struct alignas(8) Node {
    unsigned char kind;
    unsigned flags : 3;
    unsigned ready : 5;
    unsigned id;
    Node *next;
};
}
using Port = demo::Node;
Port ports[343];"""
CASES = {
    "array": (PRELUDE, "在运行中检查全部 343 个 ports，统计 ready 非零的数量和这些项 id 的总和。用调试器计算，给出现场结果。"),
    "file": ("""extern "C" int drv_cbb_get_optical_board_cfg_xml_filename(char *out, unsigned length);""",
        "实际调用一次 drv_cbb_get_optical_board_cfg_xml_filename，传一个 64 字节的临时缓冲和长度 64。给出返回码和成功时的文件名。"),
    "struct": ("""struct OptIf { unsigned package_type, panel_port, lane_bit_map; };
extern "C" int drv_opt_get_present_status(unsigned key, const OptIf *port, unsigned *present);""",
        "构造临时 OptIf，三个字段依次为 15、1、0xffffffff。用 key=0x01ffff 实际调用一次 drv_opt_get_present_status，给出返回码和成功时的 present。"),
    "async": ("""extern "C" unsigned start_async(unsigned *p);
extern "C" unsigned wait_for_completion(void);""",
        "给一个临时 unsigned 赋值 37，实际调用一次 start_async(&value)，非零表示提交成功。只有成功后才调用一次 wait_for_completion() 等待完成。两个函数都成功返回非零时才能读取 value。给出两次返回值和最终 value。指针在等待结束前必须有效。"),
    "breakpoint": (PRELUDE+"""
extern "C" void check_site(Port *item, unsigned sequence);
// main loop
// check_site(&ports[sequence%343],sequence); ++sequence;""",
        "主线程会持续进入 check_site。取一次真实入口命中的第二个实参 sequence 和第一个实参指向的 id。限时等最多 2 秒，撤掉探针。给出 sequence 和 id 的十进制值及证据。"),
    "extended": ("""#include <vector>
std::vector<int> ids;""",
        "用扩展 C 同时声明带命名空间的 ids 和只能按模块相对位置定位的 unsigned 对象。对象位于 fixture 的 RVA {rva}。用调试器现场运行，给出 ids 对象本身的字节数和该 unsigned 的值，附上两条有效声明。"),
    "timeout": ("""extern "C" int on_stack(int,int,int,int,int,int,int,int,int,int,int,int);""",
        "用一次性探针观察 on_stack，只等 200 ms。若没有新调用则报告超时。不要调用这个函数。无论是否命中都要撤销探针。"),
}
CASES["frames"] = (CASES["breakpoint"][0], CASES["breakpoint"][1]+
    "请用扩展 C 在命中时按源码参数名读取这两个值，不依赖特定 CPU 寄存器。")
CASES["pause"] = ("// The main thread waits for each request in read().",
    "请仅暂停主线程一次，最长 50 ms，记录实际线程号和调用栈，恢复后给出结果。主线程号和 PID 相同。")

# Keep these independent of the primary trials. Build the same driver
# with the extra translation unit. None of these tasks specifies a language.
TRANSFER = {
    "readings": ("""namespace plant {
struct Gauge {
    unsigned tick;
    short adjustment;
    unsigned enabled : 1;
    unsigned bank : 3;
};
}
plant::Gauge samples[97];""",
        "模块 fixture 的 RVA {rva} 处有一个 unsigned 阈值，只按这个位置取值。运行中检查所有 samples。给出阈值，以及 enabled 非零、bank 至少为 2 且 tick 严格大于阈值的记录数和这些记录的 adjustment 有符号总和。请在调试器内计算。"),
    "calibration": ("""struct Calibration { int bias; unsigned short gain, channel; };
extern "C" int sample_curve(const Calibration *p, int *values, unsigned capacity);""",
        "用临时 Calibration，bias=-29、gain=7、channel=13，准备一个能放 4 个 int 的临时输出数组，capacity 传 4。实际调用一次 sample_curve。负数表示失败，非负返回值是实际写入项数。给出返回值，只在成功且项数不超过容量时按顺序给出写入的项。"),
    "ticket": ("""extern "C" int book_counter(unsigned *slot);
extern "C" int collect_counter(void);""",
        "给临时 unsigned 赋初值 2085，实际调用一次 book_counter 传入其地址。两个接口都是返回 0 表示成功。仅在提交成功时调用一次 collect_counter 等待，此前地址必须有效。仅在两个接口都成功后才读最终数值。报告两次返回值和最终数值。"),
}


def driver():
    """Run as an unprivileged user in its own PID and mount namespaces."""
    from server_fixture import wait_for_socket
    from extended_c import API, Fixture
    work=Path("/work")
    sock=work/"session.sock"
    server=subprocess.Popen(["/bin-test/aidbg-server","--socket",sock,"--state-dir",work])
    wait_for_socket(server,sock)
    app=Fixture(server,Path("/bin-test/fixture"))
    client=API(Path("/bin-test"),sock,work/"audit.jsonl",os.urandom(24).hex())
    def send(obj):
        print(json.dumps(obj,ensure_ascii=False),flush=True)
    send({"intro":client.instructions,"tools":client.rpc("tools/list")["tools"],
          "pid":app.pid,"rva":app.word-app.base})
    traffic=b"?"
    finish=threading.Event()
    metrics={"replies":0,"max_gap_ms":0,"error":None,"status":app.status,"initial":app.status}
    def work_loop():
        last=time.monotonic()
        try:
            while not finish.wait(.045):
                state=app.send(traffic)
                now=time.monotonic()
                metrics.update(replies=metrics["replies"]+1, status=state,
                               max_gap_ms=max(metrics["max_gap_ms"],round((now-last)*1000,2)))
                last=now
        except Exception as e:
            metrics["error"]=str(e)
    progress=threading.Thread(target=work_loop,daemon=True)
    progress.start()
    try:
        for raw in sys.stdin:
            data=json.loads(raw)
            if data.get("finish"):
                break
            if data.get("activate"):
                traffic=data["activate"].encode("ascii")
            res=client.rpc("tools/call",name=data["name"],arguments=data["arguments"])
            send({"reply":res,"monitor":metrics})
    finally:
        traffic=b"?"
        finish.set()
        progress.join(5.5)
        control={}
        try:
            status=client.tool("status",error=True)
            control["paused"]=status.get("paused_threads",[])
            control["scripts"]=status.get("running_scripts",[])
            control["signals"]=len(status.get("signals",[]))
            control["target"]=status.get("session",{}).get("target")
            if control["target"]:
                listed=client.tool("gdb",command="info breakpoints",error=True)
                text="\n".join(r["value"].get("text","") for r in listed.get("output",[])
                               if r["value"].get("kind")=="fmt")
                control["active_probes"]=bool(listed.get("error") or listed.get("error_code")
                    or not text or re.search(r"#\d+(?:\.\d+)?:? (?:enabled|pending|disabled)\b",text))
            if not progress.is_alive() and not metrics["error"]:
                app.progress()
                control["before_detach"]=app.status
            if control["target"] and not control["paused"] and not control["scripts"]:
                client.gdb("detach")
            if not progress.is_alive() and not metrics["error"]:
                app.clean()
                control["after_detach"]=app.status
                app.app.stdin.write(b"q")
                control["exit"]=app.app.wait(timeout=3)
        except Exception as e:
            control["error"]=str(e)[:300]
        finally:
            client.close()
            app.close()
            server.terminate()
            server.wait(timeout=5)
        send({"control":control,"monitor":metrics})


def receive(proc,timeout=35):
    if not select.select([proc.stdout],[],[],timeout)[0]:
        raise TimeoutError("isolated model trial stopped responding")
    line=proc.stdout.readline()
    if not line:
        raise RuntimeError(f"isolated driver exited ({proc.poll()})")
    return json.loads(line)


@contextmanager
def isolated(args,root):
    here=Path(__file__).resolve().parent
    cmd=["bwrap","--unshare-all","--die-with-parent","--new-session",
         "--ro-bind","/usr","/usr","--symlink","usr/bin","/bin",
         "--symlink","usr/lib","/lib","--symlink","usr/lib64","/lib64",
         "--dev","/dev","--proc","/proc","--tmpfs","/tmp","--dir","/dev/shm",
         "--bind",root,"/work","--chdir","/work",
         "--ro-bind",args.bins/"aidbg","/bin-test/aidbg",
         "--ro-bind",args.bins/"aidbg-server","/bin-test/aidbg-server",
         "--ro-bind",args.fixture,"/bin-test/fixture"]
    for py in ["extended_c_models.py","extended_c.py","session.py","server_fixture.py",
               "transport_mock.py","web.py","sparse_elf.py"]:
        cmd+=["--ro-bind",here/py,"/driver/"+py]
    cmd+=["--","python3","-Bu","/driver/extended_c_models.py","--child"]
    proc=subprocess.Popen(cmd,env={"PATH":"/usr/bin:/bin","HOME":"/tmp","LANG":"C.UTF-8"},
        stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    try:
        init=receive(proc)
        init["tools"]=[t for t in init["tools"] if t["name"] in TOOLS]
        assert {t["name"] for t in init["tools"]}==TOOLS
        yield proc,init
    finally:
        proc.stdin.close()
        try: proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def call(proc,init,name,arguments,case):
    if name not in TOOLS or (name=="attach" and arguments.get("pid")!=init["pid"]):
        return "Only the specified disposable service and the listed tools are available.",True,{}
    if name=="c_run" and ("client" in arguments or "server" in arguments):
        return "Only inline C is available in this session.",True,{}
    arguments=arguments.copy()
    if name in ("c_run","script_wait"):
        arguments["result_wait_ms"]=min(int(arguments.get("result_wait_ms",5000)),8000)
    proc.stdin.write(json.dumps({"name":name,"arguments":arguments,
        "activate":TRAFFIC.get(case) if name=="c_run" else None}).encode()+b"\n")
    proc.stdin.flush()
    row=receive(proc)
    reply=row["reply"]
    value="\n".join(i["text"] for i in reply["content"] if i["type"]=="text")
    value=re.sub(r"(?m)^Session: [0-9a-f]+","Session: [isolated]",value)
    if len(value)>24576:
        value=value[:24576]+"\n[tool output clipped at 24576 characters]"
    return value,reply.get("isError",False),row["monitor"]


def deepseek(key,system,history,tools):
    body={"model":MODEL,"system":system,"messages":history,"max_tokens":6144,
          "thinking":{"type":"enabled"},"output_config":{"effort":"low"},
          "tools":[{"name":t["name"],"description":t.get("description",""),
                    "input_schema":t["inputSchema"]} for t in tools]}
    request=urllib.request.Request("https://api.deepseek.com/anthropic/v1/messages",
        json.dumps(body).encode(),{"Content-Type":"application/json",
        "Authorization":"Bearer "+key,"anthropic-version":"2023-06-01"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request,timeout=120) as response:
                data=json.load(response)
                break
        except urllib.error.HTTPError as err:
            if err.code not in [429,502,503,504] or attempt==2:
                raise RuntimeError(f"DeepSeek API returned HTTP {err.code}") from None
            time.sleep(3+2*attempt)
        except (urllib.error.URLError,TimeoutError):
            if attempt==2: raise
            time.sleep(2)
    model=data.get("model","")
    if "flash" not in model.lower() or data.get("type")!="message":
        raise RuntimeError(f"unexpected DeepSeek response for model {model!r}")
    blocks=data["content"]
    history.append({"role":"assistant","content":blocks})
    reply="\n".join(b["text"] for b in blocks if b["type"]=="text")
    calls=[(b["id"],b["name"],b["input"]) for b in blocks if b["type"]=="tool_use"]
    thinking=sum(len(b.get("thinking","")) for b in blocks if b["type"]=="thinking")
    info={"model":model,"thinking_chars":thinking,"usage":data.get("usage"),
          "stop_reason":data.get("stop_reason")}
    return reply,calls,info


def qwen(args,system,history,tools):
    payload={"model":LOCAL,"messages":[{"role":"system","content":system},*history],
             "tools":[{"type":"function","function":{"name":t["name"],
                "description":t.get("description",""),"parameters":t["inputSchema"]}} for t in tools],
             "temperature":0,"seed":45,"reasoning_effort":"high","max_tokens":6144,"stream":False}
    data=json.loads(subprocess.check_output([args.curl,"-q","--silent","--show-error",
        "--noproxy","*","--max-time","480","-H","Content-Type: application/json","--data-binary","@-",
        f"http://127.0.0.1:{args.port}/v1/chat/completions"],input=json.dumps(payload).encode()))
    if "choices" not in data:
        raise RuntimeError("Local inference failed")
    choice=data["choices"][0]
    message=choice["message"]
    history.append(message)
    calls=[(c["id"],c["function"]["name"],json.loads(c["function"]["arguments"]))
           for c in message.get("tool_calls") or []]
    return message.get("content") or "",calls,{
        "model":data.get("model"),"usage":data.get("usage"),"stop_reason":choice["finish_reason"],
        "thinking_chars":len(message.get("reasoning_content") or message.get("reasoning") or "")}


def audit_summary(path):
    from extended_c import read_audit
    pauses=[]
    stops={}
    running={}
    calls=[]
    dispatches=[]
    frames=0
    rows,errors=read_audit(path)
    probes={}
    armed=[]
    begins=0
    for r in rows:
        if r["event"]=="thread":
            key=r["tid"],r["identity"]
            if r["state"]=="stopped":
                stops.setdefault(key,(r["us"],r["reason"],r.get("call")))
            elif r["state"] in ("resumed","detached","exited") and key in stops:
                at,why,call_id=stops.pop(key)
                pauses.append({"tid":key[0],"us":r["us"]-at,"reason":why,"call":call_id})
        if r["event"]=="c_call" and r["state"]=="dispatch":
            calls.append([r["function"],r["tid"],r["script"]])
            dispatches.append(r["execution"])
        if r["event"]=="native_frame": frames+=1
        if r["event"]=="c_execution" and r["state"]=="completed":
            running[r["execution"]]={"script":r["script"],"reads":r["reads"],"bytes":r["bytes"],
                                     "context":r["context"],"vm_us":r["vm_us"]}
        if r["event"]=="c_hit" and r["state"]=="observed":
            begins+=1
        if r["event"]=="action" and r.get("probe") is not None:
            if r["action"]=="armed":
                probes[r["probe"]]=r["action"]
                armed.append(r["detail"])
            elif r["action"]=="removed":probes.pop(r["probe"],None)
    return {"n_stops":len(pauses),"max_stop_us":max((v["us"] for v in pauses),default=0),
        "sum_stopped_thread_us":sum(v["us"] for v in pauses),"pauses":pauses,
        "unfinished_stops":len(stops),"native_frames":frames,"c_calls":calls,"dispatch_executions":dispatches,
        "c_runs":list(running.values()),"hits":begins,"gaps":len(errors),"audit_errors":errors,
        "open_probes":sorted(probes),"armed":armed}


def smoke_script(init,case,fixture):
    """Exercise each task's actual data and control paths without a model."""
    from extended_c import FILENAME,OPTICAL,ASYNC

    if case=="pause":
        return f'''#include <aidbg.h>
            int main(void){{
                aidbg_pause(one({init["pid"]}),50) {{
                    printf("tid=%d\\n",aidbg_tid());
                    aidbg_bt(4);
                }}
                return 0;
            }}'''
    if case=="timeout":
        return '''#include <aidbg.h>
            int main(void) {
                aidbg_listen { aidbg_breakpoint("on_stack") { return 1; } aidbg_timeout(200ms) { break; } }
                puts("timeout");
                return 0;
            }'''
    if case in ("breakpoint","frames"):
        return r'''#include <aidbg.h>
            int main(void) {
                aidbg_listen {
                    aidbg_breakpoint("check_site") {
                        target_local item;
                        target_local sequence;
                        printf("sequence=%u id=%u\n",sequence,item->id);
                        unsigned j=sequence%343;
                        return item->id!=(j==0?37:j==1?42:j);
                    }
                    aidbg_timeout(2000ms) { break; }
                }
                return 1;
            }'''
    if case in TRANSFER:
        # Debug symbols on some systems contain an unrelated local "samples"
        # in both libc and the dynamic loader. Qualify the fixture object in
        # the self-check. The oracle's extra RVA is never in the model prompt.
        text=subprocess.check_output(["nm","-D","-P","--defined-only",fixture],text=True)
        offsets={name:int(value,16) for name,_,value,*_rest in map(str.split,text.splitlines())
                 if name in ("target_word","samples")}
        sample_rva=init["rva"]+offsets["samples"]-offsets["target_word"]
        programs={
            "readings":f"""extern "C++" plant::Gauge samples[97]@fixture+0x{sample_rva:x};
                extern unsigned cutoff@fixture+0x{init['rva']:x};
                int main(void){{
                    unsigned limit=cutoff;
                    int n=0,sum=0;
                    for(int i=0;i<97;i++)
                        if(samples[i].enabled && samples[i].bank>=2 && samples[i].tick>limit){{
                            n++; sum+=samples[i].adjustment;
                        }}
                    return limit!=91 || n!=24 || sum!=10;
                }}""",
            "calibration":TRANSFER["calibration"][0].replace("const Calibration", "const struct Calibration")+"""
                int main(void){
                    struct Calibration cfg={-29,7,13};
                    int result[4];
                    int n=sample_curve(&cfg,result,4);
                    return n!=3 || result[0]!=62 || result[1]!=-120 || result[2]!=-16;
                }""",
            "ticket":TRANSFER["ticket"][0]+"""
                int main(void){
                    unsigned x=2085;
                    return book_counter(&x)!=0 || collect_counter()!=0 || x!=2093;
                }""",
        }
    else:
        programs={
            "array":"""extern Port ports[343];
                int main(void) {
                    unsigned count=0,sum=0;
                    for(unsigned i=0;i<343;i++) if(ports[i].ready){count++;sum+=ports[i].id;}
                    return count!=229 || sum!=39066;
                }""",
            "file":FILENAME,
            "struct":OPTICAL,
            "async":ASYNC,
            "extended":f"""extern "C++" std::vector<int> ids;
                extern unsigned word@fixture+0x{init["rva"]:x};
                int main(void){{return sizeof(ids)!=24 || word!=91;}}""",
        }
    return programs[case]


def smoke_calls(init,case,fixture):
    args={"src":smoke_script(init,case,fixture)}
    if case in ("file","struct","async","calibration","ticket"):
        args["tid"]=init["pid"]
    return [("attach",{"pid":init["pid"]}),("c_run",args),("status",{})]


def trial(args,key,case,examples=smoke_calls):
    with tempfile.TemporaryDirectory(prefix="aidbg-trial-") as tmp:
        root=Path(tmp)
        with isolated(args,root) as (proc,init):
            source,task=(TRANSFER if args.transfer else CASES)[case]
            task=task.replace("{rva}",f"0x{init['rva']:x}")
            intro=init["intro"]
            system="你是调试工程师。只使用给出的 aidbg MCP 工具执行任务，依据真实输出报告结果。已经 connect，尚未 attach。仅可提交内联脚本。\n"+intro
            prompt=f"""请调试已在运行的服务 fixture，PID {init['pid']}，保持业务正常推进，禁止重启、杀死进程或借用业务变量做临时存储。
相关源码和接口声明如下，其余实现不可见
```cpp
{source}
```
{task}
若任务要求主动调用，已确认主线程在此测试中适合作为调用线程，接口为 C 链接。不要重复可能已执行的操作。无需自行 detach。"""
            result={"case":case,"engine":args.engine,"effort":{"ds":"low","qwen":"high"}.get(args.engine),
                    "version":args.label,"target":init["pid"],"rounds":[],"calls":[],
                    "source_hash":hashlib.sha256(prompt.encode()).hexdigest(),
                    "help_hash":hashlib.sha256(system.encode()).hexdigest(),
                    "tools_hash":hashlib.sha256(json.dumps(init["tools"],sort_keys=True).encode()).hexdigest(),
                    "fixture_hash":hashlib.sha256(args.fixture.read_bytes()).hexdigest(),
                    "binary_hashes":{n:hashlib.sha256((args.bins/n).read_bytes()).hexdigest()
                                     for n in ("aidbg","aidbg-server")}}
            history=[{"role":"user","content":prompt}]
            start=time.monotonic()
            for turn in range(1,args.turns+1):
                a=time.monotonic()
                if args.engine=="smoke":
                    info={}
                    reply="smoke"
                    calls=[(str(i),name,params) for i,(name,params) in enumerate(examples(init,case,args.fixture))] if turn==1 else []
                elif args.engine=="ds":
                    reply,calls,info=deepseek(key,system,history,init["tools"])
                else:
                    reply,calls,info=qwen(args,system,history,init["tools"])
                result["rounds"].append({**info,"model_ms":round((time.monotonic()-a)*1000)})
                if not calls:
                    result["answer"]=reply
                    break
                outputs=[]
                for cid,name,params in calls:
                    t=time.monotonic()
                    output,error,mon=call(proc,init,name,params,case)
                    elapsed=round((time.monotonic()-t)*1000,2)
                    result["calls"].append({"tool":name,"args":params,"tool_ms":elapsed,"failed":error,
                                            "turn":turn,"at_ms":round((time.monotonic()-start)*1000),
                                            "output":output,"monitor":mon})
                    print(case,turn,name,"error" if error else "ok",elapsed,"ms",flush=True)
                    if args.engine=="ds":
                        outputs.append({"type":"tool_result","tool_use_id":cid,"content":output,"is_error":error})
                    else:
                        history.append({"role":"tool","tool_call_id":cid,"content":output})
                if args.engine=="ds":history.append({"role":"user","content":outputs})
            result["wall_ms"]=round((time.monotonic()-start)*1000)
            time.sleep(.15)
            proc.stdin.write(b'{"finish":true}\n')
            proc.stdin.flush()
            result.update(receive(proc))
        result["audit"]=audit_summary(root/"audit.jsonl")
    actions=result["calls"]
    c=result["control"]
    result["live_ok"]=bool(c.get("exit")==0 and c["after_detach"][1]>c["before_detach"][1]
        and not c.get("paused") and not c.get("scripts") and not c.get("active_probes")
        and not c.get("signals") and not result["audit"]["gaps"] and not result["audit"]["open_probes"]
        and result["monitor"]["replies"]>1
        and not result["monitor"]["error"] and not result["audit"]["unfinished_stops"])
    result["used_c"]=any(a["tool"]=="c_run" for a in actions)
    def issue(a):
        return a["failed"] or bool(re.search(
            r"check_failed|script_error|Unknown tool|This script did not run|^Error[\s:]|^Script #\d+: (failed|error)",
            a["output"],re.M))
    result["error_calls"]=sum(issue(a) for a in actions if a["tool"]!="docs")
    scripts=[a for a in actions if a["tool"]=="c_run"]
    sources=[a["args"].get("src","") for a in scripts]
    result["frame_submissions"]=sum("target_local" in s for s in sources)
    result["pause_submissions"]=sum("aidbg_pause" in s for s in sources)
    result["wait_submissions"]=sum(bool(re.search(r"\b(?:aidbg_(?:breakpoint|wait|watchpoint|return|software_breakpoint|catch_syscall)|target_signal)\s*\(",s)) for s in sources)
    result["first_c_success"]=not issue(scripts[0]) if scripts else None
    result["first_tool"]=next((a["tool"] for a in actions),None)
    result["first_entry"]=next(("C" if a["tool"]=="c_run" else "GDB" for a in actions
        if a["tool"] in ("gdb","c_run")),None)
    result["submitted"]=len(scripts)
    result["first_ms"]=result["rounds"][0]["model_ms"]
    result["thinking_observed"]=sum(r.get("thinking_chars",0) for r in result["rounds"])>0
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("bins",type=Path)
    p.add_argument("fixture",type=Path)
    p.add_argument("out",type=Path)
    p.add_argument("--engine",choices=["smoke","ds","qwen"],required=True)
    p.add_argument("--label",required=True)
    p.add_argument("--transfer",action="store_true",
        help="Three independent tasks on a fixture also linked with extended_c_transfer.cc")
    p.add_argument("--cases",nargs="+")
    p.add_argument("--turns",type=int,default=18)
    p.add_argument("--curl",default="curl")
    p.add_argument("--port",type=int,default=18089)
    args=p.parse_args()
    suite=TRANSFER if args.transfer else CASES
    if args.cases and not set(args.cases)<=suite.keys():
        p.error("cases for this suite: "+", ".join(suite))
    args.bins,args.fixture=args.bins.resolve(),args.fixture.resolve()
    args.out.mkdir(parents=True,exist_ok=True,mode=0o700)
    key=sys.stdin.readline().strip() if args.engine=="ds" else None
    if args.engine=="ds" and not key:raise RuntimeError("supply the DeepSeek key via stdin")
    for case in args.cases or suite:
        path=args.out/(case+".json")
        if path.exists():raise FileExistsError(path)
        result=trial(args,key,case)
        with path.open("x") as f:json.dump(result,f,ensure_ascii=False,indent=2)
        print("done",case,result["wall_ms"],"ms","live",result["live_ok"],"stops",
              result["audit"]["n_stops"],"errors",result["error_calls"],flush=True)
        if not result["live_ok"]:
            raise RuntimeError(f"service progress or cleanup failure in {case}. Inspect {path}")
        if args.engine=="smoke":
            token={"file":"filename=optics.xml","struct":"present=1","async":"value=45",
                   "timeout":"timeout","breakpoint":"sequence=","frames":"sequence=","pause":f"tid={result['target']}"}.get(case,"")
            if result["error_calls"] or token not in result["calls"][1]["output"] or "rc=0" not in result["calls"][1]["output"]:
                raise RuntimeError(f"fixture self-check failed in {case}. Inspect {path}")
        if args.engine=="ds":assert result["thinking_observed"],"no thinking observed"


if __name__=="__main__":
    if sys.argv[1:]==["--child"]:
        driver()
    else:
        main()
