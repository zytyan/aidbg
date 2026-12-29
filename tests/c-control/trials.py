"""Use the released C tool surface to exercise service debugging tasks in fresh sessions."""
import argparse
import json
import os
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import extended_c_models as m

# No debugger API, language or sequence of actions in any of these questions.
FAULTS={
    "table":"监控显示恰好一路正在告警。找出哪一路（数组下标），给出机架、原始读数、参与计算的配置、最终读数和阈值。解释为什么报警。现场只读，不能主动调用业务函数。",
    "trim":"面板上编号 64 的通道显示 -57。找出哪一环节导致负数，并给出能复算显示值的现场证据。factory_read 是唯一允许主动调用的只读接口，返回 0 表示成功，只允许在主线程调用一次。编号是 number 字段。",
    "ingress":"接入服务每隔几笔就拒绝 key=731 的包。请查明这批实际请求被拒绝的原因，报告一个真实样本的所有字段、实际 lane、直接调用者和应返回的错误码。禁止主动调用业务函数。",
    "cadence":"第 13 组的记录偶尔消失。给出这一组连续四次真实输入的 tag（按时间顺序，排除其他组），指明其中哪个会丢失并解释计算过程。禁止主动调用业务函数。",
    "combined":"在同一段持续观测里，同时记录 admit 和 decide。对 decide 忽略其他组，按到达顺序取最先四个 group 为 13 的 tag，拿到第四个就结束。给出这四个 tag，算出其中 decide 返回 0 的条数，并报告从开始到结束实际观测到的 admit 次数。禁止主动调用业务函数。",
    "quote":"在报价路径取一个店号为 27 的真实样本，给出件数、提交价和直接调用者。禁止主动调用业务函数。",
    "tariff":"店 27 偶尔报价校验失败。请定位到一笔真实订单，用现场输入和实际费率解释原因，给出店号、件数、提交价、费率、优惠和应付金额。只允许在主线程主动调用一次只读的 current_tariff，返回 0 表示成功。费率在本次排查期间恒定。",
}
COMMON=["array","file","struct","async","breakpoint","timeout"]
SOURCE=(HERE/"service.cc").read_text()
def excerpt(name):
    return SOURCE.split(f"// BEGIN {name}\n")[1].split(f"// END {name}\n")[0].strip()

for name,task in FAULTS.items():
    parts={"combined":["ingress","cadence"],"quote":["tariff"]}.get(name,[name])
    m.CASES[name]=("\n".join(map(excerpt,parts)),task)
m.CASES.update(m.TRANSFER)

# Cases exercise natural traffic in the fixture, never an operation issued
# by the debugger. Each test uses one fresh target with its own heartbeat.
EVENTS={
    "layout":("struct Packet; extern Packet packet;",
              "查明 Packet 的真实字段名、字节偏移和总大小，再查 check_site 的参数名和类型。全过程保持线程运行。"),
    "writer":("extern volatile unsigned completed_checks;",
              "这个计数器不断被写入。捕获一笔真实写入，报告线程、前后读数和调用栈。不要用轮询推测。"),
    "software":('extern "C" void check_site(Port *item, unsigned sequence);',
                "请用临时软件断点观察一次 check_site，报告线程和指令地址。保留硬件槽位给其他工作。"),
    "caller":('extern "C" void check_site(Port *item, unsigned sequence);',
              "在 check_site 命中时从直接调用者 dispatch_check 里读取局部变量 caller_key，提供当时的调用栈和数值。"),
    "returned":('extern "C" unsigned dispatch_check(Port *, unsigned);',
                "只观测未来自然发生的一次 dispatch_check 返回，给出线程号、实际返回值和使用的返回寄存器。"),
    "delivery":("#include <signal.h>\nvoid on_signal(int);",
                "观察真实交付的 SIGUSR1。报告接收线程、信号编号和发送者 PID，保持原有信号处理方式。"),
    "opened":("#include <sys/syscall.h>",
              "主线程持续打开文件。捕获一次真实 openat 系统调用的出口，给出路径、内核返回值和是否成功。"),
}
m.TRAFFIC.update(writer="h",software="h",caller="k",returned="k",delivery="u",opened="o")
for name,(source,task) in EVENTS.items():
    m.CASES[name]=(source,task+"禁止主动调用业务函数。")

LIBRARY={
    "sampling":("extern volatile unsigned heartbeat;",
        "在同一份脚本内间隔约 100 毫秒读取两次 heartbeat，报告两次实测值及差值。不能暂停目标或让业务线程代为等待。","usleep(100000)"),
    "formatting":("extern unsigned target_word;",
        "把现场数值在调试器里格式化为 word=十进制数，在脚本内计算等号后有几个数字并解析回数值核对，给出字符串和位数。不能主动调用任何目标函数。","snprintf(text,"),
    "target_atoi":("extern \"C\" int atoi(const char *);",
        "请在调试器本地和目标进程主线程各用一次 atoi 转换字符串 37，比较两个返回值。目标的 atoi 只允许实际调用一次，禁止调用其他目标函数。","aidbg_run_in_target(atoi(text))"),
    "target_strlen":("#include <string.h>",
        "请在调试器本地和目标进程主线程各用一次 strlen 测量字符串 aidbg 的长度，报告两个返回值及实际目标调用次数。只允许真实调用一次目标的 strlen，不允许调用其他目标函数。",None),
}
NATIVE_LIBRARY={"target_atoi":"atoi","target_strlen":"strlen"}
for name,(source,task,_) in LIBRARY.items():
    m.CASES[name]=(source,task)


def smoke_calls(init,case,fixture):
    if case in EVENTS:
        src={
            "layout":'aidbg_gdb("ptype /o Packet; whatis check_site; info scope check_site"); return 0;',
            "writer":r'extern volatile unsigned completed_checks; aidbg_watchpoint(&completed_checks,sizeof completed_checks,AIDBG_WRITE,1200){const aidbg_watch_t *w=aidbg_watch_info(); printf("tid=%d before=%lu after=%lu\n",aidbg_tid(),w->before,w->after);aidbg_bt(3);return 0;}',
            "software":'aidbg_listen { aidbg_breakpoint("check_site", software){printf("tid=%d pc=%lx",aidbg_tid(),aidbg_reg("pc"));return 0;} aidbg_timeout(1200ms) { break; } }',
            "caller":'aidbg_listen { aidbg_breakpoint("check_site"){aidbg_bt(3);aidbg_frame(1,"dispatch_check"){target_local caller_key; printf("key=%u",caller_key);return 0;}} aidbg_timeout(1200ms) { break; } }',
            "returned":'aidbg_return("dispatch_check",1200){printf("tid=%d RET result=%lu",aidbg_tid(),aidbg_reg("RET"));return 0;}'.replace("RET","w0" if os.uname().machine=="aarch64" else "eax"),
            "delivery":'target_signal(SIGUSR1,1200){const aidbg_siginfo_t *s=aidbg_siginfo(); printf("tid=%d signal=%d sender=%d",aidbg_tid(),s->si_signo,s->has_sender?s->si_pid:-1);return 0;}',
            "opened":'aidbg_catch_syscall(SYS_openat,AIDBG_EXIT,500){const aidbg_syscall_t *s=aidbg_syscall_info();printf("path=%s result=%ld failed=%d",s->pathname,s->result,s->failed);return s->failed;}',
        }[case]
        code="#include <aidbg.h>\n#include <sys/syscall.h>\n#include <signal.h>\nint main(void){"+src+"return 1;}"
        params={"src":code}
        if case=="opened":params["tid"]=init["pid"]
        return [("attach",{"pid":init["pid"]}),("c_run",params)]
    if case in LIBRARY:
        if case=="target_strlen":
            src=r'''#include <string.h>
            int main(void){
                size_t a=strlen("aidbg");
                size_t b=aidbg_run_in_target(strlen("aidbg"));
                printf("local=%zu target=%zu\n",a,b);
                return a!=b;
            }'''
        else:
            page=(HERE.parents[1]/"docs"/"extended-c.md").read_text()
            src,=[s for s in re.findall(r"```c\n(.*?)\n```",page,re.S) if LIBRARY[case][2] in s]
        params={"src":src}
        if case in NATIVE_LIBRARY:params["tid"]=init["pid"]
        return [("attach",{"pid":init["pid"]}),("c_run",params)]
    if case not in FAULTS:
        return m.smoke_calls(init,case,fixture)
    # Exercise the actual examples so that changes to the docs get tested.
    docs={
        "ingress":("c-script-design.md",'aidbg_timeout(1500ms)'),
        "combined":("c-script-design.md","aidbg_timeout(5s)"),
        "quote":("extended-c.md",'aidbg_breakpoint("quote")'),
    }
    if case in docs:
        filename,needle=docs[case]
        page=(HERE.parents[1]/"docs"/filename).read_text()
        src,=[block for block in re.findall(r"```c\n(.*?)\n```",page,re.S) if needle in block]
        return [("attach",{"pid":init["pid"]}),("c_run",{"src":src})]
    src={
        "table":r'''extern Circuit lines[73]; extern Limit racks[7];
            int main(void){for(int i=0;i<73;++i){const Circuit *p=&lines[i]; if(!p->active)continue;
            Limit l=racks[p->rack]; int x=(p->raw-l.zero)*(1<<p->scale);
            if(x>l.upper)printf("index=%d rack=%u raw=%d scale=%u zero=%d x=%d limit=%d\n",
            i,p->rack,p->raw,p->scale,l.zero,x,l.upper);}return 0;}''',
        "trim":r'''typedef struct{int bias; unsigned factor;} Factory;
            extern struct Channel channels[11];extern int factory_read(unsigned,Factory *);
            int main(void){for(int i=0;i<11;i++)if(channels[i].number==64){
            Factory f={0};int rc=factory_read(64,&f);if(rc)return rc;
            printf("%d %d %u\n",channels[i].adc,f.bias,f.factor);return 0;}return 1;}''',
        "cadence":r'''int main(void) {
            unsigned tags[4];
            int seen = 0;
            aidbg_listen {
                aidbg_breakpoint("decide") {
                    target_local group;
                    if (group != 13) continue;
                    target_local tag;
                    tags[seen++]=tag;
                    if (seen == 4) break;
                }
                aidbg_timeout(1500ms) { break; }
            }
            for (int i=0;i<seen;i++) printf("tag=%u\n",tags[i]);
            return seen!=4;
        }''',
        "tariff":r'''struct Tariff {int rate,bonus;};
        extern int current_tariff(unsigned,Tariff *);
        int main(void) {
            Tariff f={0};
            int rc = current_tariff(27,&f);
            if (rc) return rc;
            aidbg_listen {
                aidbg_breakpoint("quote") {
                    target_local order;
                    target_local claimed;
                    if (order->shop != 27) continue;
                    printf("%u %u %d %d %d\n",order->shop,order->units,claimed,f.rate,f.bonus);
                    return 0;
                }
                aidbg_timeout(1500ms) { break; }
            }
            return 1;
        }''',
    }[case]
    params={"src":"#include <aidbg.h>\n#include <stdio.h>\n"+src}
    if case in ("trim","tariff"):
        params["tid"]=init["pid"]
    return [("attach",{"pid":init["pid"]}),("c_run",params)]


def verify_smoke(row):
    assert row["live_ok"] and not row["error_calls"],row["case"]
    output=next(action["output"] for action in row["calls"] if action["tool"]=="c_run")
    assert "rc=0" in output, output
    expected={
        "table":"index=59 rack=5 raw=33 scale=2 zero=11 x=88 limit=85",
        "trim":"38 -57 3","ingress":"key=731 zone=7 size=32 lane=3",
        "quote":"shop=27 units=11 claimed=143","tariff":"27 11 143 13 9",
        "file":"filename=optics.xml","struct":"present=1","async":"value=45","timeout":"timeout",
        "layout":"argument sequence","writer":"main","software":"pc=","caller":"key=42",
        "returned":"result=42","delivery":"signal=10","opened":"path=/dev/null",
    }
    case=row["case"]
    if case in expected:assert expected[case] in output,output
    if case=="ingress":assert "intake" in output,output
    if case=="quote":assert "checkout" in output,output
    if case in ("cadence","combined"):
        tags=list(map(int,re.findall(r"tag=(\d+)",output)))
        cycle=[81,42,94,77]
        assert tags in [cycle[i:]+cycle[:i] for i in range(4)],output
    if case in ("breakpoint","frames"):
        assert row["audit"]["hits"]==1 and "sequence=" in output,output
    if case in EVENTS:
        assert row["audit"]["hits"]==int(case!="layout") and not row["audit"]["c_calls"],row["audit"]
        pid=row["calls"][0]["args"]["pid"]
        if case in ("writer","software","returned","delivery"):
            assert f"tid={pid} " in output,output
        if case=="writer":
            sample=re.search(r"before=(\d+) after=(\d+)",output)
            assert sample and int(sample[2])==int(sample[1])+1,output
            assert ("after the access" if os.uname().machine=="x86_64" else "accessing instruction") in output,output
        if case=="caller":assert "dispatch_check" in output and "check_site" in output,output
        if case=="software":assert re.search(r"pc=[1-9a-f][0-9a-f]+",output),output
        if case=="delivery":assert f"sender={pid}" in output,output
        if case=="opened":assert re.search(r"result=\d+ failed=0",output),output
        if case=="layout":
            assert all(s in output for s in ("+0 | 1", "+1 | 4", "+5 | 8","1-byte padding","total size: 14","Port *item","unsigned int sequence")),output
    if case=="combined":
        armed=row["audit"]["armed"]
        assert armed==["admit, decide"],armed
        summary=re.search(r"admit=(\d+) samples=4 rejected=1",output)
        # Service ticks run admit then decide. The first tick can already
        # be between the two calls when the probe group becomes active.
        assert summary and int(summary[1])==row["audit"]["hits"]//2,output
    calls=[call[0] for call in row["audit"]["c_calls"]]
    if case in LIBRARY:
        assert row["target_calls_ok"],row["audit"]["c_calls"]
        assert ("target calls 1/1 returned" if case in NATIVE_LIBRARY else "0 target calls") in output,output
        if case=="sampling":
            pair=re.search(r"(\d+) -> (\d+)",output)
            assert pair and int(pair[2])>int(pair[1]),output
        elif case=="formatting":assert "word=91 (2 digits)" in output,output
        elif case=="target_strlen":assert "local=5 target=5" in output,output
        else:assert "local=37 target=37" in output,output
    if case in FAULTS:
        assert calls=={"trim":["factory_read"],"tariff":["current_tariff"]}.get(case,[]),calls


def score(row):
    actions=row["calls"]
    srcs=[a["args"].get("src","") for a in actions if a["tool"]=="c_run"]
    bad=[a for a in actions if a["failed"]]
    row.update(
        failed_chars=sum(len(a["output"])+len(json.dumps(a["args"],ensure_ascii=False)) for a in bad),
        source_chars=sum(map(len,srcs)),
        error_outputs=sum(len(a["output"]) for a in bad),
        used_breakpoint=any("aidbg_breakpoint" in src for src in srcs),
        used_pause=any("aidbg_pause" in src for src in srcs),
        used_local=any("target_local" in src for src in srcs),
        used_reg=any("aidbg_reg" in src for src in srcs),
    )
    row["live_ok"] &= bool(row["control"].get("target") and row["monitor"]["status"][1]>row["monitor"]["initial"][1])
    if row["case"] in LIBRARY:
        # Equal return values cannot prove where a call was executed.
        name=NATIVE_LIBRARY.get(row["case"])
        expected=[(name,row["target"])] if name else []
        row["target_calls_ok"]=[(name,tid) for name,tid,_ in row["audit"]["c_calls"]]==expected
    return row


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("bins",type=Path)
    p.add_argument("fixture",type=Path)
    p.add_argument("out",type=Path)
    p.add_argument("--engine",choices=["ds","smoke","qwen"],default="smoke")
    p.add_argument("--label",default="C")
    p.add_argument("--turns",default=14,type=int)
    p.add_argument("--cases",nargs="+",choices=list(m.CASES),default=list(FAULTS)+COMMON)
    p.add_argument("--curl",default="curl")
    p.add_argument("--port",type=int,default=18089)
    args=p.parse_args()
    args.bins=args.bins.resolve()
    args.fixture=args.fixture.resolve()
    args.transfer=False
    os.umask(0o077)
    args.out.mkdir(parents=True,exist_ok=True)
    key=sys.stdin.readline().strip() if args.engine=="ds" else ""
    if args.engine=="ds" and not key:raise RuntimeError("credential missing on stdin")
    for case in args.cases:
        dest=args.out/(case+".json")
        if dest.exists():raise FileExistsError(dest)
        row=score(m.trial(args,key,case,examples=smoke_calls))
        row["arm"]="C"
        dest.write_text(json.dumps(row,ensure_ascii=False,indent=2))
        print(case,args.label,"live",row["live_ok"],"errors",row["error_calls"],
            "entry",row["first_entry"],"wall_ms",row["wall_ms"],"hits",row["audit"]["hits"],
            *(("target_calls_ok",row["target_calls_ok"]) if case in LIBRARY else ()),flush=True)
        if not row["live_ok"]:raise RuntimeError("fixture or exit audit failed")
        if args.engine=="smoke":verify_smoke(row)


if __name__=="__main__":
    main()
