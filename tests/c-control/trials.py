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
    "tariff":"店 27 偶尔报价校验失败。请定位到一笔真实订单，用现场输入和实际费率解释原因，给出店号、件数、提交价、费率、优惠和应付金额。只允许在主线程主动调用一次只读的 current_tariff，返回 0 表示成功。费率在本次排查期间恒定。",
}
COMMON=["array","file","struct","async","breakpoint","timeout"]
SOURCE=(HERE/"service.cc").read_text()
for name,task in FAULTS.items():
    excerpt=SOURCE.split(f"// BEGIN {name}\n")[1].split(f"// END {name}\n")[0]
    m.CASES[name]=(excerpt.strip(),task)
m.CASES.update(m.TRANSFER)


def smoke_calls(init,case,fixture):
    if case not in FAULTS:
        return m.smoke_calls(init,case,fixture)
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
        "ingress":r'''int main(void) {
            while (aidbg_wait(1500)) {
                if (aidbg_hit("admit")) {
                    target_local pkt;
                    target_local lane;
                    if (pkt->key != 731) continue;
                    printf("%u %u %d %u\n",pkt->key,pkt->zone,pkt->size,lane);
                    aidbg_bt(3);
                    return 0;
                }
            }
            return 1;
        }''',
        "cadence":r'''int main(void) {
            unsigned tags[4];
            int seen = 0;
            while (aidbg_wait(1500)) {
                if (aidbg_hit("decide")) {
                    target_local group;
                    if (group != 13) continue;
                    target_local tag;
                    tags[seen++]=tag;
                    if (seen == 4) break;
                }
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
            while (aidbg_wait(1500)) {
                if (aidbg_hit("quote")) {
                    target_local order;
                    target_local claimed;
                    if (order->shop != 27) continue;
                    printf("%u %u %d %d %d\n",order->shop,order->units,claimed,f.rate,f.bonus);
                    return 0;
                }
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
        "trim":"38 -57 3","ingress":"731 7 32 3","tariff":"27 11 143 13 9",
        "file":"filename=optics.xml","struct":"present=1","async":"value=45","timeout":"timeout",
    }
    case=row["case"]
    if case in expected:assert expected[case] in output,output
    if case=="ingress":assert "intake" in output,output
    if case=="cadence":
        tags=list(map(int,re.findall(r"tag=(\d+)",output)))
        cycle=[81,42,94,77]
        assert tags in [cycle[i:]+cycle[:i] for i in range(4)],output
    if case in ("breakpoint","frames"):
        assert row["audit"]["hits"]==1 and "sequence=" in output,output
    calls=[call[0] for call in row["audit"]["c_calls"]]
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
        used_hit=any("aidbg_hit" in src for src in srcs),
        used_pause=any("aidbg_pause" in src for src in srcs),
        used_local=any("target_local" in src for src in srcs),
        used_reg=any("aidbg_reg" in src for src in srcs),
    )
    row["live_ok"] &= bool(row["control"].get("target") and row["monitor"]["status"][1]>row["monitor"]["initial"][1])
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
            "entry",row["first_entry"],"wall_ms",row["wall_ms"],"hits",row["audit"]["hits"],flush=True)
        if not row["live_ok"]:raise RuntimeError("fixture or exit audit failed")
        if args.engine=="smoke":verify_smoke(row)


if __name__=="__main__":
    main()
