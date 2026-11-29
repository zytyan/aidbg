"""Render a self-contained HTML report from dsh provider metering records."""

import argparse
import json
from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path
from zoneinfo import ZoneInfo

LABELS = {
    "system": "系统提示",
    "schemas": "工具定义",
    "results": "工具结果",
    "calls": "工具调用",
    "thinking": "思考",
    "assistant": "助手历史文本",
    "user": "用户输入与上下文",
    "answer": "助手文本（含中间说明）",
    "tool_round": "含工具调用的请求",
    "text_round": "无工具调用的请求",
}
COLORS = dict(
    zip(
        LABELS,
        [
            "#285c85",
            "#dc8500",
            "#2d7965",
            "#8260a6",
            "#a34955",
            "#6885a0",
            "#646968",
            "#307391",
            "#8260a6",
            "#307391",
        ],
    )
)


def chart(values):
    total = sum(values.values())
    if not total:
        return "<p>无可分配样本</p>"
    items = [(k, v / total * 100) for k, v in values.items() if v]
    bar = "".join(
        f'<i style="width:{pct:.6f}%;background:{COLORS[k]}"></i>' for k, pct in items
    )
    labels = " · ".join(
        f'<b style="color:{COLORS[k]}">{LABELS[k]} {pct:.1f}%</b>' for k, pct in items
    )
    return f'<div class="bar">{bar}</div><div class="legend">{labels}</div>'


def local_time(t):
    return (
        datetime.fromisoformat(t)
        .astimezone(ZoneInfo("Asia/Shanghai"))
        .strftime("%Y-%m-%d %H:%M:%S")
    )


def classify(text):
    text = text.lower()
    for keys, label in [
        (
            [
                "typescript",
                "compilation failed",
                "script_unawaited_promise",
                "check failed",
                "check_failed",
                "does not exist on type",
                "error ts",
            ],
            "脚本类型检查",
        ),
        (
            [
                "unsupported",
                "unknown tool",
                "unknown command",
                "not supported",
                "not implemented",
            ],
            "命令或能力不受支持",
        ),
        (
            ["typeerror:", "referenceerror:", "bigint are forbidden"],
            "JS 运行时类型或名称错误",
        ),
        (["no local or parameter named"], "在当前帧按变量名查询了类型名"),
        (["invalid", "parameter", "schema"], "参数或调用格式"),
        (["timed out", "timeout", "deadline"], "等待或查询超时"),
        (
            [
                "paused",
                "not stopped",
                "no target",
                "no active",
                "target exited",
                "select a target",
                "target changed",
                "no longer exists",
            ],
            "目标或线程状态",
        ),
        (
            ["symbol", "dwarf", "variable", "unavailable", "not found"],
            "符号、变量或信息不可用",
        ),
    ]:
        if any(k in text for k in keys):
            return label
    return "其他工具诊断"


def compare_baseline(root, modes, new_causes):
    # Historical reports classified the longer of the two retained excerpts.
    old_causes = Counter()
    revisions = set()
    for mode in modes:
        trial = root / mode
        revisions.add(json.loads((trial / "meta.json").read_text())["commit"])
        for line in (trial / "usage.jsonl").read_text().splitlines():
            row = json.loads(line)
            if row["type"] == "result" and row["error"]:
                old_causes[classify(max(row["preview"], row["diagnostic"], key=len))] += 1
    if len(revisions) != 1:
        raise ValueError("baseline builds differ")
    changes = [
        ("命令或能力不受支持", "补充 x/i、共享库、混合反汇编和连续命令，在 gdb help 中列出可用参数。"),
        ("脚本类型检查", "为可空字段、映射起始地址、线程控制权和跨脚本名称提供诊断示例。"),
        ("目标或线程状态", "允许主动释放目标的脚本打印结果，目标已退出时提示可执行的操作。"),
        ("JS 运行时类型或名称错误", "在帮助和异常中指出 bigint 的序列化入口，以及步进操作所需的线程类型。"),
    ]
    rows = "".join(f"<tr><td>{label}</td><td>{old_causes[label]}</td><td>{new_causes[label]}</td><td>{change}</td></tr>"
                   for label, change in changes)
    old_total, new_total = sum(old_causes.values()), sum(new_causes.values())
    return f"""<h2>同档复测对照</h2><p>基线提交 <code>{escape(revisions.pop())}</code>。
本表仅比较 {"、".join(modes)}。旧报告三档共 37 次错误，按报告顺序选取的前四类为 8、8、8、4 次。
相同档位的全部工具错误由 {old_total} 次变为 {new_total} 次。每档各运行一次，模型会选择不同的工具路径。
本轮记录优先保留具体错误行，以减少较长输出遮挡诊断的情况。</p>
<table><tr><th>旧报告中的类别</th><th>基线同档</th><th>本轮同档</th><th>本次改动</th></tr>{rows}</table>"""


def render(root, commit_time, modes, baseline=None):
    blocks = []
    table = []
    revisions = set()
    all_causes = Counter()
    for mode in modes:
        trial = root / mode
        meta = json.loads((trial / "meta.json").read_text())
        revisions.add(meta["commit"])
        if meta["mode"] != mode:
            raise ValueError("trial mode mismatch")
        rows = [json.loads(x) for x in (trial / "usage.jsonl").read_text().splitlines()]
        requests = [r for r in rows if r["type"] == "usage"]
        if not requests or any(r["effort"] != mode for r in requests):
            raise ValueError("missing requests or mismatched API effort")
        names = {r["id"]: r["name"] for r in rows if r["type"] == "call"}
        results = {r["id"]: r for r in rows if r["type"] == "result"}
        si = so = hits = 0
        inputs = Counter()
        outputs = Counter()
        exact_in = Counter()
        exact_out = Counter()
        usage_table = []
        for index, r in enumerate(requests, 1):
            u = r["usage"]
            cached = u.get("cache_read_input_tokens", 0)
            it = u["input_tokens"] + cached + u.get("cache_creation_input_tokens", 0)
            ot = u["output_tokens"]
            usage_table.append(
                f"<tr><td>{index}</td><td>{it:,}</td><td>{cached:,}</td><td>{ot:,}</td><td>{escape(str(r['reason']))}</td></tr>"
            )
            si += it
            so += ot
            hits += cached
            key = "tool_round" if r["reason"] == "tool_use" else "text_round"
            exact_in[key] += it
            exact_out[key] += ot
            for total, weights, counter in [
                (it, r["inputBytes"], inputs),
                (ot, r["outputBytes"], outputs),
            ]:
                denom = sum(weights.values())
                if denom:
                    for k, v in weights.items():
                        counter[k] += total * v / denom
        errors = [
            (
                names.get(id, "未知"),
                r["diagnostic"] if r["diagnostic"] and r["diagnostic"] not in r.get("preview","") else r.get("preview") or r["diagnostic"],
            )
            for id, r in results.items()
            if r["error"]
        ]
        calls = Counter(names.values())
        causes = Counter(classify(s) for _, s in errors)
        all_causes.update(causes)
        table.append(
            f"<tr><th>{mode}</th><td>{len(requests)}</td><td>{si:,}</td><td>{hits:,}</td><td>{so:,}</td><td>{len(names)}</td><td>{len(errors)}</td><td>{len(names.keys() - results.keys())}</td></tr>"
        )
        aidbg_calls = sum(n for k, n in calls.items() if k.startswith("mcp__aidbg__"))
        native_calls = sum(calls.values()) - aidbg_calls
        summary = " · ".join(
            f"{escape(k.removeprefix('mcp__aidbg__'))} × {v}"
            for k, v in calls.most_common()
        )
        details = "".join(
            f"<li><b>{escape(n)} · {classify(s)}</b><pre>{escape(s)}</pre></li>"
            for n, s in errors
        )
        answer = (trial / "answer.txt").read_text(errors="replace")
        review_file = trial / "review.txt"
        review = escape(review_file.read_text().strip()) if review_file.exists() else ""
        blocks.append(f"""<section><h2>{mode}</h2><p>{local_time(meta["start"])} 至 {local_time(meta["end"])}，北京时间。dsh 退出码 {meta["exit"]}。</p>
<p>{review}</p><h3>官方用量按请求用途分组</h3><p>输入</p>{chart(exact_in)}<p>输出</p>{chart(exact_out)}
<h3>内容用途占比估算</h3><p>输入</p>{chart(inputs)}<p>输出</p>{chart(outputs)}
<h3>工具调用与错误</h3><p>aidbg 命名空间 {aidbg_calls} 次（含未知工具尝试），dsh 原生工具 {native_calls} 次。</p><p>{summary}</p><p>{"；".join(f"{k} {v} 次" for k, v in causes.most_common()) or "已观察到的返回中未识别出工具错误。"}</p><details><summary>查看 {len(errors)} 条错误回包摘录</summary><ol>{details}</ol></details>
<details><summary>逐请求官方计数（{len(requests)} 条）</summary><table><tr><th>序号</th><th>输入</th><th>其中缓存命中</th><th>输出</th><th>停止原因</th></tr>{"".join(usage_table)}</table></details>
<details><summary>本档最终答复</summary><pre>{escape(answer)}</pre></details></section>""")
    if len(revisions) != 1:
        raise ValueError("trial builds differ")
    sha = revisions.pop()
    guidance = {
        "脚本类型检查": "在诊断旁给出能直接套用的签名，例如 Thread 和 ControlledThread 的区别，以及可空返回值如何收窄。",
        "目标或线程状态": "在退出、切换目标和脚本恢复的回包中显示当前目标与停点状态，使下一步可用操作更容易判断。",
        "命令或能力不受支持": "在未知工具或 GDB 命令的错误中列出最接近的有效 MCP 工具、脚本入口或帮助主题。",
        "符号、变量或信息不可用": "遇到同名 DWARF 类型时提供候选模块和限定查询示例。",
        "在当前帧按变量名查询了类型名": "在 ptype 或变量查询失败时提示按类型名查询 DWARF 的入口，并区分变量名和类型名。",
        "参数或调用格式": "将参数错误与有效的最小调用示例并列。",
        "JS 运行时类型或名称错误": "在错误中保留脚本行列及相关对象的可用方法。",
        "等待或查询超时": "分别报告等待超时和进程退出，并指明还可读取哪些已采集结果。",
        "其他工具诊断": "从这些样本补全机器可读的错误码；部分回包的预览被截断，根因需单独核对。",
    }
    improvements = "".join(
        f"<tr><td>{kind}</td><td>{n}</td><td>{guidance[kind]}</td></tr>"
        for kind, n in all_causes.most_common()
    )
    return f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>aidbg · dsh 评测</title>
<style>body{{font:16px/1.6 system-ui,sans-serif;color:#1b3041;margin:2em auto;max-width:62rem;padding:0 1rem;background:#fafaf8}}h1,h2{{line-height:1.2}}h2{{margin-top:2em}}table{{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}}td,th{{padding:.4em;border-bottom:1px solid #bbc6c9;text-align:right}}th:first-child{{text-align:left}}.table{{overflow:auto}}.bar{{display:flex;height:1.3rem;border-radius:.25rem;overflow:hidden}}.legend{{font-size:.86rem}}pre,code{{white-space:pre-wrap;overflow-wrap:anywhere}}section{{border-top:1px solid #bbc6c9;margin-top:2em}}summary{{cursor:pointer}}</style>
<h1>aidbg 调试能力评测 · 官方 dsh</h1><p>被测提交 <code>{escape(sha)}</code>，提交时间 {local_time(commit_time)}（北京时间）。目标 {escape(meta["arch"])}，Linux {escape(meta["kernel"])}，Node {escape(meta["node"])}，官方 dsh {escape(meta["dsh"])}，模型 deepseek-flash。</p>
<p>每档一次，独立会话运行同一份带 DWARF 的 libuv v1.50.0 题包。A 正常退出，B 输出 ready 后持续等待。输入/输出预算分别为 none、low 各 40M / 100K，{"high 为 80M / 500K。" if "high" in modes else ""}none 使用官方 off 档。每档样本量为一，结果反映本次各档运行。</p>
<div class="table"><table><thead><tr><th>思考档</th><th>模型请求</th><th>输入</th><th>其中缓存命中</th><th>输出</th><th>工具调用</th><th>错误</th><th>返回未观察</th></tr></thead><tbody>{"".join(table)}</tbody></table></div>
<p>输入包含官方 Messages 的 input_tokens、cache_read_input_tokens、cache_creation_input_tokens，输出取 output_tokens。按请求用途的图以实际 stop_reason 分组，整次请求的用量归入其组。内容用途图按各次请求内相应 UTF-8 字节占比分摊官方 token 总量；协议未逐块提供用途 token 数，汉字、代码和 JSON 的编码密度会影响估算。工具调用按 provider 发出的 tool_use ID 去重，错误按回传的 is_error 或可识别的脚本诊断统计。诊断类别用于定位改进方向，无法单靠工具错误计数判断最终答复正确性。</p>
{compare_baseline(baseline, modes, all_causes) if baseline else ""}
<h2>从错误回包得到的改进方向</h2><div class="table"><table><tr><th>主要原因</th><th>本轮合计</th><th>可采取的改动</th></tr>{improvements}</table></div>
{"".join(blocks)}
<p>二进制与题包 SHA-256 <code>{escape(json.dumps(meta["sha256"], ensure_ascii=False))}</code></p>
<p><a href="https://github.com/deepseek-ai/deepseek-harness/tree/dsh-v{escape(meta["dsh"])}">DeepSeek 官方 dsh 源码</a></p></html>"""


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("root", type=Path)
    p.add_argument("html", type=Path)
    p.add_argument("--commit-time", required=True)
    p.add_argument("--modes", nargs="+", choices=("none","low","high"), default=("none","low","high"))
    p.add_argument("--baseline", type=Path)
    a = p.parse_args()
    html = render(a.root, a.commit_time, a.modes, a.baseline)
    a.html.write_text("\n".join(line.rstrip() for line in html.splitlines()) + "\n")
