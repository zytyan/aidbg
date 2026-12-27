# QuickJS 暂停和分配基准

> 本目录保留旧版本的报告、参数和原始样本。复跑需要检出对应历史提交及当时的基准脚本。当前入口见[C 脚本指南](../../docs/extended-c.md)，实现和实测分别见[纯 C 设计](../../docs/c-script-design.md)和[验证记录](../../docs/c-script-validation.md)。

[原生句柄和按需绑定](eef095c/report.md)比较 `0dc8ce6` 和 `eef095c`，使用同一套脚本、采样口径和校验。保留了[原始计时](eef095c/samples.csv)、[会话线程 CPU](eef095c/cpu.json)、[汇总](eef095c/summary.json)、[分配探针](eef095c/probes.json)和[构建信息](eef095c/manifest.json)。[交换顺序复测](eef095c/reverse/summary.json)的数组是新版在前。另存了[发现控制台分配回退的首轮结果](e1b7ba8/report.md)。

[历史报告](b050656/report.md)比较 `a1c6719` 和 `b050656`，保留了 [1200 条计时样本](b050656/samples.csv)、[会话线程 CPU](b050656/cpu.json)、[计时和分配汇总](b050656/summary.json)、[分配探针](b050656/probes.json)和[构建信息](b050656/manifest.json)。该历史报告的数组中前一个值属于旧版，后一个值属于新版。历史样本里的 `pairbase` 和 `lazy` 分别是两版的运行标签。保留的数据不含进程内存、逐次分配地址或会话日志。

## 复跑

在空闲的 Linux x86_64 主机上从仓库根目录运行，需要 Python 3.10+、Rust 项目工具链、x86_64 musl 目标、Zig、GCC、GNU binutils、Git、tar 和本机 ptrace 权限。原始环境为 WSL2、Rust 1.100.0、Zig 0.15.2。只构建可信提交。脚本通过 git archive 取出指定版本，当前工作区的未提交改动不会参与测试。

先按 [live 夹具说明](../real-projects/live/README.md)准备固定版本的 memcached 和 libevent。如有缓存可直接复用。每轮启动新的 M02 实例和独立服务端，只附加到本轮创建的实例。无需模型、密钥或外部业务进程。

```bash
cache="$PWD/artifacts/qjs-cache"
tests/real-projects/live/fetch.sh "$cache" --libevent
tests/real-projects/live/build.sh "$cache"
```

下例比较历史优化版和当前提交。首次构建耗时较长，后续可以复用输出目录里的二进制。构建和测量都使用新目录，防止覆盖旧结果。

```bash
dir=$(mktemp -d /tmp/aidbg-qjs.XXXXXXXX)
tests/qjs_bench/build.sh b050656 "$dir/base"
tests/qjs_bench/build.sh HEAD "$dir/candidate"
python3 tests/qjs_bench/bench.py "$cache" "$dir/base" "$dir/candidate" "$dir/results"
python3 tests/qjs_bench/bench.py "$cache" "$dir/base" "$dir/candidate" "$dir/probes" --mode probes
```

- 用同一份 MCP 客户端运行两版，默认取后者的 `aidbg`，可用 `--client` 指定。需确保两版协议与该客户端兼容。
- `--mode timing` 只计时，`--mode heap` 只统计分配。缩短验证可加 `--rounds 2 --heap-rounds 2`，小样本仅用于验证脚本。离线用 `python3 tests/qjs_bench/test_bench.py` 重算历史计时指标并验证校验逻辑。
- 默认运行输出 `manifest.json`、`samples.csv`、`cpu.json` 和 `summary.json`。本地保留业务监测日志及计数版的调用地址、申请大小和事件类别。发布结果时记录两版提交、工具链、用例哈希和采样数。跨机器比较优先重跑同机基线。

## 采样口径

用例（旧版 `cases.json`）固定了实际脚本文本。所有计时请求在已预热的 14 线程夹具上调用 `withPauseAll`。计时版启用 MCP 审计，每个版本每项两组，每组先预热一次再测 50 次，顺序为旧、新、新、旧。每次请求结束后等待 9 ms，带字段输出的 256 槽扫描等待 22 ms。1024 槽单独启动四组，间隔 110 ms，在一次暂停内分两次调用 GDB，每段 512 槽。间隔不计入往返和暂停时间。

- `pause`、`pause95` 是每次请求中最长单线程暂停时长的中位数和最近秩 P95。`wall`、`wall95` 是客户端脚本往返的相应统计量。`cpu` 是会话线程 schedstat 的运行时间差除以请求数，包含请求间的活动。单位均为毫秒。
- 缺少线程停止或恢复事件、审计缺口、读取次数变化、字段输出条数变化、控制台快照不符或业务监测失败都会让该轮失败。检查日志后重测，不能把缺失的暂停时间填零。若更改了目标读取策略，应单独记录口径变化。
- 计数版复用计时版的 Release LTO 对象和 QuickJS 原生库，重定向分配符号后重新链接。关闭审计，每项预热一次再采集 18 次，只计会话线程的完整请求和请求间活动。`alloc` 为平均 malloc + calloc 次数，`quickjs` 为其中 addr2line 定位到 quickjs.c 的部分，`one_byte` 为其中单字节申请，`KiB` 为申请量。realloc 和非空 free 分列。释放可能跨请求，计数无法直接推出存活内存或暂停阶段的耗时占比。
- `probes` 独立测量空脚本、仅访问暂停数组长度、读取第一个 tid、读取全部 tid、提取全部 readRegisters 方法。各场景是独立请求，差值也包含脚本编译、循环和身份检查的变化。

## 寄存器字节码对照

[2deefa0 的结果](2deefa0/report.md)比较旧执行器、紧凑编码和定长 8 字节编码。两个候选共用同一提交。区分两种编码时，使用 manifest 中的 `encoding` 和 CSV 中的 `run`。直接对比宽度时，首轮 before 是定长版，after 是紧凑版。两组对照均交换顺序再计时一次。

从带有此版基准脚本的仓库根目录执行。沿用前面的缓存和工具链。下例用基线客户端贯穿三版。本次实测统一使用从 0dc8ce6 构建的客户端，具体哈希见 manifest。真实单步对照另需安装 GCC 并允许调试自己启动的进程。

```bash
dir=$(mktemp -d /tmp/aidbg-vm.XXXXXXXX)
tests/qjs_bench/build.sh eef095c "$dir/base"
tests/qjs_bench/build.sh 2deefa0 "$dir/compact" compact
tests/qjs_bench/build.sh 2deefa0 "$dir/wide" wide
python3 tests/qjs_bench/check_vm.py "$dir/base/aidbg" "$dir/base/aidbg-server" "$dir/compact/aidbg-server" "$dir/wide/aidbg-server"
python3 tests/qjs_bench/bench.py "$cache" "$dir/base" "$dir/compact" "$dir/results" --client "$dir/base/aidbg"
python3 tests/qjs_bench/bench.py "$cache" "$dir/compact" "$dir/base" "$dir/results/reverse" --mode timing --client "$dir/base/aidbg"
python3 tests/qjs_bench/bench.py "$cache" "$dir/wide" "$dir/compact" "$dir/width" --client "$dir/base/aidbg"
python3 tests/qjs_bench/bench.py "$cache" "$dir/compact" "$dir/wide" "$dir/width/reverse" --mode timing --client "$dir/base/aidbg"
```

## 单条命令扫描 1024 槽

循环预算测试（旧版 `check_loop.py`）在新的 M02 实例上先执行一次无限循环，检查 250 ms 超时后所有线程都已恢复。然后重放 v0.28.0 回归中 DeepSeek Flash 的原始脚本 21 次。每次检查 10 个连接的字段输出、后续类型查询、最终下标 1024、对应版本的读取记录和 14 个线程的暂停与恢复。首轮单列，后 20 轮统计暂停中位数和 P95。全程使用业务监测，无需调用模型。

从仓库根目录运行，缓存路径沿用前文设置。历史对照仍用固定的两段扫描，便于与有步数限制的版本比较。

```bash
bin=target/x86_64-unknown-linux-musl/release
cargo build --locked --release --target x86_64-unknown-linux-musl -p aidbg-client -p aidbg-server
python3 tests/qjs_bench/check_loop.py "$cache" "$bin/aidbg" "$bin/aidbg-server"
```

取消步数上限后的两轮本机 x86_64 musl Release 实测如下。数值均为单次请求中最长的单线程暂停时长，单位为 ms。两轮各自从新实例开始，所有扫描均完成，超时后 14 个线程全部恢复，业务监测通过。第二轮还逐次检查了脚本拼接返回的字段和线程结构体文本。

| 轮次 | 无限循环 | 首次扫描 | 后 20 次中位数 | P95 | 最大值 |
|---|---:|---:|---:|---:|---:|
| 1 | 251.154 | 8.951 | 4.173 | 11.594 | 15.342 |
| 2 | 251.213 | 7.723 | 5.327 | 8.559 | 9.398 |

## v0.29.0 读取计划

在同一台 x86_64 Linux 机器上使用 musl Release 和 MCP 审计。以旧、新、新、旧的顺序各启动一个 M02，每组预热一次，再运行 40 次 原始单段扫描（旧版 `check_loop.py`），请求间隔 110 ms。[逐次记录](scan-v029.csv)中每行取 14 线程中最长的单线程暂停，单位为 ms。所有请求均输出 10 个连接并恢复全部线程，四轮业务监测通过。测试期间机器也在执行本地模型回归，最大值容易受调度影响。

| 版本 | 次数 | 暂停中位数 | P95 | 最大值 | 往返中位数 |
|---|---:|---:|---:|---:|---:|
| 212a4ae | 80 | 5.103 | 6.357 | 6.813 | 9.058 |
| v0.29.0 候选 | 80 | 2.052 | 3.302 | 8.150 | 5.919 |

原脚本每轮的内存审计记录从 2118 条降为 72 条。先读 8 字节表指针和 8192 字节指针表，再对 10 个连接各读取 7 段字段。每次向量读取保留分段审计，完整传输共需 12 次读取调用。历史双段脚本独立读取两次表指针和两段 4096 字节表，共 74 条。基准按服务端版本校验旧版次数或新版区间长度与向量段数。

运行 `python3 tests/qjs_bench/check_plans.py "$bin"` 核对私有数组、共享内存、volatile、提前退出、打印历史和循环内切换指针类型。单独执行上面的循环预算测试，本轮无限循环在 252.136 ms 后恢复，随后 21 次扫描全部通过。
