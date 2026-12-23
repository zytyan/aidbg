# QuickJS 暂停和分配基准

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

[用例](cases.json)固定了实际脚本文本。所有计时请求在已预热的 14 线程夹具上调用 `withPauseAll`。计时版启用 MCP 审计，每个版本每项两组，每组先预热一次再测 50 次，顺序为旧、新、新、旧。每次请求结束后等待 9 ms，带字段输出的 256 槽扫描等待 22 ms。1024 槽单独启动四组，间隔 110 ms，在一次暂停内分两次调用 GDB，每段 512 槽。间隔不计入往返和暂停时间。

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
