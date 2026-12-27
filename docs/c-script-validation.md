# 纯 C 调试脚本验证记录

本次测量使用 2026-12-27 的工作树，走 MCP 客户端、服务端、Aro、Cranelift 和 aidbg 字节码。脚本使用 `c_run`、`aidbg_wait`、`aidbg_hit`、`target_local` 和带范围与超时的 `aidbg_pause`。旧版的 [TS 与嵌套 C 实验](extended-c-validation.md)单独保留。当前接口见[默认帮助](quick-start-summary.md)和[语言指南](extended-c.md)。

## 取样时对业务的影响

用 [测试进程](../tests/extended_c.cc) 的 `check_site(Port *item, unsigned sequence)` 做自然命中。每个脚本采 12 个事件，每个事件按源码名取两个形参，核对序号，并读取 `item->id` 求和。一次观察只安装一组探针。每轮都重开客户端、调试服务和业务进程，触发间隔至少 65 ms。

[基准程序](../tests/extended_c_bench.py)按引擎线程身份配对 `thread.stopped` 和 `thread.resumed`，再用 `c_hit.observed` 定位该脚本的停止。起点是跟踪线程首次观测到停止的时刻，不能覆盖内核已停但跟踪线程还未调度到的时间。`c_hit.elapsed_us` 还包含释放时的记账。安装、撤点、工具往返和业务线程心跳单独计量。

### 寄存器路径的前后对照

两版都使用 `target_local`。早期路径取得帧快照后解析位置，后续版本对静态可证的单寄存器标量和指针直接取值，省去栈快照和展开。保留帧路径用于栈上对象、分片、复杂位置及显式暂停。每个平台每版 9 轮。首次 9 个样本，后续含末次 99 个样本。单位为 µs，表内是中位数 / P95。

| 平台 | 路径 | 首次 | 后续 |
|---|---|---:|---:|
| 本机 x86-64，GNU | 统一帧查询 | 1,094 / 2,391 | 1,159 / 3,615 |
| 本机 x86-64，GNU | 入口寄存器 | 469 / 800 | 522 / 816 |
| 树莓派 AArch64，musl | 统一帧查询 | 3,996 / 5,540 | 5,138 / 5,930 |
| 树莓派 AArch64，musl | 入口寄存器 | 1,453 / 1,970 | 1,700 / 2,100 |

使用入口寄存器路径时，两种架构各交付 108 次，`hits.register_values` 各有 216 次取值。x86-64 对照使用同一夹具二进制。树莓派先后重编过夹具，两轮观察入口和脚本相同。不同构建、主机负载和缓存状态均可能影响数值。

### 后台观察与独立读取

使用 `--paired` 交替运行单独观察、观察加独立只读脚本。每次并发命中前，读者须扫完 343 项并输出就绪信息。业务在 `check_site` 返回后才更新 `volatile completed_checks`。读者看见它才能退出。逐条核对读者的实际内存事件覆盖命中时刻、返回值和业务进度。服务端优先处理停止和恢复，读者可在持有停止期间让出执行。

每组 9 轮各 108 次，按每轮第 2 到第 11 次组成 90 个中间样本。P95 取排序后的第 86 个。首次和末次分别 9 个。下表单位为 µs。

| 平台 | 同时在运行的脚本 | 首次中位 | 中间中位 / P95 | 末次中位 | 请求应答 P95 | 最大心跳间隔 |
|---|---|---:|---:|---:|---:|---:|
| x86-64，musl | 观察 | 425 | 627.5 / 895 | 956 | 1,327 | 25,323 |
| x86-64，musl | 观察和读取 | 391 | 424.5 / 634 | 699 | 1,106 | 8,118 |
| AArch64，musl | 观察 | 1,501 | 1,642.5 / 2,121 | 1,922 | 2,885 | 19,344 |
| AArch64，musl | 观察和读取 | 1,359 | 1,226.5 / 1,668 | 1,483 | 2,642 | 3,739 |

四组共 432 次全部交付，两个并发组的 216 次均找到读者在命中前后的读取记录。每轮业务计数前进，结束时没有遗留暂停。中间命中 P95 的变化符合[设计中的首轮门槛](c-script-design.md#plan)。并发组还会编译和等待读者，触发间隔较长。两组调度和预热不同，不能推断并发必然更快。

**长尾仍需关注。** x86-64 单独观察和并发观察中最长的命中暂停分别为 1.14 ms 和 7.72 ms，AArch64 分别为 2.28 ms 和 5.32 ms。两种架构各自最长的整组安装为 25.01 ms 和 18.42 ms。安装会临时暂停线程，表内最大心跳间隔覆盖安装、所有触发和撤点。请求应答从驱动发出一次业务命令到收到回执。

## 343 项扫描、原生调用与体积

每轮执行 4 对扫描，每对先普通读取再用 `volatile`。读取同一组 343 个 `Port`，229 项满足条件，结果均为 `39066`。两段程序都执行 572 次逻辑读取，审计记录的次数、方向和字节数与 VM 统计逐轮核对。普通版本多读了未用的字节，换来更少的系统调用。运行中整块读取仍不能保证跨线程一致性。

下表是配对测试两组共 18 个进程的中位数，时间单位为 µs。首轮指新服务端附加后的首次扫描。其余普通扫描 54 个样本，`volatile` 72 个。编译含类型查询和排队，VM 时间不含编译和工具往返。

| 平台 | 扫描 | 编译 | VM | MCP 往返 | 跨进程读取 | 字节 |
|---|---|---:|---:|---:|---:|---:|
| x86-64，musl | 首次 | 8,992 | 119.5 | 11,593 | 1 | 5,488 |
| x86-64，musl | 后续 | 3,223.5 | 91 | 5,307.5 | 1 | 5,488 |
| x86-64，musl | `volatile` | 2,721 | 570.5 | 5,597.5 | 572 | 1,259 |
| AArch64，musl | 首次 | 277,484 | 537.5 | 285,729.5 | 1 | 5,488 |
| AArch64，musl | 后续 | 20,681 | 544.5 | 29,751.5 | 1 | 5,488 |
| AArch64，musl | `volatile` | 18,599 | 5,816.5 | 32,871 | 572 | 1,259 |

树莓派首次扫描的前端解析中位数为 196.30 ms，其中类型查询 190.23 ms。符号和地址解析为 77.83 ms。后续类型查询为 10.46 ms。类型查询时间已包含在前端耗时内。该扫描无需停止目标。当前开销最值得跟踪的是首次加载 DWARF 和解析依赖。不能仅按跨进程读取次数推算工具总耗时。

每次执行 `add_to(&n,5)` 均验证返回值和出参为 42，原生调用确认返回一次。首次 / 后续 MCP 往返中位数在 x86-64 为 6.56 / 4.39 ms，在 AArch64 为 20.22 / 16.00 ms。首次包含共享区创建。

### 构建和内存

使用 Rust 1.100.0 和 Zig 0.15.2，以 `cargo build --release --locked --bins --target <目标>` 构建。两种 musl 版本以 `file` 和 `readelf` 验证为已去符号的静态 ELF。表内体积是未压缩字节数。内存按每轮服务端进程的 `/proc/<pid>/status` 中 `VmHWM` 读取，单位为 KiB，记录到对应阶段为止的累计峰值。它包括服务端、解析器、映射和审计开销。

| 平台 | 客户端字节 | 服务端字节 | 附加后峰值中位 | 扫描后峰值中位 | 全程峰值中位 / 最大 |
|---|---:|---:|---:|---:|---:|
| x86-64，musl | 5,808,480 | 15,384,296 | 14,444 | 19,202 | 20,470 / 20,712 |
| AArch64，musl | 5,140,328 | 13,652,968 | 12,828 | 42,030 | 42,820 / 44,568 |

以上配对数据的服务端 SHA-256 前 12 位分别为 `cc77def98e15` 和 `5fe7ea36a60d`。两平台的客户端均已核对内嵌帮助和当前文档内容。

## 覆盖范围

本机 `cargo test --workspace --locked` 通过 179 项，3 项默认跳过。另跑 `shared_backends` 通过，覆盖首选共享后端、`/dev/shm` 回退、两者不可用和撤销访问。另外两项是旧 Aro 探针与原生返回方式微基准，本轮未运行。Clippy 全目标检查通过。用 `cargo tree -e normal` 核对两个二进制都已移除 Oxc 和 QuickJS，客户端不依赖 Aro 和 Cranelift。

Linux x86-64 的 GNU、musl 构建和树莓派 AArch64 的 musl 构建均通过 `bash tests/run.sh --lease`。GNU 构建还跑了 485 条只读 GDB 对照，137 条核对值，321 条双方给诊断，其余分别检查布局、未绑定的便利变量、内存或反汇编显示。另在本机 [libuv 夹具](../tests/real-projects/libuv/verify.py)核对实际函数指针、`uv_run` 调用栈和停止清理。Windows 客户端完成 `x86_64-pc-windows-gnu` 交叉检查，未运行 Windows 原生测试。

| 检查 | 验证内容 |
|---|---|
| [编译器与 VM](../crates/aidbg-c/tests/execute.rs) | 多入口分支、嵌套控制限制、循环退出、辅助函数返回、只读快照、指针越界与代次、普通和 `volatile` 访问 |
| [任务与会话](../crates/aidbg-server/tests/c_session.rs) | 请求重试、文件身份、多站点和读者并发、等待超时、取消、独占冲突、共享异步出参、定义清理 |
| [显式暂停和恢复](../tests/extended_c.py) | 两个线程停在同一函数。一个块内按 A、B、A 选帧。读取负数、二维数组、位域、指针和字符串。错帧拒绝，旧 TID、到期和非法内存访问后恢复。两个同时命中串行交付，超过队列容量明确报错 |
| [共享区与 ABI](../tests/extended_c.py) | 目标原线程栈、12 个整数参数、10 个浮点参数与原生 GDB 对照。4,096 字节的栈和静态页分别填满，验证最后一字节和越界。原生调用计数核对派发前拒绝、返回前取消与异步完成 |
| [调用故障](../tests/inferior.py)与[传输中断](../tests/transport_mock.py) | 调用中信号、返回无法确认、隔离、丢失响应后按 ID 取回。副作用对照目标计数器 |
| [MCP](../tests/session.py)、[Web](../tests/web.py)、[GDB](../tests/source_step.py) | 工具表、帮助和文件输入、结果页、启动停止、信号、SSE、递归、异常、符号、独立调试文件、core 与 BTF |
| [审计](../tests/audit.py) | 编译、停止、命中、目标调用、失败、缺口和不完整日志。另用 [异步时序测试](../tests/async_timing.py)核对跨请求归属 |

在两种架构上用 `strace` 检查 5 次真实派发，覆盖同步出参、异步写回和全局对象。共享负载范围内跨进程搬运次数为 **0**。这个结论只覆盖被检查的出参和对象区间。原生调用仍要设置寄存器、处理线程栈和恢复现场，独立读取业务对象也仍有跨进程访问。

## 复跑

在允许跟踪自建测试进程的 Linux 主机执行。使用 Zig 0.15.2、Rust 工具链、GCC / G++、GDB 和 strace。安装 Clang 和 libc++ 可覆盖另一份 C++ 布局。跨架构复跑时，把该架构的两个二进制和夹具源码放到相应机器，在当地构建夹具并设置 `bins`。复现上表的静态版本时，在 x86-64 使用 `x86_64-unknown-linux-musl`，在 AArch64 使用 `aarch64-unknown-linux-musl`。下面示例使用本机默认目标。

```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked -p aidbg-engine shared_backends -- --ignored
cargo build --locked --release --bins
bins=target/release
AIDBG_TEST_BIN_DIR="$bins" AIDBG_TEST_EXPRESSIONS=1 bash tests/run.sh --lease
out=$(mktemp -d)
g++ -std=c++17 -g -O1 -pthread -fno-omit-frame-pointer -Wl,--export-dynamic \
    tests/extended_c.cc -o "$out/fixture"
python3 tests/extended_c_bench.py "$bins" "$out/fixture" "$out/paired.jsonl" \
    --paired --rounds 9 --hits 12 --interval-ms 65 --arrays 4
```

结果文件逐轮保存二进制大小和摘要、服务端内存峰值、编译明细、逻辑读和实际读取次数、命中时长数组、读者时间区间与业务心跳。保留原文件，再加 `--summarize` 可离线重算表格。`tests/run.sh` 自带短版双组检查。

## 调试任务回放

用 GNU Release 构建在本机隔离进程中执行 9 个基础任务、3 个迁移任务、5 个服务任务。17 个固定脚本均通过，错误调用为 0，业务进度和退出清理通过。基础与迁移任务另用 `--strict-actions` 复核调用计数，5 个服务任务核对命中数据和预期调用。需要 bubblewrap 和可用的用户命名空间。

```sh
python3 tests/c-control/build.py "$out/service"
python3 tests/extended_c_models.py "$bins" "$out/fixture" "$out/base" --engine smoke --label pure-c
python3 tests/extended_c_report.py "$out/base" --strict-actions
python3 tests/extended_c_models.py "$bins" "$out/service" "$out/transfer" --engine smoke --label pure-c --transfer
python3 tests/extended_c_report.py "$out/transfer" --transfer --strict-actions
python3 tests/c-control/trials.py "$bins" "$out/service" "$out/ops" --engine smoke --label pure-c --cases table trim ingress cadence tariff
python3 tests/c-control/summarize.py "$out/ops" --fixture "$out/service"
```

## 尚未验证

真实模型需在独立会话另跑。此次没有可供回归驱动使用的 DeepSeek 凭据，本地 Qwen 35B A3B 服务在回环端口 18089 也不可用。固定脚本仅用于检查任务、工具和现场恢复，不能据此评价模型会否主动选对 API、定位成功率或首次正确率。发布前按[项目规则](../AGENTS.md)补跑 DS Flash Low 开启思考的文案对照和本地 Qwen 现场安全回归。操作见[回归驱动说明](../tests/c-control/README.md)。

本轮使用可重建的进程，未在生产服务上做负载试验。未用同一版夹具重新构建旧 TS 版本，因此没有给出跨语言加速比。上面的数值是夹具观测值。信号、中断和内核调度可能推迟恢复。已派发的目标函数可以自行阻塞或改变业务状态，调试器无法撤销副作用。
