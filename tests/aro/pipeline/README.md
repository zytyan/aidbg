# 嵌入式编译和实时读取实验

> 本文记录嵌入式编译原型。涉及旧 TS 对照或临时修改服务端的步骤需使用原版本。当前入口见[C 脚本指南](../../../docs/extended-c.md)，实现和实测分别见[纯 C 设计](../../../docs/c-script-design.md)和[验证记录](../../../docs/c-script-validation.md)。

在仓库根目录执行，要求 Linux x86-64 或 AArch64、项目 Rust 工具链及对应 musl target、Zig 0.15.2、G++ 和读取自建子进程的权限。这个测试包独立锁定依赖，不会给生产 server 引入 Cranelift。

```sh
python3 tests/aro/benchmark.py
```

加 `--both` 同时测两个架构的文件体积，只有本机架构会运行。加 `--build-only` 只编译。再次运行和查看 IR 可以直接调用产物。

```sh
dir=target/aro-pipeline
exe="$dir/cargo/$(uname -m)-unknown-linux-musl/release/aro-pipeline"
"$exe" "$dir/fixture" tests/aro/pipeline/ports.c
"$exe" "$dir/fixture" tests/aro/pipeline/ports.c --dump
strace -e process_vm_readv "$exe" "$dir/fixture" tests/aro/pipeline/ports.c --once
```

`--dump` 打印 Aro 生成的栈操作、优化后的 CLIF 和寄存器字节码。`--once` 只运行编译和整块读各一次，便于核对系统调用。计时请用默认模式，不要挂 strace。

## 数据流

1. [夹具](../fixture.cc) 在独立进程按原来的 C++ 逻辑初始化数组并计算校验值。它只发送地址、可读长度和校验值，随后等待控制管道，未被调试器暂停。关闭管道后退出。
2. [前端适配器](src/frontend.rs) 用 gimli 和 object 从夹具真实的 DWARF 5 建立一个仅覆盖 Port 和无符号整数字段的小表。编译脚本时，静态链接的 [Aro](../library.zig) 经 C ABI 借用这张表，按需把类型和字段注入 AST。类型表初始化独立计时，重复编译时保留该表。整个流程没有工作进程或编译 IPC。
3. [编译器](src/compiler.rs) 消费 Aro 的栈操作文本，按实际标签、跳转和位域布局构建 SSA。使用 Cranelift 0.139.1 的验证、控制流分析和 e-graph 优化，不生成机器码。[字节码生成器](src/bytecode.rs) 直接遍历优化结果，将块参数转换为边上的寄存器复制。数组基址是运行时参数。
4. [VM](src/vm.rs) 对普通访问在第一次实际读取时尝试读取已声明数组的完整范围，失败时允许对不可读的推测区间退回按字段读。每次执行都重置缓存有效性。volatile load 独立读取。计数器统计真实系统调用和返回字节，也会统计未完成的请求。仅支持夹具的单个已知大小的可读数组，不推测任意目标映射。
5. [控制程序](src/main.rs) 首先校验原生结果、标量读、volatile 读和修改循环上界及初值的结果。随后预热 50 次并测量 1000 次，每次从 C 文本重新编译，直接记录从编译到执行结束的耗时。另测相同字节码禁用缓存和 volatile 源码的耗时。每轮校验读次数、字节数和结果。最后让夹具修改一个命中元素，再用旧字节码验证缓存没有跨请求复用。

## 体积

```sh
AIDBG_MVP_SOURCE=/path/to/pre-evalC/source python3 tests/aro/server_size.py
```

此步骤在临时副本中按相同 release 配置编译两次接入前的 server，需要提前缓存依赖。第二次加入只供测量的本地参数入口，保证前端、中端、VM 和夹具控制代码可达。当前版本两种架构的完整体积见[验收记录](../../../docs/extended-c-validation.md)。实际运行临时副本可以用下面的命令。

```sh
target/aro-pipeline/$(uname -m)/server-with-scan --test-aro target/aro-pipeline/fixture tests/aro/pipeline/ports.c
```

这是链接增量实验，未接入 server 的会话、MCP 或生产类型索引。独立二进制带有计时和校验逻辑。字节码大小只算指令数组。只读基准只覆盖 [ports.c](ports.c) 用到的无符号运算、局部变量、分支和数组字段，禁止向目标写入。它使用自建的稳定数组，数据发生变化时实际读取不会保证一致快照。另有[共享局部变量与目标调用实验](../calls/README.md)复用这套编译器和 VM，并通过 aidbg 引擎执行真实调用。两个实验都没有实现通用 C 或原子访问。

## 布局对照

下列命令只把临时夹具里的第一个 `id` 调整为按 8 字节对齐。用原来的脚本和 VM 检查 DWARF 驱动的寻址。G++ 14.2 上元素大小从 16 变为 24，字段偏移从 4 变为 8，预期单次读取 8232 字节，总和仍为 39066。

```sh
dir=target/aro-pipeline
sed '0,/    unsigned id;/{s/    unsigned id;/    alignas(8) unsigned id;/;}' tests/aro/fixture.cc > "$dir/alternate.cc"
g++ -std=c++17 -gdwarf-5 -O0 "$dir/alternate.cc" -o "$dir/alternate"
strace -e process_vm_readv "$dir/cargo/$(uname -m)-unknown-linux-musl/release/aro-pipeline" "$dir/alternate" tests/aro/pipeline/ports.c --once
```

## 本次测量

基于 382d8a6 的工作树，Rust 1.100.0，Zig 0.15.2 ReleaseSafe，Cranelift 0.139.1 开启验证，Rust release 静态 musl，LTO，单 codegen unit，去除符号。两台机器均用 G++ 14.2 编译 DWARF 5 夹具。x86-64 在 WSL2、i3-12300T 上运行，AArch64 在 Raspberry Pi 4 Model B 上运行。下表单位为微秒，每格给出 P50 / P95。

| 操作 | x86-64 | AArch64 |
|---|---:|---:|
| Aro 和前端传递 | 213.934 / 336.738 | 1189.220 / 1268.663 |
| CLIF 构建 | 9.660 / 17.971 | 56.147 / 62.498 |
| CLIF 验证与优化 | 62.148 / 108.148 | 331.012 / 373.105 |
| 字节码生成 | 2.453 / 3.767 | 16.722 / 18.555 |
| 完整编译 | 290.010 / 463.828 | 1602.805 / 1702.859 |
| 整块读与 VM 执行 | 13.241 / 18.489 | 97.720 / 102.331 |
| 编译到执行结束 | 303.142 / 481.628 | 1701.434 / 1802.765 |
| 按字段读取与 VM 执行 | 231.489 / 309.248 | 1378.476 / 1417.382 |
| volatile 与 VM 执行 | 230.967 / 324.463 | 1377.495 / 1422.605 |

首次单次样本从读取 ELF 开始，包含夹具类型表、编译器初始化、编译和执行，分别为 0.931 ms 和 5.390 ms。计时不含启动测试进程、读取脚本文本、调试会话附加、审计、MCP 或网络。输出为 39 条 8 字节指令。每轮有 572 次逻辑读取，普通路径读 1 次 5488 字节，逐字段和 volatile 路径读 572 次共 1259 字节。两机分别用 strace 核实普通路径。每轮的原生校验值均为 39066，修改首个元素后为 39067。

独立 ELF 分别为 2989368 字节和 2653952 字节。同一工作树的 x86-64 server 对照为 18479560 字节和 20951104 字节，增量 2471544 字节。链接副本的测试入口也返回 39066，读 1 次 5488 字节。
