# aidbg

aidbg 是面向 Agent 的 Linux 调试器。客户端通过 MCP stdio 接收请求，通过明文 gRPC 访问服务端。服务端支持 Linux x86-64 和 AArch64，调试与服务端架构一致的 64 位目标。客户端也支持 Windows x64。

根目录的 `cargo build --bins` 构建客户端和服务端。[扩展 C 编译器](crates/aidbg-c/src/lib.rs) 只链接到服务端。Windows 只需构建 `aidbg-client`。客户端与服务端请使用同一版本。本次 gRPC 和 MCP 接口有不兼容变更。

脚本统一用 `c_run` 提交 C 源码。详见[纯 C 脚本设计](docs/c-script-design.md)和[跨架构验证记录](docs/c-script-validation.md)。Aro 解析并检查类型，Cranelift 优化后生成 aidbg 字节码，在调试器的 VM 中解释执行。`int main(void)` 是入口，没有 `main` 就只登记定义。读取现有进程时从 `attach({pid})` 和运行中全局变量查询开始。

`strlen`、`snprintf`、`atoi` 等[常用 C 函数](docs/extended-c.md#work-with-c-data-in-the-debugger)在 VM 中执行。两次采样之间可用 `<unistd.h>` 的 `usleep(100000)` 等待 100 毫秒。调用目标业务函数时提供核实过的原型和 `c_run.tid`，直接写 `factory_read(64, &out)`。要特意调用目标进程的同名实现，用 `aidbg_run_in_target(atoi(text))`，仅指定最外层这一次调用。

## 会话审计和动作反馈

使用 `aidbg mcp --audit-log ./case.jsonl` 记录一次调试，用 `aidbg audit report ./case.jsonl` 离线查看回包、暂停和异常摘要。默认关闭。请使用新文件，分享前检查源码、目标内存和进程输出中的敏感信息。完整格式、关联方式和缺口处理见[审计说明](docs/audit.md)。

使用 `output_format:"structured"` 查看任务的 `calls`、`pauses`、`hits`、`reads` 和 `bytes`。`script_wait` 可按游标重复取页。`status` 查看当前现场和活动任务，查询不会接管脚本输出。

## 下载

GitHub Release 分别提供客户端 `aidbg-client-*` 和服务端 `aidbg-server-*`。Windows x64 提供客户端 ZIP，Linux x86-64 和 AArch64 提供客户端和服务端的 tar.gz。AArch64 统一使用 `linux-aarch64` 包。

## 启动

在 Linux 调试主机上构建并启动服务端。编译服务端需要 Zig 0.15.2。将 `zig` 放入 `PATH`，或通过 `ZIG` 指定该版本的可执行文件。构建脚本在 Cargo 输出目录中复制并校验 Aro 解析器源码。编译后的服务端已包含 C 前端、Cranelift 优化和字节码执行器，运行时无需安装 Zig。单独构建客户端也无需 Zig。

```sh
cargo build --release --locked -p aidbg-server
state_dir="$(mktemp -d)"
target/release/aidbg-server --state-dir "$state_dir" --socket "$state_dir/aidbg.sock"
```

`c_run` 将内联源码或客户端文件内容提交给服务端。使用 `server` 时服务端直接读取文件。开启审计后，客户端会收到完整源码和检查记录。请仅允许可信客户端访问调试服务。

在 MCP 客户端配置中，将 `command` 设为 `aidbg` 可执行文件的绝对路径，`args` 设为 `["mcp"]`。启动后调用 MCP 工具 `connect`，传入 `{"socket": "/absolute/path/to/aidbg.sock"}`。跨主机或从 Windows 连接时，在服务端使用 `--listen HOST:PORT`，再向 `connect` 传入 `{"endpoint": "http://HOST:PORT"}`。明文服务应仅绑定可信网络或通过 SSH 转发访问。`aidbg help mcp` 提供两种服务端启动方式。

### Web 界面（客户端侧）

客户端内置 Web 控制台（HTTP + SSE），支持多人查看调试会话。GDB 面板保留人工断点和步进，C 面板支持指定 TID、等待布点、读取结果、取消任务和清理定义。

```sh
# 伴随 MCP 启动（通过同一会话查看调试轨迹）
aidbg mcp --web

# 独立 Web 客户端（不启 MCP，直接连接调试服务端）
aidbg web --socket "$state_dir/aidbg.sock"

# 局域网多人围观：非回环地址默认只读；需要写入时显式启用 --writable 或 --token
aidbg web --listen 0.0.0.0:28765 --endpoint http://HOST:PORT --token YOUR_TOKEN
```

回环地址默认可交互（可用 `--readonly` / `--web-readonly` 锁定为只读）；非回环地址默认只读（需显式传 `--writable` / `--web-writable` 或 `--token` / `--web-token` 允许写操作）。被动刷新只调用保留缓冲区的只读 `status`，不会截胡 MCP 的脚本输出或停点事件。

每个调试会话拥有一个调试目标。连接地址按显式参数、当前连接地址、`AIDBG_SERVER` 的顺序选取。Unix 上还可使用已存在的 `~/.aidbg/aidbg.sock`。服务端需通过 `--socket` 或 `--listen` 监听对应地址。客户端通过心跳维持会话，短暂断线后自动恢复原目标。服务端连续 1 小时未收到客户端请求或心跳后释放目标。目标函数尚未返回时会话自动续租。客户端重启后，可在租约内传回 `connect` 返回的 `session` 令牌来恢复会话。已过期的令牌会收到明确错误。需要新建会话时可传 `new_session: true`。显式指定新令牌时也需传该选项，并使用 24 至 128 个 ASCII 字母、数字、连字符或下划线组成的未使用令牌。调用响应在断线中丢失时，先用 `status` 核对结果。 `connect` 和 `status` 均显示 client/server 的构建版本。

## MCP 工具

默认返回可读文本。需要完整字段时传 `output_format:"structured"`。`docs({})` 和 MCP 初始化共用 [Quick Start](docs/quick-start-summary.md)。资源 `aidbg://c` 提供 [C 参考](docs/extended-c.md)。

| 工具 | 参数和用法 |
| --- | --- |
| `connect` | 连接服务端。填写 `socket` 或 `endpoint`，也可使用当前地址或 `AIDBG_SERVER`。用 `session` 恢复已有会话，用 `new_session: true` 新建。 |
| `docs` | 可在连接前调用。`section` 支持 `guide`、`c`、`core_dump` 和 `all`。 |
| `shell` | 在服务端执行命令，例如 `shell({command:"ps -eo pid,ppid,comm,args"})`。可指定工作目录 `cwd` 和超时 `timeout_ms`，默认 10000 ms。 |
| `attach` | 用 `attach({pid})` 附加并保持业务运行。`scratchpad:false` 禁用目标调用所需的准备。 |
| `run` | `path` 是服务端程序的绝对路径，`arg` 是可选字符串数组。默认停在 exec，`pause:false` 直接运行。 |
| `core_open` | `path` 是服务端上的 ELF core 或 zstd 压缩的 core，可指定 `executable`、`debug_symbols` 和与 core 匹配的 `btf` 文件。后台解压和建索引期间可用 `status` 查看当前目标，打开成功后才切换。 |
| `gdb` | `command` 接受 GDB 命令，支持分号或换行分隔。用 `ptype /o Packet` 查布局，用 `whatis work` 和 `info scope work` 查函数原型、参数名及局部变量。支持 `p`、`info threads`、`thread apply all bt` 和 `disassemble /m`。 |
| `c_run` | `src`、`client`、`server` 三选一。文件为 UTF-8 的 `.c`，源码上限 64 KiB。可传 `tid`、`until`、`result_wait_ms`。 |
| `script_wait` | `script_id` 必填。不传 `after` 时等结束并从头读。传 `after:0` 开始增量读取，按本任务的 `next` 翻页。 |
| `script_cancel` | 按 `script_id` 幂等取消。正在执行的目标调用需要先安全返回。 |
| `c_clear` | 在目标空闲且业务已结束指针使用后清理脚本定义、全局及静态对象。 |
| `status` | 查看运行状态、停点、未决信号、活动任务和近期终态。 |

## 检查运行中的目标

将 PID 和变量名替换成实际值。

```
connect({})
attach({pid:1234})
c_run({src:"extern unsigned target_word; int main(void){return target_word;}"})
gdb({command:"p target_word; info threads"})
```

`rc` 是 `main` 的有符号 32 位返回值。用 `printf` 输出大整数、指针和多项结果。DWARF 提供目标类型和布局。引用结构体时可以省略 `struct`，例如 `extern Packet packet;`。脚本自己声明 `struct Pair { int a, b; };` 后也能直接写 `Pair p;`。命名空间类型可写 `extern demo::Node ports[343];`，已知模块相对位置时可写 `extern unsigned word@libxxx.so+0x1234;`。普通数组循环由执行器自动合并读取，必须逐次取值的字段用 `volatile`。

目标是数组时可以写 `extern Port ports[];`，用已知元素个数遍历。使用 `sizeof ports` 时应写明长度，例如 `extern Port ports[343];`。目标是指针变量时才写 `extern Port *ports;`。DWARF 中的文件作用域枚举常量可以直接用于 `if (c->state == conn_closed) continue;` 和 `case conn_closed:`，脚本内的声明优先。

## 观察函数入口

在运行中的服务上用 `c_run({src:...})` 提交完整程序。替换函数和参数名。下面的例子跳过不匹配的请求，取到第一笔匹配的请求就退出。1500 ms 覆盖整个观察窗口。

```c
#include <aidbg.h>
#include <stdio.h>
int main(void) {
    aidbg_listen {
        aidbg_breakpoint("quote") {
            target_local order;
            target_local claimed;
            if (order->shop != 27) continue;
            printf("units=%u claimed=%d\n", order->units, claimed);
            return 0;
        }
        aidbg_timeout(1500ms) { break; }
    }
    puts("timeout");
    return 1;
}
```

只取一次用 `aidbg_listen(once) { aidbg_breakpoint("work") { aidbg_bt(3); } }`。持续监听用 `aidbg_listen`，各分支共享外层局部变量。断点在整个监听期间只装一次。默认 60 秒退出，可在服务端设置 `AIDBG_LISTEN_TIMEOUT_MS`。显式 `aidbg_timeout` 覆盖默认值。时间字面量支持 `ns/us/ms/s/min/h`，结果为 `uint64_t` 纳秒。

```c
#include <aidbg.h>
#include <stdio.h>
int main(void) {
    unsigned samples = 0;
    aidbg_listen {
        aidbg_breakpoint("check_site") {
            target_local item;
            target_local sequence;
            printf("tid=%d seq=%u id=%u\n", aidbg_tid(), sequence, item->id);
            if (++samples == 2) break;
        }
        aidbg_breakpoint("ready") {
            puts("ready");
        }
        aidbg_timeout(3s) { break; }
    }
    if (samples < 2) { puts("timeout"); return 1; }
    return 0;
}
```

`continue` 和自然到达块尾都会释放本次命中并继续等待。`break` 离开最近的循环、`switch` 或观察块。退出观察、超时、取消或执行失败时由服务端撤点和清理。

在 `main` 中用 `aidbg_gdb("ptype /o Packet; p packet.id");` 直接输出类型与字段值。断点内用 `aidbg_gdb("p item->id; p sequence; p/x $pc");` 读取当前帧参数和寄存器。命令须为字符串字面量。下面这些写法都放在包含 `<aidbg.h>` 的 C 脚本里。[C 指南](docs/extended-c.md)有可运行的完整示例。

| 需要的证据 | 写法 |
|---|---|
| 运行中的线程 | `aidbg_foreach(t in aidbg_threads()) printf("%d %s\n",t.tid,t.name);` |
| 命中时的调用者 | `aidbg_foreach(f in aidbg_frames(6)) { printf("%u %s\n",f.index,f.function); }`，确认函数后用 `aidbg_frame(1,"dispatch") { target_local key; }` |
| 指定代码位置 | 在监听内写 `aidbg_breakpoint("worker.c:42", tid(t1,t2), hardware)`，也接受 `"lib.so!work"`、`"lib.so+0x1234"`、字符串变量或目标地址。默认硬件，显式写 `software` 才会临时改写私有代码 |
| 写入现场 | `aidbg_watchpoint(&count,sizeof count,AIDBG_WRITE,1000) { const aidbg_watch_t *w=aidbg_watch_info(); printf("%lu -> %lu\n",w->before,w->after); return 0; }`。x86-64 的 `before` 是上次采样值 |
| 未来一次调用返回的 32 位整数 | `aidbg_return("work",1000) { return aidbg_reg("eax"); }`。AArch64 用 `w0` |
| 信号交付 | 用 `info signals SIGUSR1` 查当前策略。包含 `<signal.h>` 后用 `target_signal(SIGUSR1,1000) { printf("tid=%d signal=%d\n",aidbg_tid(),aidbg_siginfo()->si_signo); return 0; }`。保留原有交付策略 |
| 系统调用出口 | 包含 `<sys/syscall.h>` 后用 `aidbg_catch_syscall(SYS_openat,AIDBG_EXIT,500) { const aidbg_syscall_t *s=aidbg_syscall_info(); printf("%s rc=%ld\n",s->pathname,s->result); return 0; }`。优先限定 `tid` 和短窗口 |

在线服务已有流量时直接用 `c_run({src:...})` 等结果。`hits.listen_us` 是累计监听时间，`hits.longest_us` 是最长单次命中暂停，单位均为微秒。筛选首条匹配记录用持续监听和 `continue`，`once` 在首个事件后就结束。

需要自行触发业务时，用 `c_run({src:...,until:"armed"})` 提交。

1. 确认当前组已 `armed` 才触发业务。附加到运行服务时无需继续。`run` 默认保留启动暂停，确认布点后单独调用 `gdb({command:"continue"})`。
2. 记录自己的 `script_id`。用 `script_wait({script_id:41,result_wait_ms:1000})` 等结束，用 `after` 取增量页。`result_wait_ms:0` 立即返回，`wait_timeout` 只结束这次工具等待。
3. 提前结束用 `script_cancel({script_id:41})`。核对 `terminal`、`restored`、`rc` 和 `error`。回包丢失先查 `status`，避免重复执行有副作用的调用。

一份自然采集可和一份独立只读 C 程序并行。显式暂停、目标调用、共享栈、持久对象和定义变更在整份任务期间独占目标。冲突时给出已有任务编号。探针、停止权和处理进度由 server 管理。控制任务失去客户端心跳后会触发取消和清理。会话租约和一次采集的时限各自独立。

## 显式短停和目标调用

先用 `info threads` 确认实际的 Linux TID。以下调用均需大括号与毫秒时限。

```c
#include <aidbg.h>
int main(void) {
    aidbg_pause(one(3142), 50) { aidbg_bt(6); }
    aidbg_pause(some(3142, 3143), 50) {
        aidbg_thread(3143) { aidbg_bt(4); }
    }
    aidbg_pause(all, 50) {
        aidbg_thread(3142) { aidbg_bt(4); }
    }
    return 0;
}
```

`some`、`all` 取得整组后只执行一次，需显式选择成员才能取寄存器、帧变量或栈。暂停时限为 1–750 ms，包含取得线程和块内工作，累计预算可能更紧。取得失败时跳过块体并归还本次取得的停止权。

目标调用须核对函数原型、线程和副作用。查找记录、调用一次已确认安全的接口和计算结果可以写进同一个 `main`，参见[完整示例](docs/quick-start-summary.md#inspect-a-selected-thread-or-call-a-real-function)。将下段保存为 `call.c`，用 `c_run({client:"call.c",tid:3142})` 提交。

```c
#include <stdio.h>
extern unsigned add_to(unsigned *, unsigned);
int main(void) {
    unsigned value = 37;
    unsigned result = add_to(&value, 5);
    printf("result=%u value=%u\n", result, value);
    return 0;
}
```

读取、观察和分析 core 时，局部数组、结构体副本和字符串可以保存在 VM 内，不用传 `tid`，也不用创建目标映射。这些私有对象的地址只在本次执行的有效作用域内可用。访问持久对象同样无需 `tid`。只有调用目标函数才必须指定 `tid`，传入它也会把本程序的所有断点限制在该线程上。

有目标调用或持久状态时，按需使用共享栈和独立的全局、静态对象区。首次映射可能短暂停顿。可取地址的局部对象共用一页栈预算，编译器按同时存活的对象检查峰值，VM 检查访问边界。目标函数使用所选线程的原栈，可能阻塞或改变业务状态。若函数异步使用 `&value`，应在离开作用域前通过业务接口等待完成。VM 对野指针的检查不能保护真实目标函数内部的访问。

更多示例见[调试流程](docs/quick-start.md)、[扩展 C](docs/extended-c.md)、[离线 core](docs/core-workflow.md)和[纯 C 脚本设计](docs/c-script-design.md)。

## 测试

日常回归用 `fast-release`，保留优化和增量编译，关闭 LTO。首次构建会单独编译依赖，之后复用 `target/fast-release`。只检查代码可以先跑 `cargo check --workspace --locked`。

```sh
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked --profile fast-release
cargo test --workspace --locked --profile fast-release shared_backends -- --ignored
bash tests/run.sh --lease
```

集成测试使用本机 Unix 套接字和自建测试进程，需要 ptrace。`tests/run.sh` 默认执行 `cargo build --locked --bins --profile fast-release`。用 `AIDBG_TEST_PROFILE=dev` 切换到 `target/debug`。正式性能基线、体积和发版验收用 `--release`，对应 `AIDBG_TEST_PROFILE=release bash tests/run.sh --lease`。指定 `AIDBG_TEST_BIN_DIR` 会直接使用该目录下的客户端和服务端，跳过构建。

ARM64 musl 可用 `cargo build --locked --bins --profile fast-release --target aarch64-unknown-linux-musl`。

设计资料见[子系统](docs/subsystem-design.md)、[GDB 命令与步进](docs/gdb-crate-design.md)及[表达式与目标调用](docs/expr-design.md)。
