# aidbg-oxc

aidbg 服务端用这个 crate 检查调试脚本并生成 JavaScript。服务端在 QuickJS 中执行通过检查的模块。客户端和服务端的正常依赖树都不含 tsrs。工作区保留 `aidbg-ts` 做离线对照，运行时没有回退到旧编译器的路径。

## 检查一条脚本

在仓库根目录运行下面的命令。示例只解析和检查脚本，无需启动调试服务或准备目标。

~~~sh
cargo run --locked -q -p aidbg-oxc --example replay <<'JSONL'
{"id":1,"src":"const s=await dbg.requireSymbol('main'); console.log(s.address)"}
{"id":2,"src":"const s=await dbg.findSymbol('main'); console.log(s.address)"}
JSONL
~~~

第一条通过。第二条在访问可能为空的符号时报告 18047。回放工具用 `ok` 表示没有错误诊断，用 `skipped` 列出检查器明确发现的未覆盖项，用 `valid` 表示擦除后的 JS 能通过语法解析。服务端遇到诊断或未覆盖项就拒绝生成模块。

## 一次解析用户脚本

1. `Compiler::new` 索引 [调试 API](../../docs/debugger.d.ts)、[文件模块](../aidbg-protocol/src/node.d.ts)和 [JavaScript 内建类型](src/builtins.d.ts)。每次提交单独加载服务端提供的会话导出快照。
2. Oxc 解析用户脚本并建立符号绑定。扫描同一棵语法树，记录待擦除的类型范围，收集顶层 `m.cdef`、`m.Name`、`m.fromDwarf` 和 `m.fromBtf` 的常量名称。查询按来源和名称去重，在服务端检查线程本地解析。加载新调试信息后，同一脚本内用 `await m.resolve(name)`，下一份脚本可直接访问静态类型。
3. 单独解析目标返回的声明，将布局关联到对应调用。检查器沿符号和分支推断类型，直接检查 C 字段、索引和赋值。无需追加检查代码或重新编译用户脚本。
4. 只输出从模块导出可达的声明，保留递归引用。成功执行后，后续脚本通过 `$` 读取导出。服务端在执行前核对目标、类型来源和会话导出是否仍与编译时一致。
5. 擦除类型时保留换行和 UTF-16 列宽。服务端按原始坐标映射异常栈与动作反馈，扣除运行时注入的第一行。仅测试与离线回放会再次解析生成的 JavaScript。

## 检查失败时如何给出修正

`check_failed` 表示本次脚本没有执行。MCP 根据现场是否有启动停点或其他暂停给出不同提示，保留已有信号和脚本的状态。Web 刷新后仍区分检查失败与运行异常。

[纠错示例](src/check/hints.rs)按接收者类型和操作选择。能确定变量名或字段路径时直接沿用，例如把 `s.reqs_per_event.int32()` 指向 `s.reqs_per_event.$read()`。示例不重复执行用户的函数调用或下标表达式。字段候选来自当前类型，最多显示五个。每个独立错误保留源码位置，文本回包对同一行源码只摘录一次。

新增提示时在 [checker.rs](tests/checker.rs) 中同时验证错误调用和修正后的示例。涉及暂停或执行状态的提示还要在 [session.py](../../tests/session.py) 中核对实际目标状态。

## TypeSystem 与写入

检查线程将 C 声明和目标调试信息解析为类型图，用同一份布局检查字段和执行脚本。递归指针保留图中的引用。

~~~ts
m.cdef("struct Packet { uint32_t length; uint8_t *data; };");
const Packet = m.Packet;
const sym = await dbg.findSymbol("packet");
if (sym) {
    const packet = Packet.at(sym.address);
    console.log(packet.length.$read());
}
~~~

上例要求手写布局与目标一致。有调试信息时优先直接用 `m.Packet`，指定来源时用 `m.fromDwarf("Packet")`。读数用 `field.$read()`，需要写入时首选 `field.$write(value)`。

| 表达式 | 行为 |
| --- | --- |
| `packet.length = 9` | 立即写入目标，表达式的结果为右值 9 |
| `packet.data[2] = packet.data[1]` | 从兼容的 C 值复制，运行时核对实际类型和存储 |
| `let x = packet.length` | 保存代理。给 x 重新绑定另一个代理不会改动目标 |
| `packet.length += 1`、`packet.data[0]++` | 检查失败。需要读改写时显式调用 `$read()` 和 `$write()`，两次操作不具备原子性 |

类型擦除保留 JS 原有求值顺序。服务端的属性写入逻辑负责真正写内存及检查范围、布局、地址和可写性。普通 JS 对象仍按 JS 语义赋值。通用 TypeScript 编辑器不能表达这种读写类型差异时，可用 `$write()`。

## 一次信号最多决定一次

~~~ts
dbg.onSignal("SIGUSR1", hit => {
    if (hit.thread.tid === dbg.pid) {
        hit.setDecisionForCallbackEnd("deliverAndResume");
        return;
    }
    hit.setDecisionForCallbackEnd("discardAndResume");
});
~~~

删除 `return` 后，两次登记可能在同一条路径上发生，检查器会在第二处报 `SIGNAL_ALREADY_DECIDED`。检查器跟踪命中对象与简单别名，只合并能继续执行的分支。作出决定后仍可读取命中信息。

回调外，`t.pendingSignal()` 返回的对象绑定一次停点。它的三个决定方法共享一次决定权。多个查询、间接调用、可变别名、循环和异常路径仍由运行时校验。QuickJS 保留首次有效决定，后端校验停点序号，防止旧对象处理新信号。

## 支持范围和回归

支持常用可擦除语法、基础泛型、联合和交叉类型、判别字段收窄、回调参数推断、常见 Promise 和会话导出。需要生成运行时代码的 TS 枚举、命名空间等会被拒绝。复杂泛型、重载、分支合并、动态类型来源和异步控制流只覆盖子集。`any`、断言和动态访问仍可能绕过静态检查。内存地址是否有效、目标是否仍处于可操作状态，需要在运行时判断。

~~~sh
cargo test --locked -p aidbg-oxc
cargo clippy --locked -p aidbg-oxc --all-targets -- -D warnings
bash tests/run.sh
python3 crates/aidbg-oxc/replay.py
~~~

前三项可独立运行。最后一项使用本机 `artifacts/ts-inventory` 中的历史语料和参考结果，结果写到 `artifacts/oxc-trial`。这些私有语料不随源码分发。回放会跳过缺失的文件，核对结果时请检查各组的 `paired` 数量。

| 语料 | 有参考结果 | 同样通过 | 同样拒绝 | 提前拒绝 |
| --- | ---: | ---: | ---: | ---: |
| 审计记录 | 82 | 56 | 25 | 1 |
| 其余实际脚本 | 252 | 65 | 187 | 0 |
| 静态练习 | 84 | 55 | 29 | 0 |
| 人工变体 | 247 | 66 | 180 | 1 |

341 条实际脚本包含审计记录，另有 110 条静态练习。33 条缺少目标信息，未纳入比较。两个差异都涉及运行时导入 `aidbg`，QuickJS 没有这个模块，类型应使用 `import type`。样本包含重复输入和开发时已看过的脚本。统计只比较放行与拒绝，无法证明所有诊断或运行行为等价。

## 体积对照

~~~sh
python3 crates/aidbg-oxc/measure.py
python3 crates/aidbg-oxc/measure.py --musl
~~~

第一条使用本机目标，第二条使用 Linux x86_64 musl，需安装对应的 Rust target 和项目使用的 Zig。两次构建都使用离线依赖和工作区 release 配置。脚本在临时副本中把服务端依赖换回 `aidbg-ts` 建立基线，并对照当前服务端的依赖树、二进制和单文件 tar.gz。产物保存在 `artifacts/oxc-trial` 下。

在 0.20.1 工作区用 Rust 1.100.0 和 Oxc 0.163.0 构建的 Linux x86_64 musl 客户端实测如下。两份 ELF 均无 INTERP 或 NEEDED，解包内容与原文件一致。

| 产物 | tsrs | aidbg-oxc | 减少 |
| --- | ---: | ---: | ---: |
| 静态 ELF | 25.58 MiB | 7.37 MiB | 71.2% |
| 单文件 tar.gz | 10.16 MiB | 3.22 MiB | 68.3% |

### Oxc 从客户端迁回服务端

在 `d0c7343993a0` 工作区迁移前后，使用 Rust 1.100.0、Zig 0.15.2、仓库 release 配置和同一构建标识，分别构建两种架构的静态 musl 二进制。每个文件单独用 `tar -czf` 打包。下表单位为字节，变化量含脚本协议和文档调整。

| 架构 | 文件 | 迁移前 | 迁移后 | ELF 变化 | tar.gz 变化 |
|---|---|---:|---:|---:|---:|
| x86_64 | 客户端 | 7,795,576 | 6,092,480 | -1,703,096 | -756,904 |
| x86_64 | 服务端 | 14,820,840 | 16,512,168 | +1,691,328 | +733,296 |
| x86_64 | 合计 | 22,616,416 | 22,604,648 | -11,768 | -23,608 |
| aarch64 | 客户端 | 6,908,568 | 5,403,096 | -1,505,472 | -710,938 |
| aarch64 | 服务端 | 13,048,192 | 14,548,448 | +1,500,256 | +688,933 |
| aarch64 | 合计 | 19,956,760 | 19,951,544 | -5,216 | -22,005 |
