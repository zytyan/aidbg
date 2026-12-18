# aidbg 技术债清单

盘点基线为 v0.11.1（`f87d5b2`），更新于 2026-12-01。覆盖 MCP 客户端、gRPC 服务端、TypeScript 宿主、live/core 后端、原生引擎、测试与发布流程。下表记录可以从当前代码定位的问题。涉及旧版的复测结论另见[历史问题记录](known-issues-v0.9.0.md)，各子系统的职责与生命周期见[设计草案](subsystem-design.md)。

## 尚待清理

| 优先级 | 现状与影响 | 关闭条件 |
| --- | --- | --- |
| 低 | **评测仍难按独立失败计数。** dsh 计量钩子保留有长度上限的错误摘录，报告按工具回包归类。同一脚本失败可能在运行与等待回包中各出现一次。[计量钩子](../tests/dsh/meter.mjs) · [报告](../tests/dsh/report.py) | 回放“长输出后抛错”和“重复等待失败脚本”两例，同时保留回包错误数、独立失败数及首个具体原因。 |
| 低 | **发布前缺少持续回归反馈。** 当前 GitHub 工作流在推送版本标签时才启动。日常分支更改依赖本机执行 Rust、会话及 TS 声明测试。[工作流](../.github/workflows/build-version.yml) · [测试说明](../README.md#测试) | 常规变更能取得三类测试的通过或失败记录，平台发行检查仍可独立运行。 |

## 已关闭的高、中优先级项

| 原优先级 | 原问题 | 当前行为与回归依据 |
| --- | --- | --- |
| 高 | fork/exec 后旧地址视图仍可读 | `Value` 在绑定地址时记录地址空间代次，派生视图沿用它。跟随子进程或 exec 后的读取会报告过期。会话继续向原脚本交付事件，符号断点在新映像重新绑定。[视图实现](../crates/aidbg-server/src/script/session/runtime/index.js) · [fork/exec 回归](../tests/session.py) |
| 高 | 停点队列满后无法及时观察退出 | 超过 4096 条历史时优先淘汰最旧的已完成事件，保护待完成回调和进程退出。会话继续观察目标。回包中的 `dropped_events` 和 `dropped_signals` 分别累计被淘汰的停点历史和未收取信号报告。夹具连续创建并回收 4100 个线程，验证不消费线程退出也能等到进程退出，之后仍可消费保留的历史。[队列](../crates/aidbg-server/src/script/session/events.rs) · [会话回归](../tests/session.py) |
| 中 | 压缩 core 解压和索引占用会话线程 | 后台构建候选目标，打开期间 `status` 可查询当前目标和打开状态。打开成功后才替换目标。请求取消或作业失败会释放候选目标和临时文件。回归在解压中查询状态、取消并校验旧目标。[作业与测试](../crates/aidbg-server/src/script/session/core_open.rs) |
| 中 | 展示格式改变快照采集范围 | 文本原先最多采集 32 个线程、每线程 13 帧。现在各入口默认采集全部选定线程、每线程最多 64 帧，支持显式缩小范围。文本单独报告采集遗漏和展示截断。用文本回包里的 ID 取回快照，与结构化快照和脚本回溯核对停点地址。[采集](../crates/aidbg-engine/src/script/session/target.rs) · [文本展示](../crates/aidbg-client/src/presentation.rs) · [会话回归](../tests/session.py) |
| 中 | 缺页 core 反汇编与引用分析可能读取不同字节 | 两者使用同一次解码的字节窗口，每条指令的 `byteSource` 标明来源。稀疏 core 夹具保留 build ID、缺少代码页，从匹配的可执行文件解析并核对分支字节和目的地址。[解码窗口](../crates/aidbg-engine/src/disassembly.rs) · [缺页回归](../tests/sparse_elf.py) |
| 中 | 状态、线程和栈帧依赖字符串分派 | 脚本和 GDB 通过固定签名的 QuickJS 函数读取状态、线程和帧，MCP 状态与快照调用相同的后端方法。live/core 返回同一 Rust 栈帧类型，按需附加变量信息。回归对照同一停点的 MCP、脚本及 GDB 结果。[宿主入口](../crates/aidbg-server/src/script/session/inspection.rs) · [栈帧类型](../crates/aidbg-engine/src/script/frame.rs) · [跨入口回归](../tests/session.py) |
| 中 | 独立 Rust 快照、按步观察、同步关系采样与目标调用绕开会话 | 已删除旧入口、专用筛选和协议类型。会话目标调用所需的向量寄存器读写归入寄存器模块。会话回归覆盖浮点调用、异常恢复、观察点及快照。[库导出](../crates/aidbg-engine/src/lib.rs) · [寄存器](../crates/aidbg-engine/src/regs.rs) · [会话回归](../tests/session.py) |

## 本轮已集中的入口

| 调用路径 | 现在共用的实现 |
| --- | --- |
| 会话前台按名取地址、后台 `dbg.findSymbol` / `dbg.requireSymbol`、列同名候选 | [符号查询](../crates/aidbg-engine/src/script/session/symbol_lookup.rs) 负责模块限定、精确名和 C++ 名称的优先级、动态装入的符号、歧义与枚举去重。后台仍在独立作业执行。 |
| core 线程列表、按线程快照和身份校验 | [core 线程表](../crates/aidbg-engine/src/script/core.rs) 提供有序 TID 遍历和成员查询，消费方直接使用整数 TID。 |
| 查询存储位置、按规则重定位后复核 build ID | [目标层的 storage_location](../crates/aidbg-engine/src/script/session/target.rs) 统一选择 live/core 后端，并在 live 查询前核验目标身份。 |
| 本地会话验收与 Linux 发布产物验收 | [tests/run.sh](../tests/run.sh) 统一编译夹具并调用会话测试。发布工作流通过 `AIDBG_TEST_BIN_DIR` 指向刚构建的二进制。 |
| 会话回归、两种计时脚本、libuv 和 dsh 启动测试服务端 | [wait_for_socket](../tests/server_fixture.py) 统一检查 Unix socket、提前退出和超时，各调用方保留自己的启动参数与等待预算。 |

## 已移出项目的实现与样本

| 清理项 | 判据与影响 |
| --- | --- |
| Tk GUI、GUI 会话测试、故障二维码 PNG | GUI 和二维码用例已明确搁置。清理前，这三个文件均未跟踪，也未接入发布或会话验收。保留需求及样本来源记录。[Spec 04](spec-04.md) · [搁置记录](known-issues-v0.9.0.md) |
| Unicorn 仿真后端 | 当前需求明确暂缓模拟执行。移除了 Rust 封装、C FFI、专用 protobuf 消息、源码包及 Linux 构建和静态链接步骤。Keystone 汇编入口和静态链接依赖也已移除。[范围约定](下一代演进调试器需求文档.md) |
| 旧的离线字节补丁入口和请求壳 | `code::patch` 只接受一份独立字节缓冲区，当前 MCP、gRPC 和 TS 没有调用方。连同它专用的范围及请求类型、旧步进/读内存/地址解析/指针链的空置请求一并移除。软件断点仍由 [Trace](../crates/aidbg-engine/src/trace.rs) 安装和还原。 |

直接依赖旧 Rust 导出（包括 `Snapshot::run`、`selection`、`watch_step`、`target_call`、`script_observation`、`code::emulate` 和 `code::patch`）或对应生成消息的下游需要迁移。快照、观察和目标调用现由会话入口提供。当前对外的 [gRPC 服务定义](../crates/aidbg-protocol/proto/aidbg.proto) 和 [TypeScript 声明](debugger.d.ts) 继续描述会话接口。
