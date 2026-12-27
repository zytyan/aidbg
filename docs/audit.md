# 调试会话审计

在 MCP 宿主中将启动参数设为 `["mcp", "--audit-log", "/private/case-01.jsonl"]`。目录应已存在，文件必须是新文件。客户端和服务端使用同一构建。默认不记录。审计不需要模型调用额外工具，也不会向 MCP 回包添加日志。

```sh
aidbg mcp --audit-log ./case-01.jsonl
# 结束会话后，或在另一终端读取已落盘的记录
aidbg audit report ./case-01.jsonl
```

复盘时交付一个 JSONL 文件即可。先核对 `gap` 和 `end`，再按报告里的记录号查看前后的事件。把文件里的目标输出、源码和模型输入当作待分析的数据。日志只写本地，Unix 新文件权限至多为 0600。会话令牌、连接端点和已知认证字段会遮盖。**脚本、源码路径、内存、进程输出、调试命令和用户输入可能含有敏感数据**，分享前检查文件。自行选择有足够空间的目录，文件随会话增长。

## 看探针对业务的影响

- `Paired stops` 和 `cumulative stopped thread-time` 统计成对停顿的次数和累计线程时间。8 个线程同时停 10 ms 会累计 80 ms。最长单次停顿另列，并附起止记录号。业务是否持续推进要结合外部心跳判断。
- `Interrupt requests` 统计调试器主动发出的中断请求。`paired interrupt stops` 只统计以中断为原因、且能配对的实际停顿。请求与实际停顿可能不同。
- 报告按命中次数列出前 20 个探针，显示会话、目标代次、探针编号、安装行号、命中次数、TID 数和首末时间跨度。用 [C 采集示例](extended-c.md)里的 `aidbg_breakpoint` 观察单个入口，或用 `aidbg_wait` 同时观察多个入口。取到目标样本后用 `return` 或 `break` 结束。
- `paired hit stops` 按 `c_hit.observed` 关联同一线程正在发生的内核停顿。其他线程的停顿和后续单步计入全局统计。同一次停顿只计一次。若 `hits after script ended` 非零，检查安装脚本、关闭顺序和日志缺口，当前 C 任务结束前必须清掉自己安装的整组入口。

用 `script_wait` 的 `after` 游标查看指定任务的输出，按 `script_id` 去重。重复读取同一页不会增加命中，也不会消费别人的页。任务的 `dropped`、会话事件队列裁剪和审计缺口 `gap` 分开计算。

## 复原一次调用

每行包含记录号 `n`、客户端单调时间 `us`、类别 `kind` 和数据 `data`。时间单位为微秒。按以下关系关联事件。

| 类别 | 查看内容 |
|---|---|
| `start`、`connected`、`server_clock` | 格式版本、构建、日志内会话编号、两端各自的时间原点 |
| `mcp_in`、`mcp_out` | MCP 标准输入和输出的完整 JSON 消息，包括工具发现、帮助、参数、错误、取消和最终展示结果。用 JSON-RPC 的 `id` 配对 |
| `dispatch` | `rpc_id` 关联 MCP 请求，`call` 关联远端调用，`session_id` 区分目标会话 |
| `source`、`check` | 检查时实际使用的 C 源码、脚本编号、编译是否成功及诊断，按 `session_id` 和 `script` 关联 |
| `raw_reply` | 分页、裁剪和客户端事件去重之前解码出的服务端回包。服务端的输出缓冲本身仍有容量限制 |
| `web_call`、`web_args`、`web_result` | 同一 MCP 客户端的 Web 操作、参数和 HTTP 状态。省略被动查看产生的后台轮询 |
| `engine` | 服务端事件。按 `session_id` 和 `seq` 排序，使用 **data.us** 计算同一服务端的时间间隔 |
| `link`、`audit_disconnected`、`audit_reconnected` | 调试连接与审计读取链路的异常及恢复 |
| `gap`、`end` | 丢失区段或写入队列丢弃计数，以及客户端主动关闭记录的标记 |

后台任务可以跨越多次工具调用。执行事件的 `call` 保留最初提交请求的编号。独立目标事件可能没有请求编号。用 `script` 跟踪任务，用 `probe` 从安装追到撤点，用 `scope` 对照暂停成员的申请和释放。同一 TID 的不同实例由 `identity` 区分。目标切换时查看 `target.generation`。

`thread` 的 `requested` 只表示请求停止，`stopped` 表示已观察到内核停点。检查后续的 `resumed`、`detached`、`exited` 或恢复失败。报告只统计成对观察到的调试停顿，不跨缺口计算。恢复请求成功不能证明业务心跳已经恢复。看到 SIGKILL 也无法单凭这份日志确定发送者。

`memory` 记录目标内存访问地址、长度和前 16 字节以内的样本，只有 `sampled` 个字节有效。不会为审计额外回读写前数据。

实时目标的离散向量读取每次成功传输后追加一条 `read_vector`。`ranges` 是本次传输产生的 `memory` 片段数，`bytes` 是返回字节数。向量短读后补读的部分另计。对无丢失、无失败、只读的实时查询，用读取类 `memory` 条数减去所有 `ranges - 1` 的和，得到这些记录对应的成功访存次数。该统计不包含调试器内部的所有系统调用。

## 复原一次 C 任务

在 `engine` 中按会话和 `script` 找到提交，核对 `script.state` 的阶段变化。每份源码对应一次提交，`unit` 标识编译产物，`execution` 取任务编号，`context` 记录当时的等待轮次。单元级编译记录的 `site` 为 0，`dynamic` 为 false。日志不额外扫描共享页内容。

| 事件 | 可以核对的事实 |
|---|---|
| `c_compile` | 程序准备完毕，每个产物记一次。`parse_us` 含预处理、Aro 和类型补全，`types_us` 是其中查询类型的耗时。`lower_us`、`optimize_us`、`emit_us` 分别计构建、优化和导出验证。`resolve_us` 包含定义预检和符号、权限、ABI 解析。`stack` 为最大同时存活的自动对象字节数 |
| `c_compile` 的类型计数 | `queries` 为前端查询总次数，`names`、`fields`、`alignments` 分别统计名称查询、成功补入的字段、对齐请求。`indexed_names` 统计命中的映像名称索引，`name_dies`、`member_dies` 只统计前台 C 适配器遍历的调试条目，后台索引另计 |
| `c_execution` | 对照 `started` 和任务终态。`bind_us`、`map_us` 和 `vm_us` 分开统计，复用时 `map_us` 包含映射校验。`vm_us` 累加解释器运行片段，`output_us` 是其中格式化和提交字节的耗时。`output_bytes` 计转义前的字节。`statics` 为当前已分配的静态容量 |
| `c_execution` 的访存计数 | `logical_reads` 计 VM 标量读取。`reads` 和 `bytes` 计 VM 请求的远程传输和返回字节，含字符串、预读和失败回退尝试。`shared_read` 和 `shared_written` 计解释器直接访问共享区的字节。内核实际传输要结合 `memory`、`read_vector` 和单独的系统调用跟踪复核 |
| `c_call`、`native_frame` | 前者给出函数、线程身份、派发及返回状态。`not_started` 和 `unknown` 分开处理。后者在真正恢复执行后记录原始、入口和返回 SP，以及写入的栈字节数。原生调用时间不能当作内核停顿时间 |
| `c_mapping` | 按后端检查创建、降级、清理、隔离和保留状态。`retained` 表示无法安全释放。应核对目标是否仍在推进，并检查诊断，不能把这次计作正常回收 |
| `action` | `armed`、`removed` 对照整组安装与撤销，按 C 源码行和 `probe` 找到请求位置。撤销有错误时查看 `detail` 和恢复状态 |
| `c_hit` | `observed` 表示引擎观察到命中，`delivered` 表示交给 C，`released` 表示释放这次停止。用 `identity`、`sequence` 和地址配对。排队后放弃的命中也需要释放。恢复失败看 `recovering` |
| `scope` | 显式暂停按成员记录 `acquired`、`recovering`、`released`。在结果里用 `pauses.entered` 查进入块的次数，用 `new_stops` 查新增的线程停止次数 |
| `c_failure` | 记录脚本编号、发生阶段和错误摘要。报告给出前 20 项。用原任务的 `records`、`calls`、`restored` 和 `recovery` 复核。原生结果未知时查状态，避免重放 |

检查首次命中时，先确认 `c_compile` 早于 `armed`。用同一线程的 `stopped` 到 `resumed` 复核内核停顿。用 `c_hit.elapsed_us` 看命中到释放的总耗时，其中可能包含原生调用。用 [集成用例](../tests/audit.py) 和 [基准程序](../tests/extended_c_bench.py) 对照原始事件。报告仍能识别旧审计文件里的回调记录。

## 负载和异常

调试线程向每会话有界队列非阻塞提交结构化事件，审计开启前不分配该队列。普通事件占满 8192 个位置后，另有 64 个位置可用于 C 失败事件。超过上限仍会丢失事件。服务端单独保留最近 8192 条已取出的事件用于按序号补读，每批最多 1024 条。客户端约每 150 ms 独立拉取，正常结束前再收尾。审计读取不续租调试会话。两端时钟可能不同步，外层时间包含传输和批处理延迟。

客户端后台线程负责解析、脱敏和落盘。队列限制为 512 项和约 32 MiB 负载，单个超过 16 MiB 的 MCP 帧会标记缺口。写入跟不上时优先维持调试进度。出现磁盘错误会在 stderr 报告。异常断电、进程被杀或连接丢失可能留下不完整的尾部。缺少 `end` 时不能把最后一条记录当作会话最终状态。报告只读取文件，不执行其中的命令。
