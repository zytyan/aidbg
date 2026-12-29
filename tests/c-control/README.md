# C 控制流与服务调试

[服务夹具](service.cc)和[任务](trials.py)使用当前的 `c_run`、`script_wait`、`script_cancel` 与 GDB。构建只编译被调试的进程。使用仓库里的正式客户端和服务端，调试 API 的示例取自客户端默认帮助。

```sh
cargo build --locked --profile fast-release --bins
python3 tests/c-control/build.py
out=$(mktemp -d)
python3 tests/c-control/trials.py target/fast-release target/c-control/fixture "$out/run" \
  --engine smoke --cases table trim ingress cadence combined quote tariff \
  layout writer software caller returned delivery opened \
  sampling formatting target_atoi target_strlen
python3 tests/c-control/summarize.py "$out/run"
```

日常回归可复用上述产物。发版验收用 `cargo build --locked --release --bins`，把传给 `trials.py` 的目录换成 `target/release`。

`sampling` 和 `formatting` 要求调试器完成采样和字符串处理，实际目标调用数应为零。`target_atoi` 和 `target_strlen` 分别比较 VM 和目标的实现。两次返回值可能相同，要核对 `target_calls_ok`，确认目标函数在指定主线程恰好调用一次。`live` 单独表示现场安全，`clean` 统计没有工具错误的场景。

`ingress` 和 `quote` 直接运行[设计文档](../../docs/c-script-design.md)与[语言指南](../../docs/extended-c.md)里的单点示例。`combined` 运行设计文档里的双入口示例，按业务顺序核对样本与被过滤的命中，确认只安装了一组断点。

`layout` 核对类型布局和参数名。`writer`、`software`、`caller`、`returned`、`delivery` 和 `opened` 分别观察写入、软件断点、调用者局部变量、函数返回、信号投递与文件打开。由夹具产生业务活动，独立检查命中次数、任务输出、主动调用记录及脱离后的心跳。

每个任务独立启动可重建的进程和会话。Linux 环境需要 bubblewrap、可用的用户命名空间和调试本机子进程的权限。固定动作的 `smoke` 只验证夹具、回包、动作记录和业务心跳。实测模型时分别使用 `--engine ds` 和 `--engine qwen`，为每轮选择新的输出目录。`ds` 从标准输入读密钥，使用 DeepSeek Flash Low 并开启思考。`qwen` 使用本地服务，端口默认 18089。检查运行记录中的模型、思考档位、调用、命中和清理状态，再判断定位质量。

[集成回归](../extended_c.py)覆盖多线程并发命中、过载、显式暂停、异步出参和取消。[基准](../extended_c_bench.py)分别测编译时间、访存和真实停顿。早期单点原型的设计和测量留在[迁移记录](../../docs/c-script-design.md#frame-mvp)。
