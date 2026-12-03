# Project memory

The SSH host alias `pi` points to the user's own Raspberry Pi. The user has explicitly authorized uploading and running this project's debugger fixtures and integration tests on that device, as well as deploying aidbg there with the project deployment script.

已新增 `docs/` 需求文档内容。

aidbg 是面向 AI 的调试工具。每个新会话以当前版本的文档和工具参数为准。常规接口不承诺跨版本兼容，修改时同步更新文档、工具参数和测试，避免为旧接口保留别名。像 TypeSystem 这样可能被跨版本复用的接口，需要单独评估兼容性。

参数名使用简短、对称的角色名，用文档说明值的含义。例如 `script_run` 用 `client` 和 `server` 表示两端的源码文件路径。
