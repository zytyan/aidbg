# aidbg-expr 表达式与目标调用

2026-12-18 · 本文记录已接入服务端的接口、权限边界与本机验证结果。第 6 节给出原生 GDB 对照命令和未覆盖范围。

## 先看一个实际问题

DS 在 nginx 上先取 `ngx_http_module.index`，再取 `ngx_cycle->conf_ctx[7]`。指针强转连续报括号错误，`ptype` 又丢失了字段的 typedef 名。DS 改用 TS 手算偏移，混淆了模块的 `index` 和 `ctx_index`，读到了空指针。另一个模型直接提交了下面的命令，见 [M322](../crates/aidbg-expr/cases/observed.tsv#L323)。

```gdb
p ((ngx_http_upstream_main_conf_t *)((ngx_http_conf_ctx_t *)ngx_cycle->conf_ctx[ngx_http_module.index])->main_conf[ngx_http_upstream_module.ctx_index])->upstreams.nelts
```

[用例 C08](../crates/aidbg-expr/cases/c.tsv#L9) 保留了这条命令。原生 GDB 在小型夹具中返回 `3`。其中外层索引用 7，内层用 2。若误用 10，C11 会读出空指针。验收时应同时检查这两个结果，避免只证明表达式能被解析。

实现遵循三条约定。

1. **以原生 GDB 的可观察行为为准。** 比较值、类型、地址关系、错误类别、求值次数。命令输出保留常见的 GDB 格式，明确列出 aidbg 特有的输出约定和安全限制。
2. **各入口共用表达式语法，按用途授权。** 类型查询无法调用目标函数。普通求值默认只读。只有一次显式授权的求值才能使用目标调用能力。
3. **用真实输入限定范围。** 历史表达式覆盖实际操作，另用可控夹具检查类型、求值结果和目标函数调用次数。

## 1. 历史模型实际提交了什么

从本机留存的 1,424 次工具输入中筛选出 65 个会话、373 次相关提交。按出现位置得到 1,076 条记录。按入口和原文去重有 566 条，替换地址及私有标识符后得到 [485 条输入](../crates/aidbg-expr/cases/observed.tsv)。这里统计的是表达式或包含表达式的命令，不能当成成功执行次数。

| 入口 | 相关提交 | 出现次数 | 脱敏去重后 | 典型输入 |
|---|---:|---:|---:|---|
| MCP `gdb` | 274 | 751 | 316 | `p conns[0]@20`、`ptype /o ngx_http_upstream_srv_conf_t` |
| 脚本 `fmt.gdb` | 51 | 144 | 101 | `p/x ((ngx_http_upstream_rr_peer_data_t*)$rsi)->peers` |
| TS 中的 `.eval` 调用 | 48 | 181 | 68 | `c->rcurr-c->rbuf`、`jobs[0].attempts`、`this`、函数指针调用 |

DS Flash 贡献 767 条，附件中的 DS1017 贡献 46 条，Gemini 223 条，Qwen 34 条，另有 6 条历史记录只能确定使用了 Antigravity。模型分布受工单和重复试验影响。C++ 在历史记录中较少，单独补充了 54 条用例，不混入模型统计。

| 真实需求 | 历史输入 | 对设计的约束 |
|---|---|---|
| 指针强转后继续访问字段 | M031、M083、M322 | 成员、下标、解引用可以作用于复杂子表达式 |
| 指针差与显式整数转换 | M017、M035 | 保留指针元素类型，按元素大小计算距离，显式转为整数后再按字节计算 |
| 批量读取与短输出 | M085、M143、M353、M437 | `printf` 以参数列表求值，`@` 有独立的 GDB 语义 |
| 类型与布局 | M089、M192、M275、M442 | 正确拆出 `/o`，保留 typedef、位域、布局及缺失原因 |
| 命令上下文 | M069、M093、M206、M464 | 区分寄存器、便利变量和脚本控制命令 |
| 可能执行代码或写入 | M023、M055、M235、M282–M286 | 保留原始意图作为拒绝用例，禁止自动执行历史文本 |

**采集口径。** 来源包含本机真实调试的 MCP audit、旧版 wire 记录、历史 DSH 与 Antigravity 工具调用，以及用户提供的三份 DS1017 日志。排除静态答题、仅检查脚本、人工 exact 回放、工具帮助和模型回答。旧脚本清单仅补充未从 audit 读取的归档来源。按引号边界切分命令，跳过 Python 块。只纳入 `p/print`、`ptype/whatis`、`x`、`printf`、`call`、带赋值的 `set`、`if/while` 条件与 TS 求值入口。指令位置、正则搜索、纯控制命令不计入。TS 通过语法树定位调用，再核对列表、拼接及模板。保留历史误调用以及检查失败的脚本，外层回包不能证明批内每一项都执行过。

`observed.tsv` 的 `id` 是本次快照内的稳定索引，`entry` 为入口，`form` 区分字面量、静态列表和模板，`count` 为出现次数，`models` 为来源集合，`input` 保留命令前缀或 eval 参数。循环中的固定列表按候选逐项收录，不按命中次数展开。36 次模板输入保留 `${...}`，须先在夹具里绑定参数。原始地址和私有名称替换为示例值，不能据此推断两个地址相等。原始会话索引仅在本机保存。

## 2. 什么叫与 GDB 一致

以 Linux x86-64、GCC/G++ 14.2、GDB 16.3 实测为第一套基线。语法参照 GNU GDB 的[表达式](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Expressions.html)、[C++ 表达式](https://sourceware.org/gdb/current/onlinedocs/gdb.html/C-Plus-Plus-Expressions.html)、[类型查询](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Symbols.html)和[目标函数调用](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Calling.html)。新增架构、编译器或 GDB 版本时保留各自的结果，差异按具体用例审查。

| 语义 | 验收点 |
|---|---|
| C 运算 | 目标 ABI 决定整型宽度、符号扩展、提升、转换、指针步长和对齐。覆盖运算优先级、短路、条件、地址和左值。 |
| 名称与类型 | 局部遮蔽、`this`、全局限定、命名空间、typedef 与结构体标签分别查找。输出保留别名，底层类型用于计算。 |
| C++ | 覆盖多继承及歧义、引用、模板嵌套、四种具名转换、成员指针、重载选择、虚派发和重载运算符。查不到精确候选时给出原因，拒绝猜测调用地址。 |
| GDB 扩展 | `$rsi`、`$x0`、`@`、`{T}addr`、`{a,b}`、`ptype /o`、`x` 地址、`printf`。区分命令修饰符、除法及类型语法。 |
| 输出 | 比较值、字段名、类型、必要的偏移及错误类别。保留 `fmt.gdb` 单次执行、打印并返回字符串的契约。保留现有无 `$N =` 的标量输出，避免破坏取值脚本。 |

下面几处需要明确取舍。

- **类型查询无调用。** `whatis counted()`、`ptype counted()`、普通 `sizeof(counted())` 的计数器增量均应为 0。旧版类型查询先求值，复现过两次查询导致计数从 0 变到 2。现在查询只走类型路径。

- **默认权限相当于关闭目标调用。** GDB 对照使用 `set may-call-functions off`。普通 `eval`、AI 入口的 `p`、`printf` 和 `x` 不接受通过命令切换权限。调试器内的数组常量、格式化和临时值不能偷偷调用目标的分配器。
- **显式绑定便利变量。** `$name` 默认在当前调试会话的当前目标内有效，JS 可传入普通对象并接收写回。寄存器和历史值使用独立规则。见第 4 节。
- **所有普通取值入口必须只读。** 旧版在 C 夹具上连续执行 `find/w &visits,+4,counted()`、`find/w &visits,+0,counted()`、`whatis counted()`、`ptype counted()`，计数依次变为 1、2、3、4。四条命令现在均不触发调用。

- **原生 GDB 也受调试信息限制。** C++ 夹具中未实例化 `std::vector<int>::operator[]` 时，本机 GDB 无法解析 `whatis lab::numbers[1]`。显式使用后返回 `std::vector<int, std::allocator<int> >::reference`。缺符号、缺布局、歧义和不支持的语言功能分别报告，禁止硬编码 STL 偏移。

## 3. crate 边界与数据流

```text
aidbg-oxc     ── 静态字符串、TS 源码位置 ─────┐
aidbg-gdb     ── 命令、格式、参数边界 ────────┼── aidbg-expr
aidbg-engine  ── 目标上下文、类型、内存与调用 ─┘
```

三个调用方都依赖 [aidbg-expr](../crates/aidbg-expr/src/lib.rs)。表达式核心不依赖 Linux 调试引擎、Oxc、QuickJS、GDB 命令表或 DWARF 实现。三个调用方都在服务端，静态检查和运行时求值共享表达式语法与权限规则。客户端只提交源码、路径或命令。

| 阶段 | 输入与输出 | 要保留的区别 |
|---|---|---|
| 命令层 | 命令文本 → 格式和表达式范围 | `p/x`、`ptype /o`、`x/8gx`、格式串转义、引号中的分号和参数中的嵌套逗号 |
| 语法层 | 表达式文本 → 带源码范围的语法树 | `(T)*p` 与 `(v)*p`，模板闭合 `>>` 与移位，`.`、`->`、`.*`、`->*`，类型名与值名 |
| 语义层 | 语法树与可选上下文 → 类型、值类别、操作及待决项 | 左值/右值、引用、隐式转换、内置运算与重载、未求值及条件求值位置 |
| 执行层 | 已解析操作与受限能力 → 值或拒绝原因 | 类型查询、只读求值、显式目标调用，错误位置指向原始子表达式 |
| 展示层 | 值与格式 → GDB 文本或 `EvalResult` | 地址、原始位宽、类型名与显示文本分离，避免二次解析输出 |

[Pratt 解析器](../crates/aidbg-expr/src/parser.rs) 为节点保留字节范围。赋值、自增、自减等直接写操作在词法阶段拒绝。对 `(T)*p` 一类歧义，运行时由类型查询协助区分强转与乘法。[引擎](../crates/aidbg-engine/src/script/session/target/expression.rs) 解析寄存器、绑定、DWARF 名称与字段，变量查找同时给出类型和定位信息。只有顶层显式调用入口可以派发目标函数。

[类型图](../crates/aidbg-engine/src/symbols/inspect/type_graph.rs) 保留字段别名、引用和方法签名等元数据，求值期间缓存已查到的根和类型。旧版 N02 的 `ngx_http_upstream_srv_conf_t` 间接涉及 144 字段的 `ngx_http_request_s`，超过原先 128 字段上限。现在字段上限为 1024，每次展开仍有图大小和深度限制。C43–C46 覆盖大结构体间接依赖，N02 另查 `info types`、`ptype` 和 `m.fromDwarf`，验证实际结构体大小为 120 字节。

### 类型查询与缓存

[共享语法树](../crates/aidbg-expr/src/syntax.rs) 供 Oxc 的常量表达式检查、GDB 单表达式预检和引擎求值使用。同一进程最多保留最近 64 条成功解析的表达式，按完整源码匹配。语法树记录显式调用的可达性、是否需要栈帧，以及解析时用来区分类型和变量的查询。复用前按顺序核对这些查询，答案有变化时重新解析。每次调用仍按当前权限检查，重新绑定变量并检查 C++ 隐式调用。同一个子表达式的类型推导结果只在本次求值中复用。

[执行计划](../crates/aidbg-expr/src/plan.rs) 随 AST 自底向上生成。各节点分别记录求值和查类型是否依赖栈帧、显式调用是否可达、哪些操作数仍需检查 C++ 重载。常量条件只保留可达分支的调用检查，运行时条件保留分支关系。算术链在各个运算符处检查可能为类的操作数，避免反复推导整个左子树。字段偏移、内存内容、重定位和运行时分支由当前现场决定。

| 表达式 | 执行前已知 | 求值时需要 |
| --- | --- | --- |
| `sizeof($pc)` | 只查寄存器类型 | 无需暂停或读取寄存器 |
| `sizeof(local)` | 只查类型 | 按当前 PC 选择声明，无需读取栈槽 |
| `0 && obj[0]` | 右侧不可达 | 跳过右侧的类型查询和读取 |
| `flag ? obj[0] : 1` | 下标操作只在一条分支可达 | 检查重载，实际读取遵循条件，禁止隐式调用 |

附加进程或打开 Core 时，调试器在后台预读主程序的 DWARF。在线附加还会预读最多 8 个可执行映射对应的 ELF 文件，合计不超过 12 MiB。镜像读取和索引构建分别排队，后续读取仍核验映射和文件身份。预读和前台查询同时遇到同一个冷镜像时，后到的读取最多等 3 ms，再查一次缓存。加载失败或等待超时后可以独立读取。ELF 按文件身份和修改状态区分，DWARF 还区分外部调试文件。不同文件的读取互不等待。

[后台索引](../crates/aidbg-engine/src/symbols/inspect/cache.rs) 在同一次遍历里收集普通 C 编译单元的文件级变量、函数和类型。类型名对应编译单元、DIE 偏移和标签。遇到命名空间、外部定义或其他语言时，全局变量仍交给作用域解析器处理。索引跳过无关条目的属性，保留对子条目的遍历。`.debug_info` 达到 512 KiB 时，可按编译单元分组并行处理，最多 4 路，按原顺序合并。精确查名只展开候选项，仍按原顺序合并相同定义、补全前向声明和检查歧义。索引尚未就绪、超出容量或遇到限定名、正则等查询时保留遍历路径。前台扫描在编译单元边界检查新发布的索引。变量选定后才读取现场，避免歧义或切换查找路径时重复读取。

C 表达式解引用结构体或联合体指针时才展开指向的成员。以 `rrp->peers->number` 为例，读取 `peers` 和 `number` 所在的两层结构体时，其余指针只需保存目标的名字、大小和 DIE 位置。按值嵌套的字段仍在当前层展开。递归指针指向已解析的节点时复用该节点。同名定义的指针目标可能大小相同、成员偏移不同，调试器保留各个编译单元的位置，展开时再检查冲突。C++ 需要完整的继承和方法信息来检查隐式调用。导出到 JS 的指针绑定、`m.fromDwarf` 和 `typeOfVar` 也保留完整图。

[变量定位](../crates/aidbg-engine/src/symbols/inspect/binding.rs) 按镜像、链接时 PC 和变量名保存最多 256 条查找结果。仅查询类型时无需取得变量地址。单条 `DW_OP_addr` 使用本次加载偏移，帧基址为 CFA 的简单 `DW_OP_fbreg` 使用当前帧的 CFA。其余位置表达式由 DWARF 求值器解释。函数入口仍检查栈槽是否可用。显式挂载的调试信息可能有分段重定位，保留原来的映射查询路径。

[在线求值](../crates/aidbg-engine/src/symbols/inspect/live.rs) 在一次同步求值内复用已核验的模块、装载布局和当前帧寄存器。获取变量地址时跳过显示用的反向符号查询。下一次求值重新获取现场信息。设置 `AIDBG_REQUEST_TIMING=1` 可以查看镜像命中次数、装载、类型、变量定位、暂停和恢复各阶段耗时。暂停阶段只统计取得停点所需时间。`counts.expression_owned_ns` 累计求值器自己暂停线程后的计算时间，`counts.expression_already_stopped_ns` 累计进入求值前线程已停住时的计算时间。两项都包含求值体内的嵌套阶段，不能与 `phases_ns` 相加。它们不含外层回调的其余工作，排查业务停顿还需测量整个回调或暂停作用域。

类型图缓存在各自的 DWARF 数据上。变量先按当前 PC 和作用域选中定义，再按类型 DIE 查缓存。按名查询仅缓存完整且唯一的精确结果。加载新的调试信息会使用对应数据的缓存。类型索引和类型图各有约 4 MiB 的预算，类型图最多保留 128 项。解析强转和 `sizeof` 时已确认的类型可直接用于本次求值。表达式新增的指针或数组节点单独保存，缓存中不存储现场地址、寄存器或内存内容。

`ptype ngx_cycle` 先试类型名，再按变量求值。试探失败时跳过相似类型的全库搜索，只有需要返回类型诊断时才生成候选。索引和缓存的设计参考了 GDB 16.3 的 [名称查找](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/gdb-16.3-release/gdb/dwarf2/cooked-index.c#443) 、[先登记类型再填充成员](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/gdb-16.3-release/gdb/dwarf2/read.c#12908) 和 [按编译单元、DIE 偏移复用类型](https://gnu.googlesource.com/binutils-gdb/+/refs/tags/gdb-16.3-release/gdb/dwarf2/read.h#733)。

## 4. 显式绑定与 GDB 便利变量

### 先看调用方式

示例使用 [C 夹具](../crates/aidbg-expr/cases/fixture.c) 中的全局变量，`t` 是当前线程。首例只查询全局对象，不依赖断点或当前栈帧。

```ts
const vars = { i: 1 };
const text = await fmt.gdb("p conns[$i]->rbytes", vars); // 打印并返回 9 对应的文本
const r = await t.eval("conns[$i]->rcurr - conns[$i]->rbuf", { locals: vars });
console.log(r.type, r.value, r.text);
```

用同一个普通对象接收 `set` 的结果。命令之间直接使用带类型的值，JS 无需从 GDB 输出解析地址。

```ts
const vars = {};
await fmt.gdb(`
    set $p = conns[0]
    set $bytes = $p->rbytes
    printf "bytes=%d\\n", $bytes
`, vars);
console.log(vars.bytes, vars.p.$read()); // 9，指针值 bigint
await fmt.gdb("p $p->state", vars);
```

也可以传入已有的 TypeSystem 代理。下面的 `addr` 为已取得的 `conn` 对象地址。

```ts
const peer = m.fromDwarf("conn").at(addr);
const vars = { peer };
await fmt.gdb("p $peer.rbytes; set $p = &$peer; p $p->rbytes", vars);
await fmt.gdb("set $p = $p->next", vars); // 只替换 vars.p，peer 和目标的 next 字段保持原值
if (vars.p.$read() !== 0n) await fmt.gdb("p $p->state", vars);
```

- `fmt.gdb(command, vars?)` 继续单次执行、打印并返回 `Promise<string>`。`t.eval(expr, { frame?, locals? })` 和 `t.evalAllowTargetCalls(expr, { frame?, locals? })` 接收同样的绑定，返回 `Promise<EvalResult>`。两个 eval 只读绑定，写回只来自 GDB 的独立 `set $name = expr` 命令。
- 未传对象时，MCP `gdb`、CLI 和 `fmt.gdb` 共享当前会话、当前目标的便利变量（最多 256 个）和最近 64 次打印结果。更换目标、分离和切换被跟踪进程时清空。传入对象时绑定和历史独立，只有成功的显式赋值写回 JS。
- `$i` 查绑定，普通 `i` 按目标语言查找。寄存器及别名优先且只读。`$`、`$$`、`$1` 表示值历史，结构体及数组仅保留展示文本。固定宽度的 `x` 更新 `$_` 和 `$__`，`find` 更新 `$numfound` 和最后匹配地址。禁止隐式捕获 JS 作用域或执行绑定值中的代码。
- `if` 和 `while` 在单次请求内成块提交，条件使用只读表达式。所有分支预检后按跳转表执行。含循环的批次共享 250 ms 时间预算。每 256 步及进入耗时操作前检查时间，嵌套循环共用同一截止时间。块内拒绝目标执行控制和断点变更。

### 值的边界

| 输入或结果 | 语义 |
|---|---|
| JS `boolean`、`number` | 布尔值、范围内整数或浮点数。安全整数按能容纳它的有符号 32/64 位整数处理，有限非整数按 double。拒绝不精确的整型输入，提示使用 `bigint` |
| JS `bigint` | 能用有符号 64 位表示时优先使用它，更大的非负值用无符号 64 位，超界拒绝。裸整数不推测指针类型，显式写 `(conn *)$addr` |
| 结构体、联合与数组代理 | 有目标地址的对象按原类型的只读左值导入。用 `$peer.rbytes` 访问字段，显式写 `&$peer` 得到指针。定长数组在 `sizeof` 和取地址时保留数组类型，其他场合按语言规则退化 |
| 指针代理 | 保留指向类型。按需读取指针值，不能把指针槽位的地址当成指针值。内联指针没有目标槽位可取址 |
| 标量、枚举与位域代理 | 按类型、符号和位宽取值，禁止对位域取地址。只用内建类型信息，需执行用户格式化器、长度回调或其他 JS 代码时拒绝 |
| `set` 的结果 | 布尔值、小整数、浮点数回写 JS 原始值，64 位整数回写 `bigint`。指针使用与 [Pointer.value(address)](debugger.d.ts) 相同的读值接口，另带目标代次，空指针仍带类型，`$read() === 0n`。首期不复制整个结构体，改用 `set $p = &object` |
| `EvalResult` | 保持 `type/value/text` 契约。64 位整数及地址用 `bigint`，`void` 用 `null`，格式化文本不参与后续运算 |

默认会话表跨批次保留原始 C 类型。显式传入 JS 对象时，跨调用按上表重新导入，原始值不保证保留 typedef、位宽、无符号性或浮点类型。例如 `set $m = (unsigned int)0xffffffff` 后，同批的 `~$m` 为 0。下次调用从 JS 读回的是正整数 4294967295，按有符号 64 位导入，需要原语义时写 `~(unsigned int)$m`。

指针值是地址快照，解引用读取当时的目标内存。切换目标或类型失效时拒绝复用来自目标的带类型指针。即使目标代次相同也不保证对象仍存活。

**指针快照需要独立的代次校验。** [适配层](../crates/aidbg-server/src/script/session/runtime/expressions.js) 创建来自求值的指针时附上来源，并在重新绑定、读值、解引用和索引时校验，取出的子对象继承来源。显式传入的裸地址无法恢复来源，不能给它作相同保证。现有手工构造的 TypeSystem 值保留原契约。

### 写回与出错

假定调用时传入 `const vars = { i: 0 }`，以下各行独立执行。

| 批次 | 预期 |
|---|---|
| `set $i = $i + 1; p conns[$i]->state` | 后一条查询使用 1，返回后 `vars.i === 1` |
| `set $i = 1; set $i = conns[2]->state; set $i = 3` | 夹具的 `conns[2]` 为空，第二条读取失败，第三条不执行，`vars.i === 1` |
| `set $i = 1; set $pc = 0` | 预检时拒绝写寄存器，整批未启动，`vars.i === 0` |
| `set $i = counted()` | 即使绑定可写也不能调用目标函数，`vars.i === 0`、`visits` 不变 |

**批次预检。** 启动前检查支持的表达式语法、可静态确定的权限错误和写回键。依赖目标类型、线程、帧和前序命令结果的检查逐条完成。`set $p = conns[0]` 成功后，下一条 `p $p->rbytes` 能看到 `conn *`。预检不执行命令、不暂停、不修改对象。

**按需读值。** 只为 AST 引用的键导入类型和取值来源。代理的内存读取必须算入所处路径的副作用。`whatis $bad`、C 的 `0 && $bad`、`sizeof($p)` 和无关的 `p 1+2` 均不读代理存储。命令层与 `aidbg-expr` 只见类型化外部符号，JS 适配层负责转换。

**逐条提交。** `set` 用旧绑定只读计算右侧一次，成功后只替换对应键，绝不对原代理调用 `$write`。默认会话表和显式对象均遵循此规则。若运行中出现赋值失败、权限拒绝或过期绑定，立即终止本批并报告命令位置，已经提交的键保留。普通查询的缺字段等检查错误仍按已有的 `Error` 行继续，权限错误不能被这条规则吞掉。禁止自动重试。

**JS 对象约束。** 绑定容器仅支持普通记录对象。先排除 Proxy，再检查自有数据属性，拒绝访问器、原型相关保留键和不可安全写回的属性。更新采用自有数据属性定义，不能触发 getter、setter 或隐式类型转换。新增键要求对象可扩展，只读使用不要求。相同对象的导入和写回在一次同步宿主调用内完成，返回 Promise 前已提交，不跨 `await` 留待写副本。若发生同对象重入写入则拒绝。临时暂停中不得等待用户 JS、模型或下一次 RPC。

**Oxc 推断。** 仅对参与 `fmt.gdb` 写回的对象允许产生新字段。已有键被 `set` 改型后也要更新类型。无法确定回写内容或存在部分成功时，可能受影响的字段可按 `any` 使用。只读 `locals` 和无关对象保留原检查。

## 5. AST 副作用分析和权限

### 目标调用一律按可能写入处理

一次调用可能改内存、消耗输入、发起 I/O、拿锁、阻塞或退出。即使名称像查询、返回值相同或方法有 `const`，也不推断无副作用或幂等。幂等操作本身也可能改写状态。调用不得因优化、格式化、诊断、超时或断线被重复执行。

下表描述权限语义。实现分别使用语法拒绝、调用可达性、局部写回键和现场读取需求来表达这些约束。

| 操作来源 | 例子 | 对目标的风险 |
|---|---|---|
| `ReadMemory`、`ReadRegisters` | 读字段、寄存器、栈帧 | 获取目标数据，另算是否需要暂停 |
| `WriteLocal` | `set $p = $p->next` 的左侧 | 只重新绑定宿主变量 |
| `CallTarget` | 显式函数调用、函数指针、选中的 C++ 重载或隐式转换 | 一律包含 `MayModifyTarget`，还可能阻塞、退出或产生外部副作用 |
| `DirectWriteTarget` | 内存或寄存器赋值、自增、自减、`printf %n` | 同样包含 `MayModifyTarget` |

**只读入口拒绝当前路径上任何带 `MayModifyTarget` 的操作。显式授权按操作来源判断。** 显式允许调用只放行指定的调用节点，不能顺带授权表达式里的直接写入。调用机制为传参、保存寄存器和恢复现场所做的内部操作归属于这次调用，不能被表达式用作任意写接口。调试器只能清理自己控制的临时状态，不能承诺回滚被调函数。

| 入口 | 可用操作 |
|---|---|
| `ptype`、`whatis`、普通 `sizeof` 的操作数 | 解析类型、重载签名与必要的布局元数据，禁止执行操作数。首期拒绝需执行动态长度表达式的 VLA |
| `t.eval`、GDB 的 `p`、`x`、`find`、`printf` 及其他命令的表达式参数 | 只读。所有 GDB 来源共用，包括 MCP、Web 和 `fmt.gdb`。表达式层不提供 `call` 或切换权限的命令 |
| `set $name = expr` | 右侧只读，左侧仅 `WriteLocal`。拒绝 `set $pc = ...`、`set $p->n = ...`、`set *$p = ...` 和嵌入表达式的赋值 |
| `t.evalAllowTargetCalls` | 在只读能力上显式允许本次受支持的目标调用。禁止直接写入。实际派发仅限 live、frame 0，事先复核线程和暂停归属。core 始终不能执行目标函数 |

上表限制表达式求值。现有显式内存写 API、进程控制命令仍按各自契约处理。递归求值路径不派发目标调用，最终派发由引擎的顶层入口负责。

### 分析顺序

1. **解析。** 拆分引号外的命令分隔符，区分格式串、修饰符和表达式。直接写语法在未选分支里也拒绝。`set $name = expr` 只对右侧建树。
2. **静态检查。** 服务端 Oxc 使用字面量及可追踪的常量字符串，拒绝确定的非法写入和必经的未授权调用。动态文本与需要目标类型才能确定的操作由引擎复核。
3. **调用分析。** 对显式调用计算 `Never`、`Conditional`、`Always`，合并条件本身与分支上的调用。对可能需要 C++ 重载或用户转换的类操作数，再用 DWARF 类型保守判定。未支持的重载不会派发。
4. **执行。** 内建短路只读选中的路径。条件分支内遇到调用时拒绝执行。显式调用必须是单个顶层节点，参数先在只读路径求值，再校验签名、唯一符号和调用约定。

| 表达式 | 判定与预期 |
|---|---|
| `1 + 2`、完整类型的 `sizeof(conn)` | 无需读目标，无需暂停 |
| `whatis counted()`、`sizeof(counted())` | 只查签名，`visits` 不变 |
| `0 && counted()`、`1 ? 12 : counted()` | C 内建短路，调用为 `Never` |
| `flag && counted()` | 调用为 `Conditional`。假时返回 0，真时普通求值拒绝，两条路径都不得调用 |
| `flag ? f() : g()` | 两个分支都调用，普通求值可在读 `flag` 前拒绝 |
| `obj[i]`、`obj->field`、`a && b` | 先处理 C++ 重载与隐式转换。重载的逻辑操作符不能套用内建短路规则 |
| `uptr ? 1 : 2`、`uptr && 0` | 若条件需要调用 `operator bool()`，条件自身的调用为 `Always`。右侧常量不能消去条件的副作用 |
| `set $p = $p->next` | 可能读取目标，再写本地绑定。指针存储和指向对象均不改动 |
| `counted() + c->missing`、`f(x++)` | 即使允许目标调用也在派发前拒绝，`visits` 不变 |

### 暂停与实际调用

```ts
const r = await t.eval("sizeof(counted())");   // 4，visits 不变
console.log(r.value);
await t.evalAllowTargetCalls("counted()");    // 仅这次表达式允许调用，visits 增加 1
```

- 暂停需求单独计算。先完成无需现场的工作，常量、完整静态布局、已能确定拒绝的请求均零暂停。需要当前 PC、栈帧或寄存器时才获取最小范围的临时暂停。读取内存本身不自动要求全停。仅在实际临时暂停时按原脚本行反馈，不能只凭线程正在运行就提示已暂停。
- 同一表达式或一条多参数命令共用一次线程现场，含参数、分支选择和格式化所需的读取。同一线程停住期间其他线程仍可能改变共享内存。恢复后废弃帧、寄存器和临时值缓存。异常、取消和超时均释放本次拥有的暂停，保留原有停点。
- `evalAllowTargetCalls` 先剔除已证明不求值的路径。若没有可达调用则按普通求值处理，例如 C 的 `0 && counted()` 返回 0。若仍有可达调用，仅允许一个顶层显式调用，实参只读，签名和 ABI 已验证，参数限标量和指针，返回值另允许 `void`。有条件调用的表达式（如 `flag && counted()`）沿用只读路径，选中调用分支时拒绝。另拒绝嵌套调用、`counted() + c->rbytes` 等混合表达式、隐式分配字符串或数组、非平凡对象的传值、构造和析构。C++ 隐式调用先识别和拒绝，后续按实测 ABI 单独开放。只读入口永不升级权限。
- 表达式与 Type System 共用目标调用路径。线程在独立栈上正常运行，返回到 scratchpad 专用停点时校验线程身份、停点和栈指针，读取结果、恢复原现场并唤醒脚本。每个目标同时只允许一次调用。目标执行时间只计入实际耗时和审计，保留原暂停预算的余额。工具等待超时和客户端断连都不撤销调用。用 `status` 查看进度，用 `script_wait` 等原脚本。若目标函数阻塞，等待可无限持续。
- 成功的调用按脚本行反馈，每次派发和结果分别审计。已进入目标但未确认结果时标记结果未知，不自动重试。权限不存入会话、变量、回调或缓存。
- 单独的 GDB `call fn(args)` 和 `await t.function("fn")` 绑定后发起的调用使用相同的原生执行通道。多线程时先选定线程，GDB 仅允许在第 0 帧调用。脚本、表达式和类型检查共用会话中的 C 声明和类型图，先查手写声明，再查 DWARF。声明与已知 DWARF 冲突时在提交时警告，手写声明优先。错误只在已知可调用时建议 `await t.evalAllowTargetCalls("counted()")`，只想查返回类型时建议 `whatis counted()`。

## 6. 原生 GDB 对照与回归

在仓库根目录运行以下命令。需要 Linux x86-64、GCC/G++、Python 3、支持 Python 的 GDB 和对子进程的 ptrace 权限。

```sh
cargo build --locked
python3 crates/aidbg-expr/cases/differential.py artifacts/expr-design
# 只跑原生 GDB 参考用例并打印详情
EXPR_VERBOSE=1 python3 crates/aidbg-expr/cases/reference.py
```

[对照脚本](../crates/aidbg-expr/cases/reference.py) 在临时目录编译 [C](../crates/aidbg-expr/cases/fixture.c) 和 [C++](../crates/aidbg-expr/cases/fixture.cc) 夹具。只运行手写的 [c.tsv](../crates/aidbg-expr/cases/c.tsv) 和 [cpp.tsv](../crates/aidbg-expr/cases/cpp.tsv)，不读取历史输入。关闭自动加载及 debuginfod。去掉 `$N =` 并合并空白后按正则全匹配，另查每条命令前后的 `visits`。P47–P50 依赖本机 libstdc++ 和对应实例化，须与通用语言用例分开看待。

| 模式 | 原生 GDB 调用开关 | 本机实测 | 检查目标 |
|---|---|---:|---|
| `read` | 关 | 72 | 读取结果及预期的歧义、缺字段等诊断 |
| `unevaluated` | 开 | 14 | 即使允许调用也不触发计数函数，覆盖类型查询、sizeof 和短路 |
| `deny` | 关 | 7 | 调用被拒绝，计数不变 |
| `allow` | 开 | 9 | 夹具里的计数函数精确执行一次，返回值或重载选择正确 |

[差分脚本](../crates/aidbg-expr/cases/differential.py) 在同源夹具上分别运行 GDB 和 aidbg，后者通过真实 MCP 连接执行。默认读取 `target/debug`，可设置 `AIDBG_BIN` 指定二进制目录。48 条 C 和 54 条 C++ 用例均通过各自断言。95 条按共同预期检查值、类型、布局或拒绝行为，另 7 条 P27–P33 在 GDB 中执行一次，在 aidbg 中明确拒绝，`visits` 保持不变。计数器只能观测带计数的函数。

[历史转换](../crates/aidbg-expr/cases/history.py) 将模板替换为夹具值，取 `set` 右侧、`if/while` 条件和 `call` 的表达式，在禁止目标调用的环境中检查。原生端校验输入集摘要。两侧分别保存 `native.tsv` 和 `aidbg.tsv`，逐项分类见 `comparison.tsv`。

| 485 条历史探测 | 本机条数 | 解释 |
|---|---:|---|
| 值一致 | 137 | 归一化符号注释、重复值、数值进制等 |
| 内存一致 | 5 | 排除地址列后逐项比较 |
| 双方均有诊断 | 321 | 包含缺符号、缺字段、不可读地址、禁止调用等，未断言诊断等价 |
| 未绑定便利变量 | 8 | GDB 显示 void，aidbg 指出缺失的名字 |
| 布局或反汇编输出有差异 | 14 | 13 条布局和 1 条反汇编，未断言等价 |

该统计不代表模型调试成功率。新增单边失败或可比值不符会使脚本失败。

### 绑定与重载的额外对照

在同一套夹具上用 GDB 16.3 关闭目标调用后单独核对了下面的命令。各行按语言分组依次执行，不计入上面的 102 条。

| 夹具 | 原生 GDB 命令 | 实测与设计约束 |
|---|---|---|
| C | `set $c = first` 后查 `sizeof($c)`、`$c.rbytes` | 32 和 9。aidbg 首期通过传入结构体代理验证这两个值，暂不复制结构体 |
| C | `set $p = &first` 后查 `sizeof($p)`、`$p->rbytes` | 8 和 9。再执行 `set $p = $p->next` 得到带类型的空指针 |
| C++ | `set $q = &lab::proxy` 后查 `$q->code` 与 `(*$q)->code` | 前者是普通指针访问，报告缺字段。后者才触发重载选择，因禁止目标调用而拒绝 |
| C++ | `p lab::proxy && 0`、`p lab::proxy ? 1 : 2` | 本机 GDB 分别报告找不到 `operator&&` 和返回 1，`visits` 仍为 0。不能据此断言语言层无需转换。aidbg 若判定需要用户定义转换则拒绝，无法判定时报告暂不支持 |

### 现场回归与边界

[脚本契约测试](../crates/aidbg-expr/cases/compare.py) 随差分运行，覆盖只读权限、短路、批内改型、对象写回、失败时保留先前结果、空指针、绑定隔离和 C++ 隐式转换。完整套件设置 `AIDBG_TEST_EXPRESSIONS=1` 可在常规回归后运行原生对照。常规回归也检查 fork 后绑定指针失效。另可使用 [真实项目](../tests/real-projects/live/README.md) 准备好的缓存运行现场回归。

```sh
cargo test --workspace --locked
AIDBG_TEST_EXPRESSIONS=1 AIDBG_TEST_BIN_DIR=target/debug bash tests/run.sh
python3 crates/aidbg-expr/cases/live.py /path/to/cache
```

[现场脚本](../crates/aidbg-expr/cases/live.py) 附加到临时 N02 和 M02 服务，用 watchdog 检查业务响应。N02 实测模块索引 7、上下文索引 2、一个 upstream、三个 peer。M02 在活跃连接上检查指针差和字段转换。两者都覆盖按变量名执行 `ptype`。N02 还沿历史表达式 M103 读取第三个 peer 的 `max_conns`，每次校验结果，输出第一次 `t.eval` 的耗时和后五次的中位数。该计时包含现场读取及临时暂停和恢复，不含 MCP 往返。

本次原生对照仅覆盖 Linux x86-64。C++ 支持限于已有类型信息和可解析的布局，未实现完整的重载决议、任意 RTTI 转换和 C++ 目标调用。未覆盖所有 ABI、优化级别、动态长度数组、调用中途断线与超时组合。历史输入中的控制流和目标写入不作原样回放。
