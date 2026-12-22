/**
 * aidbg TypeScript API 正式类型声明文件
 *
 * 目标：
 * - 服务端用 Oxc 解析脚本，执行前检查调试器 API、参数、分支与目标类型。
 * - 统一 live 调试（run / attach）与 coredump 调试（core_open）接口；不支持的操作在运行时抛出 NotSupport 异常。
 * - `fromDwarf`、`fromBtf`、`lazy`、`self` 与 `Length` 回调中的 `ctx` 由检查器直接推断。
 * - 全局命名空间 `$`（GlobalScope）通过每次 `script_run` 导出的声明增量合并维护强类型。
 */

// ============================================================================
// 基础枚举与通用类型
// ============================================================================

// mcp help: debugger | Targets, registers, stack frames and execution control
export type Arch = "x86_64" | "aarch64";

export type Endian = "le" | "be";

/** Linux t = debugger stop, T = job-control stop. */
export type ThreadStatus = "R" | "S" | "D" | "t" | "T" | "Unexists";

export type MemoryProtection =
    | "none"
    | "r"
    | "w"
    | "x"
    | "rw"
    | "rx"
    | "wx"
    | "rwx";

export type BreakpointType =
    | "hardware_breakpoint"
    | "software_breakpoint"
    | "hardware_watchpoint";

export type CoredumpKind =
    /** 最小可用 Core：仅记录全量线程、内存映射、全量寄存器 */
    | "minimal"
    /** minimal + SP 附近 4K 内容（按栈方向决定；x86_64 包含 Red Zone） */
    | "stack-4k"
    /** minimal + 全量栈映射 */
    | "stack"
    /** stack + 具名 .so 的 .data 与匿名 .bss 段，不含堆内存 */
    | "standard"
    /** standard + 堆内存、共享内存、脏页及可选内核资源（文件路径、cgroup 等） */
    | "extended"
    /** 全量内存映射，包括非脏页与只读映射（如 .text）；不可读特殊映射（如 vvar）作特殊标记 */
    | "full";

export interface MemoryMapping {
    readonly start: bigint;
    readonly end: bigint;
    readonly offset: bigint;
    /** Linux 风格权限串，如 "r-xp"、"rw-p" */
    readonly prot: string;
    /** 映射名称，如 "[heap]"、"[vdso]"、"/usr/lib/libc.so" */
    readonly name: string;
}

export interface Module {
    readonly name: string;
    readonly path: string;
    readonly base: bigint;
    readonly size: number;
}

export interface StorageLocation {
    readonly buildId: string;
    readonly symbol?: string;
    readonly offset?: bigint;
    readonly instance?: bigint;
}
export interface DwarfIdentity {readonly buildId:string; readonly identity:string}

export interface SymbolInfo {
    readonly annotation?: StorageLocation;
    readonly kind?: string;
    readonly name: string;
    readonly demangledName?: string;
    readonly address: bigint;
    readonly size?: number;
    readonly module?: string;
}

export interface SymbolMatch {
    readonly annotation?: StorageLocation;
    readonly name: string;
    readonly demangledName?: string;
    /** Start address of the matched symbol. */
    readonly address: bigint;
    readonly offset: bigint;
    readonly module?: { readonly path: string } | null;
    readonly kind?: string;
    readonly section?: string | null;
    readonly size?: number;
    readonly match: "exact" | "within" | "nearest";
}

export interface ModuleAddressMatch {
    readonly annotation?: StorageLocation;
    /** The address passed to symbolAt. */
    readonly address: bigint;
    readonly module: { readonly path: string };
    /** Relative to the ELF load instance base when the layout is known. */
    readonly offset?: bigint;
    readonly name?: never;
    readonly kind?: never;
    readonly section?: never;
    readonly match: "module";
}

export type AddressSymbol = SymbolMatch | ModuleAddressMatch;

export interface Instruction {
    readonly byteSource: "live" | "core" | "executable";
    readonly address: bigint;
    readonly bytes: Uint8Array;
    readonly mnemonic: string;
    readonly opStr: string;
    readonly references: readonly {
        address: bigint;
        kind: string;
        slot?: bigint;
        requested?: string;
        /** The reference is a branch to a recognized PLT stub or a GOT jump inside the PLT. */
        plt?: boolean;
        resolved?: string;
        resolvedAddress?: bigint;
        /** Path to the module containing the resolved target. */
        resolvedModule?: string;
        /** Resolved target offset from that module's load base. */
        resolvedOffset?: bigint;
    }[];
}

export interface Variable {
    readonly name: string;
    readonly type?: string;
    readonly address?: bigint;
    readonly value: Value.Base | string | number | bigint | boolean | null;
    readonly availability?: string;
}

export type LocalVariables = Record<string, Variable>;

export interface EvalResult {
    readonly type?: string;
    readonly value: Value.Base | string | number | bigint | boolean | null;
    readonly text: string;
}

// ============================================================================
// 寄存器类型定义
// ============================================================================

export interface X86Registers {
    rax: bigint;
    rbx: bigint;
    rcx: bigint;
    rdx: bigint;
    rsi: bigint;
    rdi: bigint;
    rbp: bigint;
    rsp: bigint;
    r8: bigint;
    r9: bigint;
    r10: bigint;
    r11: bigint;
    r12: bigint;
    r13: bigint;
    r14: bigint;
    r15: bigint;
    rip: bigint;
    rflags: bigint;
    fs_base: bigint;
    gs_base: bigint;
}

export interface FullX86Registers extends X86Registers {
    xmm0: Uint8Array;
    xmm1: Uint8Array;
    xmm2: Uint8Array;
    xmm3: Uint8Array;
    xmm4: Uint8Array;
    xmm5: Uint8Array;
    xmm6: Uint8Array;
    xmm7: Uint8Array;
    xmm8: Uint8Array;
    xmm9: Uint8Array;
    xmm10: Uint8Array;
    xmm11: Uint8Array;
    xmm12: Uint8Array;
    xmm13: Uint8Array;
    xmm14: Uint8Array;
    xmm15: Uint8Array;
}

export interface ARM64Registers {
    x0: bigint;
    x1: bigint;
    x2: bigint;
    x3: bigint;
    x4: bigint;
    x5: bigint;
    x6: bigint;
    x7: bigint;
    x8: bigint;
    x9: bigint;
    x10: bigint;
    x11: bigint;
    x12: bigint;
    x13: bigint;
    x14: bigint;
    x15: bigint;
    x16: bigint;
    x17: bigint;
    x18: bigint;
    x19: bigint;
    x20: bigint;
    x21: bigint;
    x22: bigint;
    x23: bigint;
    x24: bigint;
    x25: bigint;
    x26: bigint;
    x27: bigint;
    x28: bigint;
    x29: bigint;
    x30: bigint;
    sp: bigint;
    pc: bigint;
    cpsr: bigint;
}

export interface FullARM64Registers extends ARM64Registers {
    v0: Uint8Array;
    v1: Uint8Array;
    v2: Uint8Array;
    v3: Uint8Array;
    v4: Uint8Array;
    v5: Uint8Array;
    v6: Uint8Array;
    v7: Uint8Array;
    v8: Uint8Array;
    v9: Uint8Array;
    v10: Uint8Array;
    v11: Uint8Array;
    v12: Uint8Array;
    v13: Uint8Array;
    v14: Uint8Array;
    v15: Uint8Array;
    v16: Uint8Array;
    v17: Uint8Array;
    v18: Uint8Array;
    v19: Uint8Array;
    v20: Uint8Array;
    v21: Uint8Array;
    v22: Uint8Array;
    v23: Uint8Array;
    v24: Uint8Array;
    v25: Uint8Array;
    v26: Uint8Array;
    v27: Uint8Array;
    v28: Uint8Array;
    v29: Uint8Array;
    v30: Uint8Array;
    v31: Uint8Array;
    fpsr: number;
    fpcr: number;
}

export type RegisterSnapshot =
    | Readonly<X86Registers>
    | Readonly<ARM64Registers>;

// ============================================================================
// 核心类型：Snapshot / StackFrame / Breakpoint / SignalHit
// ============================================================================

export interface StackFrame {
    readonly pc: bigint;
    /** 调用者帧用于查找源码和变量作用域的地址。 */
    readonly lookupPc: bigint;
    readonly sp: bigint;
    /** Frame Pointer */
    readonly fp: bigint;
    readonly module?: Module;
    /** 尝试解析出的函数名 */
    readonly symbol?: string;
    readonly demangledName?: string;
    readonly symbolMatch?: SymbolMatch;
    /** 覆盖当前地址的逻辑内联帧，由内向外排列。变量由所属物理帧的作用域解析。 */
    readonly inlineFrames?: readonly {
        readonly symbol: string;
        readonly callFile: string | null;
        readonly callLine: number | null;
    }[];
    readonly unwindMethod?: string;
    readonly missingDebugSections?: readonly string[];
    /** 距离函数入口的偏移 */
    readonly offset?: number;
    /** 此帧可读的局部变量。缺少 DWARF 或无法恢复帧上下文时省略。 */
    readonly locals?: LocalVariables;
    /** 此帧可读的形参。 */
    readonly parameters?: LocalVariables;
    readonly unavailableLocals?: LocalVariables;
    readonly unavailableParameters?: LocalVariables;
    /** 若dwarf信息存在，则显示文件名与行号 */
    readonly file?: string;
    readonly line?: number;
}

export interface ThreadSnapshot {
    readonly tid: number;
    readonly registers: RegisterSnapshot;
    readonly frames: readonly StackFrame[];
    readonly locals?: readonly Variable[];
}

export interface SourceListing {
    readonly originalFile?: string;
    readonly file: string;
    readonly line: number;
    readonly lines: readonly { readonly line: number; readonly text: string }[];
}

export interface SnapshotOptions {
    /** Frames captured per thread, 1 through 64. Default 64. */
    frameLimit?: number;
    /** Stop and capture at most this many threads. A subset is best-effort. Default all threads. */
    threadLimit?: number;
    tid?: number;
    context?: boolean;
    stopTimeoutMs?: number;
    dangerResolveSymbolsWhilePaused?: boolean;
}

export interface DebugSnapshot {
    readonly snapshotId: string;
    readonly symbolStatus: "deferred" | "synchronized" | "resolved";
    /** Live 快照开始后补符号的时间（Unix 毫秒）。timestamp 始终是原始采集时间。 */
    readonly symbolsTimestamp?: number;
    readonly threadCount: number;
    readonly frameLimit: number;
    readonly threadsOmitted?: number;
    readonly timestamp: number;
    readonly threads: readonly ThreadSnapshot[];
    readonly mappings: readonly MemoryMapping[];
    readonly incomplete?: readonly { readonly tid?: number; readonly stage: string; readonly error: string }[];
    readonly consistency: "thread" | "all-stopped" | "best-effort" | "partial";
    readonly context?: {
        readonly State?: string;
        readonly TracerPid?: number;
        readonly Threads?: number;
        readonly syscall?: string;
        readonly wchan?: string;
        readonly fd?: Readonly<Record<number, string>>;
    };
}

export interface WaitOutputResult {
    readonly stdout: string;
    readonly stderr: string;
    readonly truncated: boolean;
    readonly eof: boolean;
    readonly released: boolean;
    readonly ended: boolean;
    readonly timedOut: boolean;
    readonly exitCode?: number;
    readonly exitSignal?: number;
}

/** 回调结束即释放本次命中。可 await 步进，等待输入、睡眠和其他事件应放在回调外。 */
// mcp help: breakpoints | Breakpoints, watchpoints and callbacks
export type BreakpointCallback = (hit: BreakpointHit) => void | Promise<void>;

export interface ScriptHeap {
    used_bytes: number;
    limit_bytes: number;
    max_limit_bytes: number;
    additional_bytes: number;
    server_total_bytes: number | null;
    server_available_bytes: number | null;
}

/** bigint 表示无符号 64 位地址。字符串表示符号名，包括 "42" 和 "0x2a"。软件和硬件断点另接受 "main.c:42"。地址请写 42n 或 0x2an。 */
export type AddressOrSymbol = bigint | string;

export interface Debugger {
    /** 按原始 ELF 符号持续绑定软件断点。映像或共享库尚未加载时 address 为 null。 */
    pendingBreakpoint(name: string, callback: BreakpointCallback | null, options?: { module?: string }): PendingBreakpoint;
    hardwareBreakpoint(
        at: AddressOrSymbol,
        cb?: BreakpointCallback | null,
        options?: number | BreakpointOptions
    ): Breakpoint;
    softwareBreakpoint(
        at: AddressOrSymbol,
        cb?: BreakpointCallback | null,
        options?: number | BreakpointOptions
    ): Breakpoint;
    /** Hardware only. No free slot means installation fails. */
    hardwareWatchpoint(
        at: AddressOrSymbol,
        cb: WatchpointCallback | null,
        opt: WatchpointOptions
    ): Breakpoint;
    /** Once 系列在首个匹配的线程命中时撤销全部位置，再调用一次回调。用 await point.waitHit(1000) 限时等待并自动清理。 */
    pendingBreakpointOnce(name: string, callback: BreakpointCallback, options?: { module?: string }): PendingBreakpointOnce;
    hardwareBreakpointOnce(
        at: AddressOrSymbol,
        cb: BreakpointCallback,
        options?: number | BreakpointOptions
    ): BreakpointOnce;
    softwareBreakpointOnce(
        at: AddressOrSymbol,
        cb: BreakpointCallback,
        options?: number | BreakpointOptions
    ): BreakpointOnce;
    hardwareWatchpointOnce(
        at: AddressOrSymbol,
        cb: WatchpointCallback,
        opt: WatchpointOptions
    ): BreakpointOnce;

}

export interface BreakpointOptions {
    readonly tid?: number;
}

export interface Breakpoint {
    readonly id: number;
    /** 当前匹配线程的只读快照。原线程退出或断点已删除时返回空数组。 */
    listMatchingThreadIdsNow(): readonly number[];
    /** 多位置断点请使用 hit.address 或 listLocationsNow()。 */
    readonly address: bigint;
    listLocationsNow(): readonly bigint[];
    readonly type: BreakpointType;

    callback: BreakpointCallback | null | undefined;
    disable(): void;
    enable(): void;
    /** 删除该断点 */
    remove(): void;
}

export interface PendingBreakpoint extends Omit<Breakpoint, "address"> {
    readonly address: bigint | null;
}

export interface OnceWait {
    /** 在回调外等待。回调完成返回 true，回调失败抛出原异常。超时撤销未命中的探针，超时、删除或进程退出返回 false。0–86400000 整数毫秒。 */
    waitHit(timeoutMs: number): Promise<boolean>;
}

export interface BreakpointOnce extends Breakpoint, OnceWait {}
export interface PendingBreakpointOnce extends PendingBreakpoint, OnceWait {}

export interface BreakpointHit {
    readonly address: bigint;
    readonly thread: ControlledThread;
    readonly breakpoint: Breakpoint;

    /** 在本次回调执行及 await 期间，禁止该线程因命中其他断点而触发回调 */
    preventOtherBreakpointOnThisThread(): void;
}

export interface WatchpointHit extends BreakpointHit {
    readonly access?: "read" | "write";
    readonly length?: number;
    readonly before?: Value.Base;
    readonly after?: Value.Base;
}

export type WatchpointCallback = (hit: WatchpointHit) => void | Promise<void>;

// mcp help: events | Signals, stop events and waits
export type SignalCallback = (hit: SignalHit) => void | Promise<void>;

export interface SignalHit {
    readonly thread: ControlledThread;
    /** 信号编号，如 11 (SIGSEGV) */
    readonly signalNumber: number;
    /** 信号名称，如 "SIGSEGV" */
    readonly signalName: string;
    /** 导致崩溃的内存地址（从 siginfo_t 提取） */
    readonly faultAddress?: bigint;

    /** 每次命中最多登记一次，回调结束时生效。重复调用报错并保留首次决定。省略时信号保持待处理。 */
    setDecisionForCallbackEnd(action: "deliverAndResume" | "discardAndStayPaused" | "discardAndResume"): void;
    /** 立即丢弃信号，回调仍控制该线程，可以继续步进。未修复的故障可能再次触发。 */
    discardSignal(): void;
    /** 立即投递并单步。可能进入信号处理函数或导致目标退出。与另外两种信号决定合计只能成功一次。 */
    deliverSignalAndStep(): Promise<void>;
    /** 取消本信号处理器 */
    removeThisHandler(): void;
}

/** 绑定到一次信号停点。以下三个操作合计最多成功一次，旧对象不能处理后续信号。 */
export interface PendingSignal {
    readonly signalNumber: number;
    readonly signalName: string;
    /** 投递并恢复。致命信号可能终止目标。 */
    deliverAndResume(): void;
    /** 丢弃并保留接收线程的暂停。 */
    discardAndStayPaused(): void;
    /** 丢弃并恢复。同步故障可能在原指令重现。 */
    discardAndResume(): void;
}

// mcp help: debugger
// ============================================================================
// 核心类型：Thread 与 ControlledThread
// ============================================================================

export interface Thread {
    readonly tid: number;
    readonly status: ThreadStatus;
    /** 验证原线程身份，即使 TID 被复用也返回 false。 */
    existsNow(): boolean;
    /** 获取当前待处理信号的快照。在信号回调中用 hit.setDecisionForCallbackEnd。 */
    pendingSignal(): PendingSignal | undefined;
    /** 在回调外立即投递待处理信号并恢复。致命信号可能终止目标。 */
    deliverSignalAndResume(): void;
    /** 在回调外丢弃信号，保留接收线程的暂停。 */
    discardSignalAndStayPaused(): void;
    /** 在回调外丢弃信号并恢复。同步故障可能在原指令重现。 */
    discardSignalAndResume(): void;

    /** Read only. (await t.eval("conns[$i]->rbytes", { locals: { i: 1 } })).value
     * Uses frame 0 by default. Frame reads can temporarily stop this thread. */
    eval(expr: string, options?: { frame?: number; locals?: object }): Promise<EvalResult>;
    /** await t.evalAllowTargetCalls("counted()") runs a target function once on a live thread at frame 0.
     * Calls can write, block indefinitely or terminate the process. Native call time consumes no
     * script or pause budget. On wait_timeout use script_wait with the same script_id. Never retry. */
    evalAllowTargetCalls(expr: string, options?: { frame?: number; locals?: object }): Promise<EvalResult>;

    /** 一次读取通用寄存器。返回前归还本次临时暂停。 */
    readRegisters(): Promise<RegisterSnapshot>;
    /** 含浮点和向量寄存器。向量为本地副本，修改字节不会写回目标。 */
    readFullRegisters(): Promise<Readonly<FullX86Registers> | Readonly<FullARM64Registers>>;

    /** await t.injectSyscall(nr, ...args) waits for syscall exit on this thread.
     * One injection at a time. A blocking syscall may wait indefinitely. */
    injectSyscall(id: bigint, ...args: bigint[]): Promise<bigint[]>;
    /** 运行时短暂停住本线程复制寄存器和栈，恢复后解析。栈副本最多 1 MiB，深栈可能截断。 */
    backtrace(limit?: number): Promise<readonly StackFrame[]>;
    /** 有 DWARF 时返回可读局部变量。运行时从寄存器和栈副本解析，停点内可读取完整目标内存。 */
    locals(): Promise<Variable[]>;

    /** 只在回调期间持有本线程。内部操作可短暂停其他线程，结束后立即归还。 */
    withPauseThis<T>(callback: (thread: PausedThread) => T | Promise<T>): Promise<T>;
    /** 消费该线程的退出事件。默认等待 180 秒。 */
    waitThreadExit(timeoutMs?: number): Promise<WaitResult<ExitEvent>>;
}

/** 仅限可销毁夹具。步进与等待输入必须先后 await。等待模型期间该线程持续暂停，可能阻塞整个服务。请显式指定短超时，优先在恢复后用 dbg.ask。 */
export interface PausedThread extends ControlledThread {
    dangerHoldThreadAndAsk(warning: "I understand this thread will remain paused while I think", payload: object, timeoutMs?: number): Promise<string>;
}

/** 在回调内 await 每次步进。同一线程一次执行一个请求，默认允许其它线程并发命中和步进。
 * 例如 await hit.thread.finish() 后用 await hit.thread.readRegisters()，得到本次返回时的寄存器。
 * 用 withPauseSome 或 withPauseAll 显式暂停其它线程。临时软件断点只在装卸和跨过指令时短暂冻结其它线程。
 * 回调结束后取消未完成请求并释放控制权。
 */
export interface ControlledThread extends Thread {
    /** 只写指定字段。通用寄存器用 bigint，FPCR/FPSR 用 number，向量用 Uint8Array。 */
    writeRegisters(values: Partial<FullX86Registers> | Partial<FullARM64Registers>): Promise<void>;
    /** await t.fmt.gdb("ni; x/i $pc") 仅使用此线程，不改变回调内的 thread 选择。 */
    readonly fmt: ThreadFormat;
    /** 指令步进，跨过调用并匹配返回地址和栈指针。步进后仍在回调内，回调退出时释放本次暂停。
     * 硬件槽位不足时使用所选后备策略。省略时使用目标的 next-fallback 设置。
     * scratchpad 在函数入口替换返回地址。中断后目标可能经 scratchpad 返回，回溯显示真实调用者。 */
    nexti(n?: number, fallback?: "software" | "scratchpad"): Promise<void>;
    /** 从当前 PC 起匹配第 n 条分支，尚未执行它。调用、跳转和返回都计数。 */
    runToBranch(n?: number): Promise<void>;
    /** 从当前 PC 起匹配第 n 条调用，停在调用指令上。 */
    runToCall(n?: number): Promise<void>;
    /** 从当前 PC 起匹配第 n 条调用，执行它并停在被调入口。 */
    runToAndEnterCall(n?: number): Promise<void>;
    /** 单步执行 n 条机器指令，遇到调用进入被调函数。 */
    stepi(n?: number): Promise<void>;
    /** 运行至当前函数返回。本线程的其它断点或信号可中断等待。 */
    finish(): Promise<void>;
    /** 运行至指定指令地址。硬件槽位耗尽时可能临时写入软件断点。 */
    runToAddress(at: bigint): Promise<void>;
    /** 源码步进，进入有调试信息的调用。 */
    step(n?: number): Promise<void>;
    /** 源码步进，跨过调用。 */
    next(n?: number): Promise<void>;
    /** 当前帧运行到指定行或返回，如 t.until(42) 或 t.until("main.c:42")。无参数时越过当前源码地址区间，跨过调用。 */
    until(at?: number | string): Promise<void>;

    /** 在目标进程中分配一块匿名映射内存（底层依赖 Syscall Injection） */
    allocate(size: number, prot?: MemoryProtection): Promise<bigint>;
    /** 释放通过 allocate 申请的内存 */
    free(address: bigint, size: number): Promise<void>;
    /** 修改目标进程指定内存区域的读写执行权限 */
    protect(address: bigint, size: number, prot: MemoryProtection): Promise<void>;
}

// ============================================================================
// 核心类型：MemoryView
// ============================================================================

interface XrefScanOptions {
    /** 最多返回 1–256 条结果，默认 64。 */
    limit?: number;
    maxScanBytes?: number;
}

export interface PointerXrefOptions extends XrefScanOptions {
    instructionReferences?: false;
    start?: bigint;
    end?: bigint;
    /** 候选地址的字节对齐，默认 8，须为不超过 4096 的 2 的幂。 */
    alignment?: number;
}

export interface InstructionXrefOptions extends XrefScanOptions {
    instructionReferences: true;
    /** 同一可执行映射内的指令区间，至多 64 KiB。start 必须是指令边界。 */
    start: bigint;
    end: bigint;
    /** 继续扫描时保留原 start 和 end，将 nextAddress 传给 resumeFrom。 */
    resumeFrom?: bigint;
}

interface XrefScanResult {
    scannedBytes: number;
    nextAddress: bigint | null;
    warnings: { code: string; message: string; hint: string | null }[];
}

export interface PointerXrefResult extends XrefScanResult {
    kind: "pointer_value";
    matches: bigint[];
    uncapturedBytes: number;
}

export interface InstructionXrefResult extends XrefScanResult {
    kind: "instruction_reference";
    matches: {
        instruction: bigint;
        kind: "branch_target" | "pc_relative" | "address" | "read" | "write";
        mnemonic: string | null;
        function: string | null;
        sourceLine: { file: string; line: number | null; column: number | null; source: string | null } | null;
    }[];
}

/** 地址使用 bigint，块读取长度以字节计。对 core 写入会抛出 NotSupport。 */
export interface MemoryView {
    // 1. 标量读取（同步操作，底层直调 process_vm_readv）
    readInt8(address: bigint): number;
    readUint8(address: bigint): number;

    readInt16(address: bigint, endian?: Endian): number;
    readUint16(address: bigint, endian?: Endian): number;

    readInt32(address: bigint, endian?: Endian): number;
    readUint32(address: bigint, endian?: Endian): number;

    readInt64(address: bigint, endian?: Endian): bigint;
    readUint64(address: bigint, endian?: Endian): bigint;

    /** 根据目标进程位数（32/64）自动决定读取 4 字节或 8 字节 */
    readPointer(address: bigint, endian?: Endian): bigint;

    readFloat32(address: bigint, endian?: Endian): number;
    readFloat64(address: bigint, endian?: Endian): number;

    // 2. 标量写入（同步操作，底层直调 process_vm_writev）
    writeInt8(address: bigint, value: number): void;
    writeUint8(address: bigint, value: number): void;

    writeInt16(address: bigint, value: number, endian?: Endian): void;
    writeUint16(address: bigint, value: number, endian?: Endian): void;

    writeInt32(address: bigint, value: number, endian?: Endian): void;
    writeUint32(address: bigint, value: number, endian?: Endian): void;

    writeInt64(address: bigint, value: bigint, endian?: Endian): void;
    writeUint64(address: bigint, value: bigint, endian?: Endian): void;

    writePointer(address: bigint, value: bigint, endian?: Endian): void;

    writeFloat32(address: bigint, value: number, endian?: Endian): void;
    writeFloat64(address: bigint, value: number, endian?: Endian): void;

    // 3. 块级与特殊格式操作
    /** 读取一段连续内存，每次调用返回独立的 Uint8Array */
    readBytes(address: bigint, length: number): Uint8Array;
    /** Read into a reusable, non-shared view. Returns the bytes filled. A failed read may modify a prefix. */
    readBytesInto(dst: Uint8Array, address: bigint, length?: number): number;
    /** 将字节数组写入目标内存 */
    writeBytes(address: bigint, data: Uint8Array): void;
    /** 以 Null-Terminated (C-String) 方式读取字符串，默认 maxLen 如 4096 */
    readCString(address: bigint, maxLen?: number): string;

    // 4. 内存搜索
    /** Search readable bytes in [startRange, endRange). Core scans skip uncaptured ranges. */
    search(
        pattern: Uint8Array | string,
        startRange: bigint,
        endRange: bigint
    ): bigint[];
    /** 查找存储目标地址的 64 位小端指针。分页时将 nextAddress 传为 start。 */
    xref(address: bigint, options?: PointerXrefOptions): PointerXrefResult;
    /** 在指定代码区间查找直接分支、PC 相对引用和可解析的地址引用。 */
    xref(address: bigint, options: InstructionXrefOptions): InstructionXrefResult;
    xref(address: bigint, options: PointerXrefOptions | InstructionXrefOptions): PointerXrefResult | InstructionXrefResult;
}
interface WatchpointOptions {
    length: number;
    /** x86_64 supports write and read_write. AArch64 also supports read. */
    access: "read" | "write" | "read_write";
    tid?: number;
}

// ============================================================================
// 核心类型：Debugger
// ============================================================================

/** live 和 core 共用此接口。core 中的目标写入和执行控制会抛出 NotSupport。 */
export interface ResourcePressure {
    readonly tid: number;
    readonly startTicks?: string;
    readonly cpuRunNs?: string;
    readonly cpuWaitNs?: string;
    readonly cpuTimeslices?: string;
    readonly cpuDelayNs?: string;
    readonly blockIoDelayNs?: string;
    readonly swapInDelayNs?: string;
    readonly reclaimDelayNs?: string;
    readonly blockIoDelayTicks?: string;
    readonly ticksPerSecond?: number;
    readonly cgroup?: string;
    readonly groupCounters?: Readonly<Record<string,string>>;
    readonly delta?: Readonly<Record<string,string>>;
    readonly issues: readonly string[];
}
export interface ResourceMapping {
    readonly start: string;
    readonly end: string;
    readonly offset: string;
    readonly addressOffset: string;
    readonly permissions: string;
    readonly inode: string;
    readonly device: string;
    readonly path: string;
    readonly pages?: Readonly<Record<string,string>>;
    readonly issues?: readonly string[];
}

export interface FileDescriptor {
    readonly fd: number;
    readonly kind?: "file" | "directory" | "socket" | "device" | "fifo" | "pipe" | "anonymous" | "other";
    readonly target?: string;
    readonly inode?: string;
    readonly deleted?: boolean;
    readonly access?: "read" | "write" | "read-write" | "path" | "unknown";
    readonly info?: Readonly<Record<string,string>>;
    readonly eventCount?: string;
    readonly signalMask?: string;
    readonly timer?: {clock:string | null; remaining:string | null; interval:string | null};
    readonly watches?: readonly {fd: number | null; events: string | null; eventNames:readonly string[]; inode: string | null; device: string | null; association: "matched" | "closed" | "reused" | "unknown"}[];
    readonly marks?: readonly string[];
    readonly socket?: {protocol:string; local?:string; peer?:string; state:string; path?:string; txQueue?:number; rxQueue?:number} | null;
    readonly issues?: readonly string[];
}

export interface Debugger {
    selection(): {tid:number; index:number};
    monotonicMs(): number;
    measure<T>(operation: () => PromiseLike<T>): Promise<{value:T; elapsedMs:number}>;
    measure<T>(operation: () => T): {value:T; elapsedMs:number};
    readonly resources: {
        pressure(tid?:number, previous?:ResourcePressure):ResourcePressure;
        context(): {namespaces?:Readonly<Record<string,string>>; credentials?:Readonly<Record<string,string>>;
            limits?: Readonly<Record<string,{soft:string; hard:string; units:string}>>; fdCount?:number;
            mounts?:readonly Readonly<Record<string,string>>[]; cgroups?:readonly {hierarchy:string; controllers:string; path:string}[];
            signals?:Readonly<Record<string,string | null>>; issues:readonly string[]};
        /** Linux sysvipc columns are decimal strings, including 64-bit sizes and timestamps. */
        ipc(): {scope:"namespace"; namespace?:string; sharedMemory?:readonly Readonly<Record<string,string>>[];
            messageQueues?:readonly Readonly<Record<string,string>>[]; semaphores?:readonly Readonly<Record<string,string>>[]; issues:readonly string[]};
        /** Kernel lock IDs group holders and waiters within this sample. OFD locks may have no PID. */
        locks(fd:number): {fd:number; device?:string; inode?:string; items:readonly {id:string; waiting:boolean; kind:string;
            policy:string; access:string; pid:number | null; start:string; end:string}[]; issues:readonly string[]};
        fds(): {items: readonly FileDescriptor[]; issues: readonly string[]};
        fd(fd: number): FileDescriptor;
        thread(tid: number): {tid:number; state?:string; wchan?:string; signals?:Readonly<Record<string,string | null>>;
            syscall?: {raw:string; number:number | null; name?:string; args?:readonly {name:string; raw:string; resource?:FileDescriptor; mapping?:ResourceMapping | null}[]};
            issues:readonly string[]};
        mapping(address: bigint, options?: {pages?: boolean}): ResourceMapping | null;
    };
    detach(): Promise<void>;
    /** 普通 fork 默认跟踪父进程。child 模式切换至子进程并暂停在 fork 边界。 */
    setForkPolicy(mode: "parent" | "child"): void;
    /** const T = dbg.loadDwarfTypes("/srv/build/app.debug").fromDwarf("Packet");
     * Server path. Imports layouts only. Verify layout compatibility before T.at(address). */
    loadDwarfTypes(file: string): { fromDwarf(name: string): Type.Base<any> };
    /** Load additional DWARF for the active target. An explicit position may be needed for cores. */
    attachDwarf(file: string, position?: bigint | Readonly<Record<string, bigint>>): void;
    /** Inspect the QuickJS heap and the server's current memory headroom. */
    scriptHeap(): ScriptHeap;
    /** Change the heap limit in bytes for the rest of the current session. */
    setScriptHeapLimit(bytes: number): ScriptHeap;
    /** Load matching raw BTF or ELF .BTF into the current core target. */
    attachBtf(file: string): { path: string; type_count: number; size_bytes: number };
    /** 分离调试器并丢弃待投递信号，再发送指定信号。默认 SIGKILL。 */
    kill(signal?: number): Promise<void>;
    /** 在 MCP 回包中携带 payload 和 handler，等待 reply_to_ask 提供字符串。默认 180 秒。 */
    ask(payload: object, timeoutMs?: number): Promise<string>;
    readonly process: Process;
    readonly arch: Arch;
    readonly endian: Endian;
    readonly pid: number;

    thread(tid: number): Thread;
    /** 当前没有这个 TID 时返回 undefined。 */
    findThread(tid: number): Thread | undefined;
    threads(): readonly Thread[];
    readonly memory: MemoryView;

    /**
     * 默认在 run / attach 时执行。scratchpad:false 关闭自动分配，本方法显式开启并幂等准备。
     * injectSyscall 只借用指定线程，关闭 scratchpad 时使用 vDSO。调用 C 函数需要 scratchpad。
     */
    prepareScratchPad(): Promise<void>;
    /**
     * 返回 Promise。默认恢复临时暂停的线程后，在后台解析保存的栈；等待期间其他 JS 任务可执行。
     * dangerResolveSymbolsWhilePaused 为 true 时，在调试会话线程内保持采集停点并完成解析，然后兑现 Promise。
     * Live 栈从 SP 起每线程最多 64 KiB，总预算 8 MiB；stopTimeoutMs 为 0 时仅采样已暂停线程。
     */
    snapshot(options?: number | SnapshotOptions): Promise<DebugSnapshot>;
    /** 用最近一次快速快照的寄存器、栈和解析时的模块映射补全。展开提前停止时检查 incomplete。 */
    snapshotSymbols(snapshotId: string): Promise<DebugSnapshot>;
    backtraceAll(): Promise<Pick<DebugSnapshot, "threads" | "incomplete">>;
    mappings(): readonly MemoryMapping[];
    /** 仅预热 DWARF，不分配 scratchpad。 */
    preloadDwarf(): Promise<void>;

    /**
     * Look up an ELF name or full C++ signature such as "app::open(int)".
     * Qualify a module as "libapp.so!app::open(int)" or use its full path.
     * Ambiguous matches throw. List candidates with fmt.symbols({pattern: name, all: true}).
     * Return null if no symbol matches.
     */
    findSymbol(name: string): Promise<SymbolInfo | null>;
    /** Same lookup as findSymbol. Throw if the name is missing or ambiguous. */
    requireSymbol(name: string): Promise<SymbolInfo>;
    /** 流式遍历符号（模糊搜索、全量扫描） */
    iterSymbols(pattern: RegExp): AsyncIterableIterator<SymbolInfo>;

    linkObjAt(objfile: string, address: bigint): Promise<void>;
    /**
     * Return the whole function for a symbol with a known function size when count is omitted.
     * For functions larger than 16 KiB or 2048 instructions, pass count explicitly to read a window.
     * Otherwise return up to count instructions. Count is 1–1024 and defaults to 16.
     */
    disassemble(at: AddressOrSymbol, count?: number): Instruction[];

    /**
     * 在暂停和命中回调外生成 coredump。采集会暂停整个进程，完成后恢复，再完成压缩和写盘。
     * coredump 调试模式下调用将抛出 NotSupport 异常。
     */
    coredump(toFile: string, kind: CoredumpKind): Promise<void>;

    /** 按传入顺序暂停指定线程。TID 必须非空、互异。退出时只恢复本次取得的暂停。 */
    withPauseSome<T>(tids: readonly number[], callback: (threads: readonly ControlledThread[]) => T | Promise<T>): Promise<T>;
    /** 暂停全部线程。回调共享 750 ms 时间预算，禁止嵌套、等待输入或其他事件。 */
    withPauseAll<T>(callback: (threads: readonly ControlledThread[]) => T | Promise<T>): Promise<T>;
    iterDwarfTypes(pattern: RegExp): AsyncIterableIterator<Type.Base<unknown>>;
    getDwarfTypes(name: string): AsyncIterableIterator<Type.Base<unknown>>;

    /** 返回唯一匹配的运行时地址。无匹配或存在多个地址时返回 null。 */
    lineToAddr(file: string, line: number): bigint | null;
    /** Resolve a symbol or its containing module. Returns null when neither can be identified. */
    /** Inspect a polymorphic subobject using Linux Itanium ABI vtable and typeinfo symbols.
     * Returns null for unrecognized layouts. Unreadable target memory raises a read error. */
    rtti(address:bigint): {object:bigint; offsetToTop:bigint; vptr:bigint; vtable:bigint; typeInfo:bigint;
        typeSymbol:string; typeName?:string} | null;
    /** Also accepts stripped binaries when class type_info, read-only metadata, and
     * the primary vptr corroborate the subobject. A missing vtable group symbol
     * yields vtable:null. In that case typeSymbol is reconstructed from type_info. */
    rtti(address:bigint, options:{allowStripped:boolean}): {object:bigint; offsetToTop:bigint; vptr:bigint;
        vtable:bigint | null; typeInfo:bigint; typeSymbol:string; typeName?:string} | null;
    symbolAt(addr: bigint): AddressSymbol | null;
    substitutePath(from: string, to: string): void;
    /** Resolve a source line in the background, including cold DWARF loading. */
    addrToLine(addr: bigint): Promise<{ file: string; line: number } | null>;
    /** 从调试服务端读取地址或帧对应的源码。默认前后各 5 行，找不到源码时返回 null。 */
    list(at: bigint | StackFrame, radius?: number,
        sourcePaths?: readonly { readonly from: string; readonly to: string }[]): SourceListing | null;
    /** 仅遍历数据字段，跳过访问器。实时 C 视图只显示地址，读取内容用 value.$toJson()。 */
    stringify(value: unknown): string;
}

// mcp help: events
/** 按 kind 区分事件、超时及等待结束；目标退出也可作为 exit 事件返回。 */
export type WaitResult<T> = T | { readonly kind: "timeout" } | { readonly kind: "ended" };

export interface Debugger {
    /** 设置或移除指定范围的系统调用捕获。省略回调时命中自动放行。
     * entry 时 si/ni 走到出口。订阅了 exit 时先返回以分发该事件。exit 时 si/ni 从用户态继续步进。 */
    catchSyscall(tid: number | "all", phase: "entry" | "exit" | "both" | null,
        callback?: (hit: SyscallCaught) => void | Promise<void>): void;
}

export interface Debugger {
    /** 消费进程退出事件。正常退出或信号退出都作为结果返回。kill 和 detach 会直接释放目标。 */
    waitExit(timeoutMs?: number): Promise<WaitResult<ExitEvent>>;
}

export interface Debugger {
    /** 优先于默认策略。每次信号只可选择一种处置。立即处置后可在回调里步进。省略决定时保留信号，未处理的致命信号会全停。传 null 恢复默认策略。 */
    onSignal(signal: number | string, cb: SignalCallback | null): void;
}

interface EventLocation {
    readonly sequence: number;
    readonly tid: number;
    /** 此事件交付时线程是否仍由调试器暂停。 */
    readonly paused: boolean;
    readonly reason: "fork" | "exec" | "signal" | "breakpoint" | "syscall";
}

export type SyscallStop = EventLocation & {
    readonly kind: "syscall";
    readonly catchId: number;
    readonly phase: "entry" | "exit";
    readonly number: number;
    /** Linux audit architecture identifier. */
    readonly abi: number;
    readonly name?: string;
    readonly parameterNames?: readonly string[];
    readonly parameters?: readonly ({ readonly name: string | null; readonly type: string | null } | null)[];
    readonly pathname?: string;
    readonly args: readonly bigint[];
    readonly result?: bigint;
    readonly failed?: boolean;
};

export type SyscallCaught = SyscallStop & {
    readonly thread: ControlledThread;
};

// mcp help: debugger
export interface ProcessOutput {
    readonly text: string;
    readonly eof: boolean;
    readonly truncated: boolean;
}

export interface Readable {
    read(): ProcessOutput;
}

export interface Writable {
    /** 非阻塞写入，返回本次写入的 UTF-8 字节数。 */
    write(data: string): number;
    close(): void;
}

/** 仅适用于 run 启动的进程。每个读取端与 MCP 输出各自保存游标。 */
export interface Process {
    /** 默认读取当前进程。可传已释放进程的 pid 读取剩余输出。默认等 180 秒，检查 timedOut。 */
    waitOutput(options?: {pid?: number; timeoutMs?: number}): Promise<WaitOutputResult>;
    readonly stdin: Writable;
    readonly stdout: Readable;
    readonly stderr: Readable;
    /** 按调试器收到两个管道输出的顺序合并。 */
    readonly combinedOutErr: Readable;
}

// mcp help: elf | Inspect ELF headers, segments, sections and notes
/** 无符号 64 位 ELF 地址。字符串须有 0x 或 0X 前缀，后接十六进制数字。 */
export type ElfAddress = bigint | `0x${string}` | `0X${string}`;
export type ElfQuerySource =
    | { path?: undefined; module?: undefined; instance?: undefined }
    | { path: string; module?: undefined; instance?: undefined }
    | { module: string; path?: undefined; instance?: ElfAddress };

export interface ElfQueryPage {
    readonly limit?: number;
    readonly offset?: number;
}
export interface ElfDiagnostic {
    readonly code: string;
    readonly message: string;
    readonly hint: string | null;
}
export interface ElfInfo {
    readonly path?: string;
    readonly instance?: { readonly base: string; readonly load_bias: string };
    readonly diagnostics: readonly ElfDiagnostic[];
}
export interface ElfSummary extends ElfInfo {
    readonly view: "summary";
    readonly elf_type: string;
    readonly source: "file" | "linux_live_kernel_core";
    readonly architecture: string | null;
    readonly machine: string;
    readonly class: 32 | 64;
    readonly endianness: "little" | "big";
    readonly entry: string;
    readonly flags: string;
    readonly build_id: string | null;
    readonly logical_size: string;
    readonly program_table: "present" | "absent" | "invalid";
    readonly program_headers: number | null;
    readonly load_segments: number | null;
    readonly note_segments: number | null;
    readonly section_table: "present" | "absent" | "invalid";
    readonly section_headers: number | null;
    readonly sections: number | null;
    readonly note_records: number;
    readonly note_scan: "complete" | "partial";
    readonly thread_registers: "available" | "unavailable" | "not_decoded" | "not_applicable";
    readonly threads: number | null;
    readonly symtab_section: boolean | null;
    readonly dynsym_section: boolean | null;
    readonly dwarf_section: boolean | null;
    readonly btf_section: boolean | null;
    readonly core_diagnostics?: readonly ElfDiagnostic[];
}
export interface ElfPage<V extends string, T> extends ElfInfo {
    readonly view: V;
    readonly items: readonly T[];
    readonly offset: number;
    readonly total: number;
    readonly next_offset: number | null;
}
export interface ElfSegment {
    readonly index: number;
    readonly type: string;
    readonly type_id: number;
    readonly permissions: string;
    readonly flags: string;
    readonly virtual_address: string;
    readonly runtime_address?: string | null;
    readonly file_offset: string;
    readonly file_size: string;
    readonly memory_size: string;
    readonly alignment: string;
}
export interface ElfSection {
    readonly index: number;
    readonly name: string | null;
    readonly type: string;
    readonly type_id: number;
    readonly flags: string;
    readonly virtual_address: string;
    readonly runtime_address?: string | null;
    readonly file_offset: string | null;
    readonly file_state: "present" | "no_file_bytes" | "invalid_range";
    readonly size: string;
    readonly alignment: string;
}
export interface ElfNote {
    readonly index: number;
    readonly file_offset: string;
    readonly owner: string;
    readonly owner_truncated: boolean;
    readonly type: string;
    readonly type_id: number;
    readonly description_size: string;
    readonly decode_state: "decoded" | "not_decoded" | "unavailable";
}
export interface ElfNotePage extends ElfPage<"notes", ElfNote> {
    readonly note_scan: "complete" | "partial";
}
export interface ElfAddressMatch {
    readonly segment_index: number;
    readonly segment: ElfSegment;
    readonly file_offset: string | null;
    readonly state: "file_backed" | "invalid_file_range" | "not_captured" | "zero_fill";
}
export interface ElfAddressPage extends ElfPage<"address", ElfAddressMatch> {
    readonly virtual_address: string;
    readonly runtime_address?: string | null;
}

export interface Debugger {
    /** Inspect the current core or an explicit server path or live module without changing the target. */
    elfInfo(options?: ElfQuerySource & { view?: "summary" }): ElfSummary;
    elfInfo(options: ElfQuerySource & ElfQueryPage & { view: "segments"; type?: string }): ElfPage<"segments", ElfSegment>;
    elfInfo(options: ElfQuerySource & ElfQueryPage & { view: "sections"; type?: string; name?: string }): ElfPage<"sections", ElfSection>;
    elfInfo(options: ElfQuerySource & ElfQueryPage & { view: "notes"; type?: string; name?: string }): ElfNotePage;
    elfInfo(options: ElfQuerySource & ElfQueryPage & { view: "address"; address: ElfAddress; runtime?: boolean }): ElfAddressPage;
}

// mcp help: format | Console, formatting and value presentation
// ============================================================================
// 核心类型：GlobalScope ($) 与 Console
// ============================================================================

/**
 * 全局跨脚本持久化命名空间。
 * 成功完成的脚本将具名导出挂到 `$` 下，供同一会话的后续脚本使用。
 * 服务端增量合并这些导出的类型声明，切换目标时清空。
 */
export interface GlobalScope {
    // 由历次 script_run 导出的声明增量合并填充
}

export interface HexdumpOptions {
    /** 每组字节数，0 表示不分组，默认 1 或 4 */
    groupSize?: number;
    /** 每行组数，0 表示不换行，默认 16 */
    groupsPerLine?: number;
    /** 是否带 0x 前缀，默认 false */
    prefix?: boolean;
    /** 组间分隔符，默认 " " */
    separator?: string;
    /** 右侧是否附带 ASCII 预览 */
    showAscii?: boolean;
    /** 字节序 */
    endian?: Endian | "host";
}

export interface Console {
    log(...args: unknown[]): void;
}

export interface ThreadFormat {
    gdb(command: string, vars?: object): Promise<string>;
}

export interface Format {
    print(...values: unknown[]): void;
    printf(format: string, ...args: unknown[]): void;
    sprintf(format: string, ...args: unknown[]): string;
    hexdump(data: Uint8Array, options?: HexdumpOptions): string;
    bytesFromHex(text: string): Uint8Array;
    pType(...typesOrValues: (Type.Base<unknown> | Value.Base | {layout(): string})[]): void;
    status(): void;
    snapshot(options?: number | SnapshotOptions): Promise<void>;
    backtrace(tid?: number): Promise<void>;
    backtraceAll(): Promise<void>;
    locals(): Promise<void>;
    args(): Promise<void>;
    frame(): Promise<void>;
    registers(): Promise<void>;
    address(at: AddressOrSymbol): Promise<void>;
    memory(at: AddressOrSymbol, length: number): void;
    /**
     * Print instructions using the same range and count rules as dbg.disassemble.
     * Recognized imports use a name@plt label. A resolved binding prints as name@module+offset<address>.
     */
    disassemble(at: AddressOrSymbol, count?: number): void;
    modules(): void;
    /** A string pattern is interpreted as a JavaScript regular expression. */
    symbols(pattern: string): Promise<void>;
    /**
     * With all: true, pattern is a symbol name and every matching location is printed with its address and module.
     * Use a full C++ signature or module!symbol to narrow the search. Output is capped at 4095 rows.
     */
    symbols(options: { pattern: string; all: boolean; limit?: number; functionsOnly?: boolean }): Promise<void>;
    symbols(options?: { pattern?: string | RegExp; limit?: number; functionsOnly?: boolean; all?: false }): Promise<void>;
    diff(before: unknown, after: unknown): void;
    /** 执行一次，打印并返回本次 GDB 输出。多段文本用换行连接，无输出时返回空字符串。
     * 返回文本超过 1 MiB 时附加截断提示。查询缺失数据时输出含 Error 行，继续执行后续命令。
     * await dbg.thread(tid).withPauseThis(async () => { await fmt.gdb("ni; x/i $pc"); });
     * 第 0 帧的 s/step、n/next、until、si/stepi、ni/nexti 和 finish 允许在 withPauseThis、断点、观察点、系统调用回调及立即处置信号后逐次 await。
     * withPauseAll/Some 中用 await fmt.gdb("thread " + tid + "; ni") 选择本次暂停的成员，或用 t.fmt.gdb("ni")。
     * 跨 await 保持当前回调的线程，回调结束即失效。MCP gdb 禁止步进。两者都禁止 interrupt 和新建 GDB 断点。
     * continue 和 detach 仅能在回调外执行。 */
    /** const vars = {}; await fmt.gdb("set $p = conns[0]; p $p->rbytes", vars);
     * With vars, set writes only to that record. Without vars, share $name and print history with gdb on the current target. */
    gdb(command: string, vars?: object): Promise<string>;
}

/**
 * Bounded, best-effort presentation. Limits mark truncation inline. Unreadable
 * memory and cycles are marked at the affected branch. Invalid options and
 * invalid debugger sessions throw. Unions show overlapping members without
 * automatically following pointers anywhere in their members.
 */
export interface ValueFormatOptions {
    /** Render a valid wchar_t Unicode scalar as a quoted character. Defaults to number. */
    wchar?: "number" | "character";
    /** Show known enum names by default, or use "raw" to show numeric values. */
    enums?: "name" | "raw";
    /** Spaces per level. Default 2, integer 0–32. */
    indent?: number;
    /** Aggregate nesting limit independent of pointer hops. Default 4, integer 0–32. */
    maxDepth?: number;
    /** Elements per array or pointer sequence. Default 32, integer 0–4096. */
    maxElements?: number;
    /** Fields per structure or union. Default 32, integer 0–4096. */
    maxFields?: number;
    /** UTF-8 bytes displayed per string. Default 256, integer 0–4096. */
    maxStringLength?: number;
    /** Global node budget, shared across branches. Default 200, integer 0–4096. */
    maxNodes?: number;
    /**
     * Ordinary pointer dereferences per path. Default 2, integer 0–32.
     * Zero leaves ordinary pointer addresses as-is and retains string and
     * known-length sequence formatting. maxDepth still limits expansion.
     */
    deref?: number | true;
}

export interface ValueToJSOptions {
    /**
     * Address-valued pointers use bigint by default or hexadecimal strings
     * with "string". Applies recursively. Null pointers remain null, and
     * string and known-length pointers retain their existing conversions.
     * JSON.stringify writes bigint as decimal strings in aidbg. Use dbg.stringify for cycles.
     */
    pointer?: "bigint" | "string";
}

export type PlainValue = number | bigint | boolean | string | null | PlainValue[] | { [key: string]: PlainValue };

// ============================================================================
// 核心类型：TypeSystem（声明式 C/内存类型系统）
// ============================================================================

// mcp help: types | Type definitions, memory layouts and DWARF
declare const valueBrand: unique symbol;
declare const charBrand: unique symbol;

export type LiteralString<T extends string> =
    string extends T ? never : T;

export type Infer<T> = T extends Type.Base<infer V> ? V : never;
type PointerItem<T> = Infer<T> extends Read<infer P> ? P : never;
type TerminatedItem<T> = T extends Type.TerminatedPointer<any, infer R, any> ? R : PointerItem<T>;

export type Fields = Record<string, Type.Base<unknown>>;

export type RefinedFields<F extends Fields, P extends Fields> = {
    [K in keyof F]: K extends keyof P ? P[K] : F[K];
};

export type Arg<T> = T extends Read<infer P> ? T | P : T;

export type Args<A extends readonly Type.Base<unknown>[]> = {
    -readonly [K in keyof A]: Arg<Infer<A[K]>>;
};

export interface AggregateOptions {
    align?: number;
    pack?: number;
}

export type IntegerLike =
    | number
    | bigint
    | (Value.Base & Read<number | bigint>);

/** 检查器从包围该字段的结构体推断 ctx，嵌套结构用 ctx.$parent 访问外层 */
export type Length =
    | number
    | bigint
    | ((ctx: any) => IntegerLike);

export type Signature<
    A extends readonly Type.Base<unknown>[],
    R extends Type.Base<unknown>,
    V extends boolean = false
> = {
    args: A;
    returns: R;
    variadic?: V;
} & (true extends V ? { variadic: V } : unknown);

// Value 能力接口（仅用于静态类型检查）

export interface Read<T extends number | bigint> {
    $read(): T;
}

export interface Write<T extends number | bigint | string> {
    $write(value: T): void;
}

export interface Address {
    $address(): bigint;
}

export interface Call<A extends unknown[], R> {
    (...args: A): Promise<R>;
}

export interface Index<T> {
    readonly $length: number | undefined;

    /** 对字段或下标使用简单赋值会写入目标。显式写入可用 field.$write(value)。 */
    [index: number]: T;
    $atUnchecked(index: number): T;
}

export interface Deref<T> {
    $deref(): T;
}

export interface Bytes {
    $readBytes(): Uint8Array;
    $writeBytes(data: Uint8Array): void;
}

export interface Sized {
    readonly $size: number;
}

// Value：运行时值，按能力组合

// mcp help: value | Typed values, memory access and conversions
export declare namespace Value {
    export interface Base {
        readonly $type: Type.Base<unknown>;
        readonly $size: number | undefined;
        /** 当前 Value 绑定的线程；不修改共享 Type。 */
        $tid: number | undefined;

        $asType<T extends Type.Base<unknown>>(type: T): Infer<T>;
        /** Bounded presentation used by String(value), template literals and string concatenation. */
        $format(options?: ValueFormatOptions): string;
        /** Strict conversion to ordinary JavaScript data for computation. */
        $toJS(options?: ValueToJSOptions): PlainValue;
        /** Serialize the Value to JSON text. Throws if more than 16384 Value nodes are visited. */
        $toJson(): string;
        $dumpString(): string;
    }

    export type Scalar<T extends number | bigint> =
        Base & Sized & Read<T> & Write<T> & Address & Bytes;

    export type Bitfield<T extends number | bigint> =
        Base & Read<T> & Write<T>;

    export type Enum<T extends number | bigint, K extends string> =
        Base & Sized & Read<T> & Write<T | K> & Address & Bytes;

    export type Pointer<V> =
        Base & Sized & Read<bigint> & Write<bigint> &
        Address & Bytes & Index<V> & Deref<V>;

    export type TerminatedPointer<V, R, W> =
        Omit<Pointer<V>, "$deref"> & Deref<R> & {
            $writeContents(contents: W): { writtenBytes: number; previousBytes: number; warning?: string };
        };

    export type Array<V> =
        Base & Address & Bytes & Index<V>;

    export type Aggregate<F extends Fields> =
        Base & Address & Bytes & {
            [K in keyof F]: Infer<F[K]>;
        };

    export type Fn<
        A extends readonly Type.Base<unknown>[],
        R extends Type.Base<unknown>,
        V extends boolean = false
    > = Base & Address & Call<
        [V] extends [true] ? [...Args<A>, ...Base[]] : Args<A>,
        Infer<R>
    >;
}

// Type：类型描述符

// mcp help: types
export declare namespace Type {
    export interface Base<V> {
        readonly [valueBrand]: V;
        /** Return a new descriptor with this type and the given formatter. */
        withFormatter(formatter: (value: V) => string): this;
        readonly $size: number | undefined;
        readonly $align: number | undefined;

        /**
         * 将类型绑定到目标内存地址；
         * 需要 call 能力时必须绑定线程 tid（也可后续修改返回 Value 的 $tid）。
         */
        at(address: bigint, tid?: number): V;
        $readBytes(address: bigint): Uint8Array;
        $writeBytes(address: bigint, data: Uint8Array): void;
        /** Recover the containing value from the address of a statically located member. */
        fromField(path: string, address: bigint, tid?: number): V;
        offsetOf(path: string): number;
        layout(): string;
    }

    export interface Scalar<T extends number | bigint>
        extends Base<Value.Scalar<T>> {
        value(value: T): Value.Scalar<T>;
        align(bytes: number): this;
    }

    export interface EndianScalar<T extends number | bigint> extends Scalar<T> {
        be(): this;
        le(): this;
    }

    export interface Integer<T extends number | bigint> extends Scalar<T> {
        bitfield(width: number): Base<Value.Bitfield<T>>;
        enum<const E extends Readonly<Record<string, T>>>(values: E): Enum<T, Extract<keyof E, string>>;
    }

    export interface EndianInteger<T extends number | bigint> extends Integer<T>, EndianScalar<T> {
        enum<const E extends Readonly<Record<string, T>>>(values: E): EndianEnum<T, Extract<keyof E, string>>;
    }

    export interface Enum<T extends number | bigint, K extends string> extends Base<Value.Enum<T, K>> {
        align(bytes: number): this;
        value(value: T | K): Value.Enum<T, K>;
    }

    export interface EndianEnum<T extends number | bigint, K extends string> extends Enum<T, K> {
        be(): this;
        le(): this;
    }

    export interface Char extends Integer<number> {
        readonly [charBrand]: true;
    }

    export interface TerminatedPointer<T extends Base<unknown>, R, W> extends Base<Value.TerminatedPointer<Infer<T>, R, W>> {
        align(bytes: number): this;
        value(address: bigint): Value.TerminatedPointer<Infer<T>, R, W>;
        pointee(): T;
    }

    export interface Pointer<T extends Base<unknown>>
        extends Base<Value.Pointer<Infer<T>>> {
        value(address: bigint): Value.Pointer<Infer<T>>;
        pointee(): T;
        align(bytes: number): this;
        nullTerminate(maxLength?: number): T extends Char
            ? TerminatedPointer<T, string, string>
            : TerminatedPointer<T, TerminatedItem<T>[], readonly PointerItem<T>[]>;
    }

    export interface Array<T extends Base<unknown>>
        extends Base<Value.Array<Infer<T>>> {
        element(): T;
        align(bytes: number): this;
    }

    export interface Aggregate<F extends Fields>
        extends Base<Value.Aggregate<F>> {
        field<K extends keyof F>(name: K): F[K];
        align(bytes: number): this;
        pack(bytes: number): this;

        refine<const P extends Fields>(
            fields: P & Record<Exclude<keyof P, keyof F>, never>
        ): Aggregate<RefinedFields<F, P>>;
    }
}

// TypeSystem：声明式类型构造接口

export interface TypeSystem {
    dwarfIdentity(type: Type.Base<unknown>): DwarfIdentity | undefined;
    refineType<F extends Fields, const P extends Fields>(original:Type.Aggregate<F>, expected:DwarfIdentity,
        fields:P & Record<Exclude<keyof P,keyof F>,never>): Type.Aggregate<RefinedFields<F,P>>;
    storageLocation(address:bigint): StorageLocation;
    annotate(location:StorageLocation, type:Type.Base<unknown>):bigint;
    storageAt(address:bigint):Value.Base | undefined;
    class<F extends Fields>(fields: F, options?: AggregateOptions & {name?: string}): Type.Aggregate<F>;
    template<F extends (...args: Type.Base<unknown>[]) => Type.Base<unknown>>(factory: F): { of: F; layout(): string };
    void(): Type.Base<void>;

    u8(): Type.Integer<number>;
    i8(): Type.Integer<number>;
    u16(): Type.EndianInteger<number>;
    i16(): Type.EndianInteger<number>;
    u32(): Type.EndianInteger<number>;
    i32(): Type.EndianInteger<number>;
    u64(): Type.EndianInteger<bigint>;
    i64(): Type.EndianInteger<bigint>;

    f32(): Type.EndianScalar<number>;
    f64(): Type.EndianScalar<number>;

    struct<F extends Fields>(
        fields: F,
        option?: AggregateOptions
    ): Type.Aggregate<F>;
    union<F extends Fields>(
        fields: F,
        option?: AggregateOptions
    ): Type.Aggregate<F>;

    array<T extends Type.Base<unknown>>(type: T, length?: Length): Type.Array<T>;
    opaque(length: number): Type.Array<Type.Integer<number>>;
    char(): Type.Char;
    cStr(maxLength?: number): Type.TerminatedPointer<Type.Char, string, string>;
    anonymous<F extends Fields>(type: Type.Aggregate<F>): F;
    anonymous(type: Type.Base<Value.Bitfield<number | bigint>>): {};
    pointer<T extends Type.Base<unknown>>(type: T, length?: Length): Type.Pointer<T>;

    /** 变参由运行时按照 C 默认参数提升规则处理 */
    function<
        const A extends readonly Type.Base<unknown>[],
        R extends Type.Base<unknown>,
        const V extends boolean = false
    >(signature: Signature<A, R, V>): Type.Base<Value.Fn<A, R, V>>;

    /** 延迟求值。可用 m.lazy(() => Tree) 引用递归类型 */
    lazy<T extends Type.Base<unknown>>(getter: () => T): T;
    /** lazy 的语法糖，简化树、链表等常见自递归结构 */
    self(): Type.Base<unknown>;

    /** 名称为字符串常量时，检查器批量查询目标字段 */
    /** Use the exact qualified type name, or "module!Namespace::Type" to select one module. */
    fromDwarf(name: string): Type.Base<unknown>;
    /** Resolve a type by name in the BTF loaded for the current core. */
    fromBtf(name: string): Type.Base<unknown>;
    /** 为同一类型描述符注册结构化日志和调试值的格式化函数。 */
    setPrettyPrinter<V>(type: Type.Base<V>, printer: ((value: V) => string | undefined) | null): void;
    findTypes(query: string, options?: { exact?: boolean; module?: string }): readonly { readonly name: string; readonly module: string; readonly size: number | null }[];
    /**
     * Get a variable type in the selected frame, or the callback thread’s top
     * frame inside a callback. The default is the main thread’s top frame.
     * Locals take precedence over globals. Global lookup can search other modules and reports ambiguous definitions.
     * Missing DWARF, no match, and exhausted lookups return undefined. An
     * exhausted lookup also emits a diagnostic to the debugger output.
     */
    typeOfVar(name: string): Promise<Type.Base<unknown> | undefined>;
}

// mcp help: events
export type ExitEvent = {
    readonly kind: "exit";
    readonly sequence: number;
    readonly scope: "thread" | "process";
    readonly tid: number;
    readonly stopReason: "exit";
} & (
    | { readonly reason: "code"; readonly code: number }
    | { readonly reason: "signal"; readonly signal: number }
    | { readonly reason: "unknown" }
);

// mcp help: debugger
export interface ScriptError {
    message: string;
    stack?: string;
    file?: string;
    line?: number;
    column?: number;
    scriptId?: number;
}

// ============================================================================
// 全局导出单例
// ============================================================================

export declare const dbg: Debugger;
export declare const m: TypeSystem;
export declare const $: GlobalScope;
export declare const console: Console;
export declare const fmt: Format;

/** 默认延时 0 毫秒。延时须介于 0 和 86400000 毫秒之间，向上取整。返回值可交给 clearTimeout。 */
export declare function setTimeout(cb: () => void, ms?: number): number;
export declare function clearTimeout(id: number): void;
export declare function queueMicrotask(cb: () => void): void;
/** 等待指定毫秒数。signal 由 aidbg 的 AbortController 创建，取消时以 signal.reason 拒绝。 */
export declare function sleep(ms: number, signal?: AbortSignal): Promise<void>;

// mcp help: events
/** 创建独立的一次性完成通知。回调中调用 complete()，回调外 await done.wait(1000)。 */
export declare function createCompletion(): Completion;
export interface Completion {
    /** 记住首次完成时间，通知所有等待者。重复调用无副作用。 */
    complete(): void;
    /** 在暂停和命中回调外等待。0 至 86400000 的整数毫秒，0 立即检查。限时内完成返回 true，超时返回 false。 */
    wait(timeoutMs: number): Promise<boolean>;
}

// mcp help: debugger
export interface AbortSignal {
    readonly aborted: boolean;
    readonly reason: unknown;
}

export declare class AbortController {
    readonly signal: AbortSignal;
    /** 取消信号；省略原因时使用 Error，后续调用保留首次取消的原因。 */
    abort(reason?: unknown): void;
}
