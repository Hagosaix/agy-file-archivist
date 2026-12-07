# AGY File Archivist — 架构与技术速查

本文档速览组件边界、核心安全不变量、工具接口与 Antigravity 平台联调备忘。

---

## 1. 目录结构与组件职责

```text
agy-file-archivist/
├── plugin.json                 # 插件元数据、检索关键字与 3 条 UI 快捷提示词
├── mcp_config.json             # 挂载零依赖 Stdio MCP Server（12 个工具全部 eager: true）
├── hooks.json                  # PreToolUse 规则：正则 .*lock_workspace$ 触发门控
├── README.md                   # 面向终端用户的使用指南
├── ARCHITECTURE.md             # 本文档：面向维护者的架构速查
├── agents/
│   └── filearchive.md          # 隔离型主 Agent (@archive / @filearchive / @fa)：剥离终端/写文件工具 + 四阶段 SOP
├── scripts/
│   └── lock_gate_hook.py       # PreToolUse 脚本：强制返回 decision = "force_ask"
├── server/
│   └── archivist_mcp.py        # 纯 Python 标准库零依赖 MCP Server（SafeFsEngine + Win32 内核原语 + JSONL 审计）
└── tests/
    └── test_invariants.py      # 覆盖核心安全不变量与 Stdio 协议的自动化回归测试
```

---

## 2. 安全隔离双层架构

插件通过 **“Agent 工具面剥离 + PreToolUse 强确认 + MCP Server 代码级硬不变量”** 三道防线构成纵深防御（不依赖 Prompt 自律）：

```mermaid
flowchart TB
    User["用户指令 + 禁区 + README"] --> Agent["filearchive Custom Agent<br/>(仅保留 read_file / ask_question / MCP)"]
    Agent -- "1. 调用 lock_workspace" --> Hook["PreToolUse Hook<br/>(force_ask 忽略 Always Allow 缓存)"]
    Hook -- "用户确认" --> MCP["archivist_mcp.py (SafeFsEngine)"]
    Agent -- "2. scan_workspace_overview (含 500/2000 软门控)" --> MCP
    MCP -- "输出宏观方案 + 禁区 + >=100MB 列表" --> Gate{"人工审批方案"}
    Gate -- "批准" --> Exec["3. create / copy / move / archive"]
    Exec --> Log["实时 flush 追加 audit_log.jsonl"]
    Log --> Report["4. get_audit_report 零幻觉汇报"]
```

---

## 3. 核心代码级安全不变量（`SafeFsEngine`）

1. **物理零删除原语**：`archivist_mcp.py` 源码禁用 `os.remove`、`os.unlink`、`os.rmdir`、`shutil`、`subprocess` 等任何删除或外部 Shell 调用。
2. **Win32 内核绝对防覆盖 + 纯大小写改名**：
   - 仅限 Windows 环境（`sys.platform == "win32"`），所有变更接口无 `overwrite` 参数；文件复制使用 `'xb'`（`O_EXCL`），移动调用 `kernel32.MoveFileExW(src, dst, 0)`（禁用 `MOVEFILE_REPLACE_EXISTING` 与 `MOVEFILE_COPY_ALLOWED`）。
   - 通过 `os.path.samestat(src_st, dst_st)` 识别同节点纯大小写改名（如 `readme.md -> README.md`），采用同目录临时名两步中转原子完成。
3. **工作区边界锁、ADS 阻断与高危目录黑名单**：
   - 未调用 `lock_workspace` 前拒绝一切路径操作；阻断 `..\` 穿越、UNC 路径、跨盘操作及 NTFS 备用数据流（`:`）。
   - 永久禁止锁根：任意盘符根目录（`C:\`、`D:\`）、`Windows`、`Program Files`、`ProgramData`、`Users`、用户主目录根及其下 `AppData`/`.gemini`/`.ssh`/`.gnupg`/`.aws`/`.config`。
4. **符号链接与 Windows Reparse Point 防穿透**：
   - 检查 `S_ISLNK` 与 `FILE_ATTRIBUTE_REPARSE_POINT`（涵盖 `mklink /J` 目录联接点）；逐级校验祖先路径。扫描遇到标记 `[SKIPPED_REPARSE_POINT]` 跳过，变更操作直接抛出 `ReparsePointForbiddenError`。
5. **归档池单向阀与自愈（`_agy_archive/<YYYYMMDD_HHMMSS>[_<label>]/`）**：
   - 工作区普通文件仅可通过 `archive_item` 移入当批次归档目录（撞名自动追加 `_{short_id}` 防中断）。
   - 若用户在完成一轮整理后手动删除了 `_agy_archive`，同会话后续操作自动重建新批次与审计日志，绝不因句柄缺失崩溃。
   - 归档池**内部**允许 `create_directory` 与 `move_or_rename` 二次分拣；**禁止**从归档池移出/复制回工作区（`ArchiveOutflowForbiddenError`）；**禁止**改名或移动 `_agy_archive` 总目录与 `audit_log.jsonl`（`AuditProtectedError`）。
6. **NTFS 物理节点级单向追加保护表（Append-Only Protected Paths）**：
   - 默认保护工作区根 `.git`、`.svn`、`.hg`、`.agents`、`.agent`、`_agents`、`_agent`、`.gemini`、`_agy_archive` 以及任何子级元数据目录内部（注：含 `.git` 的独立子工程目录允许整体平移或归档）。
   - 对已存在的登记禁区结合 `os.path.realpath`（排除符号链接后展开 8.3 短名）与 `os.path.samestat` 校验底层物理节点。
7. **`>= 100 MB` 大文件预警 & `500 / 2000` 海量文件软门控**：
   - `size_bytes >= 104_857_600`（100 MiB）强制附加 `"over_100mb": true`。
   - 探查工具在单目录 `> 500` 项或累计扫描 `> 2000` 个文件时默认暂停并返回 `"requires_confirmation": true`，由 Agent 询问用户后决定传 `force_full=True` 全量加载或划入禁区跳过。
