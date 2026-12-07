# AGY File Archivist

![Version](https://img.shields.io/badge/version-v0.2.0%2B1207-blue)
![Platform](https://img.shields.io/badge/platform-Windows-0078D6)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

**Antigravity 安全文件夹整理与归档插件** —— 让 AI 帮你整理乱七八糟的文件夹，但**不提供删除能力、不会静默覆盖文件**。

它把所有准备清理的旧文件统一放进临时回收区（`_agy_archive`），**只有你自己检查完亲手删掉，文件才会真正消失**；而且在动手之前，必须先给你看整理方案、等你点头同意才会开始移动文件。

> [!WARNING]
> **早期验证阶段免责声明（Early Preview）**
> 本项目当前仍处于早期验证阶段（`v0.2.0+1207`），功能与边界场景仍在持续打磨中。在正式稳定之前，**重要文件请务必提前做好备份，切勿完全依赖本工具处理不可恢复的核心资料**。

---

## 它能帮你做什么？

- **归类杂乱文件**：按项目结构或文件类型，把散落的文档、图片、素材归进对应子目录。
- **规范重命名**：批量统一大小写或命名格式；遇到同名文件撞车时会自动拦截，绝不静默覆盖。
- **安全清理废稿**：把过期草稿、旧版本移入 `_agy_archive\<日期时间>\` 归档区，方便随时反悔还原。
- **保护重要禁区**：你划定的核心代码或重要资料目录，AI 在代码底层被锁死，碰都碰不到。
- **如实汇报变动**：整理结束后基于机器操作日志输出变更清单，每个文件从哪移到哪一目了然。

---

## 安装方法

**环境要求**：Windows 系统 + Python 3.10 及以上版本（纯标准库，**无需 `pip install` 或配置虚拟环境**）。

### 方式一：使用 Git 克隆（推荐）

在 PowerShell 中直接运行：

```powershell
git clone https://github.com/Hagosaix/agy-file-archivist.git "$env:USERPROFILE\.gemini\config\plugins\agy-file-archivist"
```

### 方式二：下载压缩包手动安装

1. 在本仓库页面点击右上角 **`Code` → `Download ZIP`** 下载压缩包。
2. 解压后，将文件夹重命名为 `agy-file-archivist`，放到以下目录：
   ```text
   C:\Users\<你的用户名>\.gemini\config\plugins\agy-file-archivist\
   ```
3. 重启或刷新 Antigravity 插件列表，确认能看到 **`AGY File Archivist`** 即可。

---

## 3 步快速开始（日常使用）

> [!IMPORTANT]
> 日常使用请**切换到 `filearchive` 专员**（支持 `@archive` / `@filearchive` / `@fa` 检索）再发指令，不要用默认通用助手。默认助手拥有命令行和改写代码权限，而 `filearchive` 专员已剥离这些高危权限，更安全。

### 第 1 步：确认插件已开启

在 Antigravity 设置中打开 **Customizations → Plugins**，确保 **`AGY File Archivist`** 开关处于开启状态。

### 第 2 步：新建对话，选择 `filearchive`

在聊天输入框切换 Agent 为 **`filearchive`**，然后把“**要整理哪个文件夹 + 哪些不能动 + 想怎么整**”告诉它。

**可以直接复制套用的模板：**

- **模板 A（通用项目整理）**：
  > 帮我整理 `D:\Projects\我的项目`，先读取里面的 `README.md`。
  > **绝对不能动的禁区**：`src/`、`assets/`。
  > 整理目标：把根目录散落的文档和临时文件按模块分类，废弃草稿放进归档区。

- **模板 B（下载 / 资料文件夹整理）**：
  > 帮我整理 `D:\Downloads\工作资料`。
  > **绝对不能动的禁区**：`合同原件/`。
  > 整理目标：按“文档 / 图片 / 安装包”建目录归类，文件名太乱的帮我规范一下，明显过期的旧文件移到归档区。

### 第 3 步：完成两次人工确认

1. **锁根弹窗确认**：AI 开始扫描前，系统会强制弹出一次确认框，核对它要锁定的文件夹路径无误后，点 **Allow / 批准**。
2. **审阅宏观方案**：AI 扫描完会**先停手**，列出一份整理方案（包含**禁区核对表**、**超过 100MB 的大文件提醒**、**准备归档的清单**）。你看完回复“**同意，开始执行**”或提出调整意见，它才会真正开始动手。

---

## 整理完之后看哪里？

执行结束后，AI 会根据机器日志输出一份**精确变更对照表**（不靠记忆瞎编）。

- **准备清理的文件去哪了？**  
  全部放在目标文件夹下的 **`_agy_archive\<日期时间>\`** 里。  
  你可以点进去抽查一遍，确认都是不要的东西后，**自己右键永久删除 `_agy_archive` 即可**；如果发现误归档了，直接手动拖回原位置就行。
- **遇到报错或跳过怎么办？**  
  AI 会在报告末尾如实列出（例如某个文件正被 Word/Excel 占用，或目标位置已有同名文件被自动拦截），不会强行覆盖破坏原文件。

---

## 常见问题（FAQ）

- **Q：如果不小心让它整理 C 盘根目录或桌面会怎样？**  
  A：`C:\`、`D:\`、`Windows`、`Program Files`、用户主目录本身（`C:\Users\你的名字`）以及 `.gemini` / `AppData` 等系统敏感目录都在**硬黑名单**里，代码层面直接拒绝，锁都锁不上。

- **Q：文件放进 `_agy_archive` 后，能叫 AI 帮我还原出来吗？**  
  A：不能，这是刻意设计的“单向保险阀”——AI 只允许往归档池放、或在归档池内部再分类，禁止自己从里面拿出来。需要还原时，自己在资源管理器里拖回工作区即可。

- **Q：为什么平时写代码时建议在插件页关掉它？**  
  A：平时不用整理目录时，在插件页面把开关关掉，对应的后台 Python 进程和工具列表就不会占用日常对话上下文；要用的时候随时一键打开就行。

---

## 更多文档与自检

- 想了解插件底层防线、安全不变量与组件结构，请参阅 [ARCHITECTURE.md](./ARCHITECTURE.md)。
- 本地运行自动化自检测试：
  ```powershell
  python -m unittest discover -s tests -v
  ```

---

## 作者与开源协议

- **Author**：[Eiscy](https://github.com/Hagosaix)
- **Repository**：https://github.com/Hagosaix/agy-file-archivist
- **License**：[MIT License](./LICENSE)
