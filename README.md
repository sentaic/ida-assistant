# IDA Assistant (`ida-cli`)

[English](README_en.md) | 简体中文

面向 IDA Pro 9.4 的**超低内存 Rust CLI + 按需守护进程 + 零依赖 `idalib` worker**，供 Windows / WSL 终端及各类 AI 编程代理共享使用。

把「耗时的完整自动分析」和「毫秒级热查询」拆开，同时彻底告别 MCP 的常驻上下文税与多进程内存膨胀：

- **Rust 单二进制（~680 KB）**：集 CLI、按需自启本机守护进程、独立 `idat.exe` 后台作业监控于一身；空闲 3 分钟自动退出（**0 MB 常驻**），运行期守护进程仅占 **~2–6 MB**。
- **零第三方依赖 `idalib` worker**：直接调用 IDA 9.4 官方 `idalib` + 标准库 Python（不再依赖 `ida-pro-mcp`、`FastMCP`、`pydantic`），私有管道走独立 fd NDJSON，不受 `libida` 控制台输出污染。
- **共享多项目池 & 自动定位 `.ida`**：默认沿当前目录向上查找 `.ida`，跨多个终端与 AI 代理会话共用同一份热 worker 池与 Windows 字节范围锁。
- **完整持久化分析与安全边界**：`open` 提交脱离父 Job 的后台 `idat.exe` 作业，完成后原子发布 IDB；只读查询与 `python --read-only` 不标脏、空闲关闭不重写 IDB；支持批量反编译/反汇编/xrefs、流式 `/regex/` 过滤、超大函数分页截断和快速未加载字节检测。

## 前置条件

| 项目 | 要求 |
| --- | --- |
| 操作系统 | Windows（支持从 WSL2 经互操作调用） |
| IDA | IDA Professional **9.4**（含 `idalib` 与 `idat.exe`） |
| Python | 任意 CPython 3.11+（自动探测 `uv` 托管的 CPython 或 `PATH` 中的 `python.exe`，**无需 venv 或 pip 包**） |
| 构建（仅从源码编译时） | Rust toolchain (`cargo build --release`) |

> 项目根须在 Windows 文件系统上；在 WSL 中于 `/mnt/<drive>/...` 下执行会自动转换路径，`/home/...` 等 WSL Linux 文件系统会在分析阶段明确报 `WSL_LINUX_FILESYSTEM_UNSUPPORTED`。

## 安装

```powershell
# 编译并安装 ida-cli.exe、worker 脚本与全局 Skill（~/.agents/skills/ida-assistant）
powershell -ExecutionPolicy Bypass -File scripts/install-cli.ps1 -Build
```

默认安装到 `%USERPROFILE%\.local\bin\ida-cli.exe` 与 `ida-cli-worker\`，并自动写入 `%USERPROFILE%\.agents\skills\ida-assistant\SKILL.md`（支持 `~/.agents/skills/` 规范的代理工具可自动发现；WSL 中可将技能目录软链至对应路径，并在 `~/.local/bin/ida-cli` 放置薄包装脚本转发调用 `ida-cli.exe`）。

## 常用命令

```powershell
# 提交或复用持久化完整分析（非阻塞，可加 --wait）
ida-cli open bin/app.exe
ida-cli status                  # 纯读磁盘状态，不启动 IDA
ida-cli wait --timeout 300      # 异步轮询；Ctrl-C/超时不会杀后台作业
ida-cli sessions                # 列出项目下全部 session 与 worker 状态

# 高频分析（默认紧凑文本/纯 C 伪代码，加 --json 输出结构化 JSON）
ida-cli -s app meta
ida-cli -s app inspect segments
ida-cli -s app funcs "/decrypt|license/" --count 50
ida-cli -s app strings "/http|token/" --count 50
ida-cli -s app imports "Crypt"
ida-cli -s app xrefs 0x140001000 --kind callers
ida-cli -s app decompile 0x140001000 0x140002000 --max-lines 200
ida-cli -s app disasm 0x140001000 --max-lines 120
ida-cli -s app search "4D 5A" --kind bytes --segment .text
ida-cli -s app bytes 0x140001000 64

# 受控编辑与 IDAPython
ida-cli -s app edit rename-func 0x140001000 decrypt_payload --confirm
ida-cli -s app python --read-only -c "result = sum(1 for _ in idautils.Functions())"

# 会话与守护进程管理
ida-cli close app               # 停掉热 worker；未标脏不重写 IDB
ida-cli abort -s app --job-id <id> --confirm
ida-cli daemon status
ida-cli daemon stop
```

## 架构概览

```text
AI Agents / Windows & WSL Terminals
        │  ida-cli <cmd>  (Rust 680 KB, ~0 token 常驻)
        ▼  127.0.0.1:<ephemeral> + CSPRNG bearer token
ida-cli _daemon (Rust, ~3-6 MB, 空闲自动退出 -> 0 MB)
   ├── 多项目 ProjectPool + AssetLock (Win32 LockFileEx) + 恢复清理
   ├── detached `ida-cli _job` (Rust, ~2 MB, Windows Job Object -> idat.exe)
   └── warm `worker/idalib_worker.py` (纯标准库 Python + idalib, 独立 fd NDJSON)
```

- 磁盘状态布局、原子发布、完整性校验与旧版 MCP 实现文档仍保留在 [docs/internals.md](docs/internals.md) 与 `ida_assistant/` 目录中，`.ida/` 磁盘格式 100% 向前兼容。

## 许可证

MIT，见 [LICENSE](LICENSE)。本项目不包含任何 Hex-Rays 或 IDA 代码。
