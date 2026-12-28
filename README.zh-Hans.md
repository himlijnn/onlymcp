<div align="center">

# OnlyMCP ![](https://img.shields.io/badge/Python-3572a5?style=flat-square&logo=python&logoColor=white)

### [English](README.md) | [简体中文](README.zh-Hans.md)

> *极简，轻量，跨平台的统一 MCP 网关*

</div>

一个本地运行的 MCP 网关，将本机代码编辑、运行命令等作为内置基础能力，同时支持以标准 MCP 协议挂载任意自定义下游 MCP 服务（例如 IDA Pro MCP）。

将上述功能通过 ngrok 等工具统一打包为单个 MCP 地址，适合接入 Google Gemini 网页端或其他支持 MCP 的大模型服务。

## 功能

- 单地址聚合，对外提供单一 Streamable HTTP 端点
  - 内置标准 OAuth 2.1 与静态 Bearer 鉴权
- 基础开发功能
  - 内置文件读写与 diff 编辑
  - 文本搜索、Git 审阅
  - 命令执行
- 自定义 MCP 挂载
  - 在 `config.toml` 中接入其它 MCP，支持命名空间前缀、工具过滤与离线降级
- 工作区与环境安全
  - 多工作区白名单与 CLI 热切换
  - 默认为工作区模式，支持只读和完全访问
  - 删除代码时输出日志，工作区模式下删除文件仅移入系统回收站

## 快速开始

下载最新源码并检查所需环境：
- Python 3.11+

### 1. 安装依赖

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -e .
```

### 2. 启动

```bash
onlymcp
```
> [!NOTE]
> 首次启动时自动生成 `config.toml` 与随机 `auth_token` 并在终端打印；可按需修改其中的选项。
> 
> 服务运行时可在当前终端输入 `help`、`ws`、`perms`、`status`、`exit` 等命令实时操作。

### 示例：接入 Google Gemini

使用任意内网穿透或反向代理工具将本地端口（默认为 `7739`）暴露为 HTTPS 地址，以下使用 ngrok 作为演示。

```bash
ngrok http 7739
```

在 Gemini 网页端添加 MCP 服务器：
- MCP Server URL：`https://your.domain.here/mcp`
- Client ID：`onlymcp`
- Client secret：`auth_token`

域名可以在 [ngrok Dashboard](https://dashboard.ngrok.com/domains) 查看。`auth_token` 已在终端打印，也可查看 `config.toml`。

### 示例：添加 IDA Pro MCP

编辑 `config.toml`：

```toml
[mcp_servers.ida]
enabled = true
transport = "streamable-http"   
url = "http://127.0.0.1:13337/mcp"
prefix = "ida"                             
optional = true                            
include_tools = []                          
exclude_tools = ["py_eval", "py_exec_file"]
```

## 命令详表

### CLI 命令

| 命令 | 说明 |
| - | - |
| `onlymcp` | 启动网关，默认为 `127.0.0.1:7739/mcp` |
| `onlymcp --no-auth --workspace <PATH>` | 仅限本机调试，关闭鉴权启动 |
| `onlymcp ws list` | 查看允许的工作区与当前激活工作区 |
| `onlymcp ws add <PATH> [--use]` | 添加允许的工作区（`--use` 同时设为激活） |
| `onlymcp ws use <ID\|NAME\|PATH>` | 切换当前激活工作区（自动热重载） |
| `onlymcp ws remove <ID\|NAME\|PATH>` | 移除指定工作区 |
| `onlymcp perms status` | 查看当前权限模式与能力开关 |
| `onlymcp perms set <read-only\|workspace>` | 切换权限模式（自动热重载） |
| `onlymcp perms set full-access --i-know-what-i-am-doing` | 使用完全访问模式（危险！） |

### 内置 MCP 工具

| 工具 | 说明 |
| - | - |
| `list_dir` / `find_files` / `search_text` | 目录树查看、按通配符找文件、全文/正则搜索 |
| `read_file` / `write_file` / `edit_file` | 行号范围读取、写入、精确替换并返回 diff |
| `delete_file` | 删除文件（`workspace` 移入回收站，`full-access` 永久删除） |
| `git_status` / `git_diff` / `git_log` | Git 状态、差异与提交记录审阅 |
| `run_command` | 执行构建、测试等命令 |
| `start_process` / `manage_process` | 启动与管理后台/交互进程（`list`/`status`/`send_input`/`kill`） |
| `workspace_info` / `gateway_status` | 查看工作区环境/权限与已挂载 MCP 状态 |

## 开源许可

- [FastMCP](https://github.com/PrefectHQ/fastmcp) - Apache-2.0
- [HTTPX](https://github.com/encode/httpx) - BSD-3-Clause
- [TOML Kit](https://github.com/python-poetry/tomlkit) - MIT
- [uvicorn](https://github.com/Kludex/uvicorn) - BSD-3-Clause

