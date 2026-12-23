<div align="center">

# OnlyMCP ![](https://img.shields.io/badge/Python-3572a5?style=flat-square&logo=python&logoColor=white)

### [English](README.md) | [简体中文](README.zh-Hans.md)

> *Minimal, lightweight, cross-platform unified MCP gateway*

</div>

A locally hosted MCP gateway that provides local code editing, command execution, and other developer tools out of the box, while letting you mount any custom downstream MCP server (such as IDA Pro MCP) over standard MCP protocols.

Bundle all of these capabilities behind a single MCP endpoint using a tunneling tool like ngrok — ideal for connecting to Google Gemini web or other MCP-compatible LLM clients.

## Features

- **Single-Endpoint Aggregation**: Exposes a single Streamable HTTP endpoint with built-in standard OAuth 2.1 and static Bearer authentication
- **Built-in Dev Tools**: File read/write and diff editing, text search, Git review, command execution, and background process management
- **Custom MCP Mounting**: Mount additional MCP servers in `config.toml` with namespace prefixes, tool filtering, and graceful offline degradation
- **Workspace & Safety Controls**
  - Multi-workspace allowlist with live CLI hot-switching; defaults to `workspace` mode, with `read-only` and `full-access` modes supported
  - Logs audit warnings when code/content is reduced; in `workspace` mode, deleting files moves them to the OS Recycle Bin / Trash to prevent accidental loss

## Requirements

- Python 3.11+

## Quick Start

### 1. Install Dependencies

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install fastmcp uvicorn tomlkit httpx pytest
```

### 2. Start

```bash
python -m onlymcp
```

On first launch, `config.toml` and a random `auth_token` are generated automatically and printed in the terminal; edit the config as needed.

### Example: Connect to Google Gemini

Expose the local port (default `7739`) over HTTPS using any tunneling or reverse-proxy tool. Below uses ngrok as an example:

```bash
ngrok http 7739
```

Add an MCP server in Gemini web:
- MCP Server URL: `https://your.domain.here/mcp`
- Client ID: `onlymcp`
- Client secret: `auth_token`

You can find your domain in the [ngrok Dashboard](https://dashboard.ngrok.com/domains). Your `auth_token` is printed in the terminal and saved in `config.toml`.

### Example: Add IDA Pro MCP

Edit `config.toml`:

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

## Command Reference

### CLI Commands

| Command | Description |
| - | - |
| `python -m onlymcp` | Start the gateway (default: `127.0.0.1:7739/mcp`) |
| `python -m onlymcp --no-auth --workspace <PATH>` | Local debugging only — start without authentication |
| `python -m onlymcp ws list` | List allowed workspaces and the active workspace |
| `python -m onlymcp ws add <PATH> [--use]` | Add an allowed workspace (`--use` also sets it active) |
| `python -m onlymcp ws use <ID\|NAME\|PATH>` | Switch the active workspace (auto hot-reload) |
| `python -m onlymcp ws remove <ID\|NAME\|PATH>` | Remove a workspace from the allowlist |
| `python -m onlymcp perms status` | Show current permission mode and capability flags |
| `python -m onlymcp perms set <read-only\|workspace>` | Switch permission mode (auto hot-reload) |
| `python -m onlymcp perms set full-access --i-know-what-i-am-doing` | Enable full-access mode (dangerous!) |

### Built-in MCP Tools

| Tool | Description |
| - | - |
| `list_dir` / `find_files` / `search_text` | View directory tree, find files by glob, full-text/regex search |
| `read_file` / `write_file` / `edit_file` | Read by line range, write files, exact replace with diff preview |
| `delete_file` | Delete a file (moves to Trash in `workspace`; permanent in `full-access`) |
| `git_status` / `git_diff` / `git_log` | Inspect Git status, diffs, and commit history |
| `run_command` | Run build, test, and other shell commands |
| `start_process` / `manage_process` | Start and manage background/interactive processes (`list`/`status`/`send_input`/`kill`) |
| `workspace_info` / `gateway_status` | Inspect workspace environment/permissions and mounted MCP status |
