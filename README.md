# AI Remote Connections

**AI Remote Connections** is a stdio **MCP server** for Linux hosts you already administer. AI clients such as **Cursor** and **Codex** launch it locally. SSH passwords, keys, and passphrases live in **this product’s encrypted vault**, not in chat and not in MCP client config. Nuitka builds produce `remote-connections.exe` (MCP) and `authentication.exe` (credential GUI). The GitHub repo and Python package names are unchanged so existing checkouts keep working.

## What you get

- Named credentials: **add / list / update / delete** (Qt6 tabs: **密码** / **密钥** / **插件** / **连接**)
- Protocol **plugins**: SSH and Telnet load the same way; enable or disable them on the 插件 page
- **连接** tab: every AI-requested connection (history), first-use one-time vs multi-use (that choice is consent; no second TOTP), turn off multi-use skip
- SSH: connect/test, run a command, processes, services, disk, memory
- Telnet: connect/test and send a line
- Optional remote file read with blocks for shadow files and private keys
- Encrypted vault at rest; tool results never include secret values
- Optional **Nuitka** builds: MCP stdio exe and a separate **Qt6 (PySide6)** credential-entry exe

## Install (Windows)

Python 3.11+ (this checkout was developed against 3.13).

```powershell
cd C:\Projects\ai-linux-server-manager
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
pip install -e ".[dev]"
pytest
```

Run as an MCP stdio server (the host should launch this; it waits on stdin):

```powershell
python -m remote_connections
```

Package layout (`src/remote_connections/`):

| Path | Contents |
| --- | --- |
| `remote-connections.py`, `__main__.py` | MCP server / CLI entry |
| `authentication.py` | Authentication window entry |
| `libs/core/` | Data paths, ops log, redaction, endpoint parsing, onefile splash |
| `libs/vault/` | Encrypted vault (`store.py`), master key (`key_store.py`), credential form helpers (`credentials.py`) |
| `libs/auth/` | TOTP (`totp.py`), AI grants (`grants.py`), history (`history.py`), GUI ↔ MCP files (`ipc.py`), the decision (`authorize.py`) |
| `libs/gui/` | Qt window (`window.py`) and dialogs (`dialogs.py`) |
| `libs/protocols/` | SSH and Telnet clients (`ssh_client.py`, `telnet_client.py`) |
| `libs/plugin/` | Plugin framework: base class, registry, tool host |
| `libs/mcp_server.py` | Builds the MCP server and core tools |
| `plugins/` | Protocol plugins only; each registers MCP tools (SSH, Telnet) |

## Credential vault

Secrets are **not** stored in this repo, in `mcp.json`, or in Codex `config.toml`. Local data lives in `%APPDATA%\remote-connections\` (override with `LINUX_MCP_DATA_DIR`).

| Piece | Where |
| --- | --- |
| Encrypted vault file | `%APPDATA%\remote-connections\credentials.vault` (Fernet/AES; passwords and keys are never stored as plaintext) |
| Ops log (commands + results, no secrets) | `%APPDATA%\remote-connections\ops.log` |
| Host keys | `%APPDATA%\remote-connections\known_hosts` |
| Master key (default) | Windows Credential Manager (`remote-connections` / `vault-key`) |
| Master key fallback | DPAPI-protected `%APPDATA%\remote-connections\master.key.dpapi` |
| TOTP secret | Windows Credential Manager (`remote-connections` / `totp-secret`), else `%APPDATA%\remote-connections\totp.secret` |
| Plugin enable/disable | `%APPDATA%\remote-connections\plugins.json` (no secrets) |
| AI grants (one-time / multi-use) | `%APPDATA%\remote-connections\grants.json` (modes only, no TOTP) |
| AI connection history | `%APPDATA%\remote-connections\ai-history.jsonl` (host/user/tool/result, no secrets) |
| GUI ↔ MCP pending prompts | `%APPDATA%\remote-connections\pending\` (`*.req.json` / `*.rep.json`; never TOTP digits) |

Optional: set **`LINUX_MCP_VAULT_PASSPHRASE`** in your **Windows user environment** if you want a passphrase you control. Do **not** put it in Cursor or Codex MCP config.

SSH/Linux commands and Authentication-window actions (names, host, user — never passwords) are appended to `ops.log`. When the file exceeds 1 MiB it rotates to `ops.log.1` / `ops.log.2`.

For tests or a disposable directory:

```powershell
$env:LINUX_MCP_DATA_DIR = "C:\Users\<you>\AppData\Local\Temp\linux-mcp-dev"
```

## Add a credential (do this on the laptop)

**Preferred:** run the Qt6 credential window and type there. Do **not** paste passwords into chat.

```powershell
pip install -e ".[gui]"
python -m remote_connections.authentication
```

After Nuitka, **double-click** `dist\authentication.exe`. A splash may appear while the onefile build unpacks; it is closed as soon as the TOTP or main window is ready so only that window stays. If startup fails, a message box is shown and a log is written to `%APPDATA%\remote-connections\gui-crash.log` (no secrets).

`dist\remote-connections.exe` is the stdio MCP server. Double-clicking it looks like nothing happens — that is expected; an AI client must launch it.

```powershell
C:\Projects\ai-linux-server-manager\dist\authentication.exe
```

**First launch (add TOTP):** the window shows a **QR code**. Open **Google Authenticator → Scan a QR code** and scan it, then type the 6-digit code to finish enrollment. **Later launches:** type the current TOTP to unlock. There is no on-screen rotating code.

After unlock the window has four tabs:

| Tab | Table columns | Secrets |
| --- | --- | --- |
| **密码** | 用户名, 密码, 网址, 备注 | Password column is a mask (`••••••••`), never the real value |
| **密钥** | 用户名, 密钥, 网址, 备注 | Key column is a mask, never key material |
| **插件** | 插件, 协议, 已启用, 说明 | Enable/disable **SSH** and **Telnet** (same load path). Restart the MCP server after a change |
| **连接** | 授权: 凭据, 授权, 更新时间, 操作. History: 时间, 凭据, 主机, 用户, 操作, 授权, 结果 | No passwords, keys, or TOTP. **关闭多次使用** turns off skip for that credential |

Add dialogs still ask for a short **名称** (vault key used by MCP as `credential_name`). 网址 can be `ssh://192.168.65.100:22`, `telnet://host:23`, or a website URL. That writes the same encrypted vault the MCP server uses (`%APPDATA%\remote-connections\`).

CLI (hidden prompt in your own PowerShell) still works:

```powershell
cd C:\Projects\ai-linux-server-manager

# Key auth (this machine already has %USERPROFILE%\.ssh\id_ed25519)
.\.venv\Scripts\python.exe -m remote_connections add-credential --name lan65 --host 192.168.65.100 --username YOUR_LINUX_USER --key-path $env:USERPROFILE\.ssh\id_ed25519

# Or password auth (the prompt hides what you type)
.\.venv\Scripts\python.exe -m remote_connections add-credential --name lan65 --host 192.168.65.100 --username YOUR_LINUX_USER
```

Replace `YOUR_LINUX_USER` with the Linux login (`root`, `ubuntu`, …). Then:

```powershell
.\.venv\Scripts\python.exe -m remote_connections list-credentials
```

Cursor can also call the MCP tool `credentials_add` after this server is enabled in MCP settings. Same fields; still do not put the password in chat.

### Typical first use from an MCP client

1. `credentials_add` with `name`, `host`, `username`, and either `password` or `private_key` / `private_key_path` (the path is read once; the key is stored in the vault).
2. `credentials_list` — metadata only, no secrets.
3. Enroll TOTP in the credential window (Google Authenticator) if you have not already.
4. `ssh_test` with `credential_name` only. If the tool returns `needs_gui`, open **Authentication** (`authentication.exe`). The first request for a host pops **一次性** vs **多次使用**; that choice is consent. There is no second TOTP prompt after it. Do not ask for or paste TOTP in chat.
5. **多次使用** later skips until you click **关闭多次使用** on the **连接** page. **一次性** is that one connection; the next AI call asks again (still no TOTP after the choice).
6. `linux_disk`, `linux_memory`, `linux_processes`, `linux_services`, `ssh_run`, or `linux_read_file` — same GUI grant flow.
7. `plugins_list` / `plugins_set_enabled` manage SSH and Telnet. `telnet_test` / `telnet_run` are registered when the Telnet plugin is enabled.

`credentials_update` / `credentials_delete` change the vault. List and status responses never include passwords, key material, or passphrases.

## Cursor

Copy `mcp.json` (or `.cursor/mcp.json` in this project) into Cursor’s MCP config. Project file: `.cursor/mcp.json`. User-level: `%USERPROFILE%\.cursor\mcp.json`.

Python (after `pip install -e .` in the venv):

```json
{
  "mcpServers": {
    "remote-connections": {
      "command": "C:\\Projects\\ai-linux-server-manager\\.venv\\Scripts\\python.exe",
      "args": ["-m", "remote_connections"]
    }
  }
}
```

Nuitka exe (after the build below):

```json
{
  "mcpServers": {
    "remote-connections": {
      "command": "C:\\Projects\\ai-linux-server-manager\\dist\\remote-connections.exe",
      "args": []
    }
  }
}
```

Ready-made files: `examples/cursor.mcp.json`, `examples/cursor.mcp.nuitka.json`, `examples/cursor.mcp.msi.json`.

## Codex

Merge a table into `%USERPROFILE%\.codex\config.toml` (or a trusted project `.codex/config.toml`):

```toml
[mcp_servers.remote-connections]
command = "C:\\Projects\\ai-linux-server-manager\\.venv\\Scripts\\python.exe"
args = ["-m", "remote_connections"]
startup_timeout_sec = 30
tool_timeout_sec = 90
```

Nuitka exe:

```toml
[mcp_servers.remote-connections]
command = "C:\\Projects\\ai-linux-server-manager\\dist\\remote-connections.exe"
args = []
startup_timeout_sec = 60
tool_timeout_sec = 90
```

Ready-made files: `examples/codex.config.toml`, `examples/codex.config.nuitka.toml`, `examples/codex.config.msi.toml`.

Other stdio MCP hosts use the same pattern: `command` plus `args`, no secrets in the file.

## Nuitka (standalone Windows exe)

You need a C compiler (Visual Studio Build Tools or a Nuitka-downloaded MinGW). Then:

```powershell
cd C:\Projects\ai-linux-server-manager
.\scripts\build_nuitka.ps1
```

Equivalent:

```powershell
pip install -e ".[build]"
python scripts\build_nuitka.py
```

Two onefile binaries (built separately). Windows file icons come from `icon\`:

| Exe | Role | Icon |
| --- | --- | --- |
| `dist\remote-connections.exe` | Stdio MCP server for Cursor/Codex (console) | `icon\mcp.png` |
| `dist\authentication.exe` | Qt6 (PySide6) Authentication window (no console). TOTP enroll/unlock, then 密码 / 密钥 / 插件 / 连接 tabs. Same vault. Onefile splash closes when the UI is ready. | `icon\secure.png` |

Build only one:

```powershell
python scripts\build_nuitka.py --target credentials
python scripts\build_nuitka.py --target mcp
```

First compile is slow. First launch of a onefile build unpacks; give Codex `startup_timeout_sec = 60` for the MCP exe.

Folder form instead of a single file:

```powershell
python scripts\build_nuitka.py --mode standalone
```

## MSI installer (Windows)

Packages the two Nuitka exes into a per-machine installer. Default directory: `C:\Program Files\AI Remote Connections`. Requires **WiX Toolset v4+** (the `wix` CLI; v6 works). Install if needed:

```powershell
winget install --id WiXToolset.WiX --source winget
# or: dotnet tool install -g wix
```

Build the exes first (skip if `dist\remote-connections.exe` and `dist\authentication.exe` already exist), then the MSI:

```powershell
cd C:\Projects\ai-linux-server-manager
.\scripts\build_nuitka.ps1
.\scripts\build_msi.ps1
```

Equivalent:

```powershell
python scripts\build_msi.py
python scripts\build_msi.py --with-nuitka
```

Output: `dist\AI-Remote-Connections-<version>.msi` (version comes from `pyproject.toml`). Shortcut icons use `icon\secure.png`. The MSI is x64, `Scope=perMachine` (needs Administrator).

Install / uninstall:

```powershell
msiexec /i dist\AI-Remote-Connections-0.1.0.msi /qn
msiexec /x dist\AI-Remote-Connections-0.1.0.msi /qn
```

Or use **Apps and Features**. Uninstall removes Program Files and the Start Menu shortcut for `authentication.exe`. It does **not** delete the user vault (`%APPDATA%\remote-connections`), `ops.log`, TOTP enrollment, or grants.

Point Cursor at the installed MCP exe (`examples/cursor.mcp.msi.json`):

```json
{
  "mcpServers": {
    "remote-connections": {
      "command": "C:\\Program Files\\AI Remote Connections\\remote-connections.exe",
      "args": []
    }
  }
}
```

Codex (`examples/codex.config.msi.toml`):

```toml
[mcp_servers.remote-connections]
command = "C:\\Program Files\\AI Remote Connections\\remote-connections.exe"
args = []
startup_timeout_sec = 60
tool_timeout_sec = 90
```

## Tools

| Tool | Role |
| --- | --- |
| `vault_status` | Vault path, key backend, credential names, plugins |
| `credentials_add` | Store a named credential (`host`/`url`, password or key) |
| `credentials_list` | Metadata only |
| `credentials_update` | Change host/user/url/notes/secret fields; secrets not returned |
| `credentials_delete` | Remove a named credential |
| `plugins_list` | SSH, Telnet, and whether each is enabled |
| `plugins_set_enabled` | Enable or disable a plugin; restart MCP to reload tools |
| `ssh_test` | SSH connect; grant in the credential window (SSH plugin) |
| `ssh_run` | Run a command; grant in the credential window (SSH plugin) |
| `linux_processes` | `ps aux` (grant in the credential window; SSH plugin) |
| `linux_services` | `systemctl` or `service --status-all` (grant in the credential window; SSH plugin) |
| `linux_disk` | `df -hT` (grant in the credential window; SSH plugin) |
| `linux_memory` | `free -h` / `/proc/meminfo` (grant in the credential window; SSH plugin) |
| `linux_read_file` | Small absolute paths; blocks private keys and shadow files (grant in the credential window; SSH plugin) |
| `telnet_test` | Telnet connect; grant in the credential window (Telnet plugin) |
| `telnet_run` | Send a line over Telnet; grant in the credential window (Telnet plugin) |

## TOTP (Google Authenticator)

There is **no** on-screen rotating code. Enrollment and later unlock use **Google Authenticator** (RFC 6238, SHA-1, 30-second, 6-digit).

| Rule | Behavior |
| --- | --- |
| Add TOTP (first GUI launch) | Show a large QR (`otpauth://totp/...`). Scan it in Google Authenticator, then type one TOTP to confirm. The secret is stored in Windows Credential Manager (`totp-secret`) or `%APPDATA%\remote-connections\totp.secret`. |
| Later GUI launches | Type the current TOTP to unlock the credential table. |
| First AI request for a credential | The **Authentication** window pops **一次性** vs **多次使用**. That choice is consent; there is no second TOTP prompt. Chat `totp` arguments are ignored. |
| 一次性 | That one connection proceeds. The next AI call asks 一次性 vs 多次使用 again. |
| 多次使用 | Later AI calls skip until you click **关闭多次使用** on the **连接** page. |
| MCP tools that use a stored credential | Do not collect TOTP in chat. If the GUI is not answered in time → `{ok: false, needs_gui: true, reason: "timeout" or "not_enrolled" or "denied", prompt: ...}`. |
| Adjacent window | The previous and next 30-second step are accepted. |
| Logs | TOTP codes, the TOTP secret, and the otpauth URI are never written to `ops.log`, `grants.json`, history, pending IPC, or tool results. Never put `LINUX_MCP_TOTP_SECRET` in MCP client config. |

## Safety notes

- Use this only against hosts you are authorized to manage.
- `linux_read_file` refuses `/etc/shadow`, sudoers, and private key material.
- Stored secret strings are redacted if they appear in command output.
- Logs go to **stderr** so they cannot corrupt the stdio MCP stream. The durable ops log is `%APPDATA%\remote-connections\ops.log` (no passwords, keys, or TOTP codes).
- Do not commit `%APPDATA%\remote-connections\` or any `.vault` / key files.
