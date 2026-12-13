---
name: Linux MCP Manager
overview: Build a stdio Python MCP server in the existing empty checkout at c:\Projects\ai-linux-server-manager. Credentials live in this product's encrypted vault (not chat or MCP client config). Expose Linux SSH ops tools, add a Nuitka Windows exe build path, and document Cursor plus Codex wiring.
todos:
  - id: vault
    content: Encrypted named-credential vault with add/list/update/delete; OS keyring or DPAPI master key; never print secret values
    status: completed
  - id: mcp-tools
    content: Official MCP Python SDK stdio server with SSH test/connect, run command, processes, services, disk, memory, and safe file read
    status: completed
  - id: nuitka
    content: Nuitka standalone Windows exe build script and documented command
    status: completed
  - id: client-config
    content: mcp.json plus Cursor and Codex config snippets; README for install, vault, and wiring
    status: completed
  - id: tests-commit
    content: Unit tests, .gitignore with no secrets, local feature-branch commit; PR only if a user remote already exists
    status: completed
---

# Linux MCP Manager

## What this is

A **local MCP server** that AI clients (Cursor, Codex, and other stdio MCP hosts) can launch. It talks to **your** Linux servers over SSH using **named credentials stored only in this product's vault**.

Implemented in `c:\Projects\ai-linux-server-manager` (the folder was empty; no git remote). Nuitka onefile exe verified over stdio. Do not invent a GitHub repository.

## Product rules

- Passwords, SSH keys, passphrases, and the vault master key **never** go in chat, git, or Cursor/Codex MCP config.
- Tools may **add / list / update / delete** named credentials. List and update responses include host/user metadata only — **no secret values**.
- SSH and Linux ops tools take a **credential name**, not a password.
- File read is optional and **safe**: skip private-key and shadow-style paths, cap size, refuse dumps that look like secrets.

## Architecture

```
AI client (Cursor / Codex / similar)
        |  stdio JSON-RPC (MCP)
        v
linux-mcp-manager  (Python, or Nuitka .exe)
        |  named credential
        v
Encrypted vault  (%APPDATA%\linux-mcp-manager\)
        |
        v
SSH (Paramiko)  -->  your Linux hosts
```

- **Runtime:** Python 3.11+ MCP server using the official SDK (`mcp` v2, `MCPServer`), transport **stdio**.
- **Vault:** JSON blob encrypted with Fernet. Master key in **Windows Credential Manager** via `keyring`, with **DPAPI** file fallback. Optional `LINUX_MCP_VAULT_PASSPHRASE` in the **user environment** (not in `mcp.json`).
- **SSH:** Paramiko. Host keys stored under AppData. First connect records the fingerprint; later mismatch is rejected.

## MCP tools

Credential tools:

- `credentials_add` — name, host, port, username, password **or** private key (inline or local path imported once into the vault)
- `credentials_list` — names and connection metadata only
- `credentials_update` — change host/user/secret fields without echoing secrets
- `credentials_delete`
- `vault_status` — vault path, backend, credential count; never the key

Linux ops (all take `credential_name`):

- `ssh_test` — connect, return hostname/uname/host-key fingerprint
- `ssh_run` — authorized command, timeout + output cap
- `linux_processes` / `linux_services` / `linux_disk` / `linux_memory`
- `linux_read_file` — safe remote read

Logs go to **stderr** only so stdio MCP stays intact.

## Packaging (Nuitka)

User asked for “Nuita”; this means **Nuitka**.

- Script: `scripts/build_nuitka.ps1`
- Output: `dist/remote-connections.exe` (onefile standalone Windows exe)
- MCP clients run that exe with no extra Python install

## Client wiring

- Cursor: project `.cursor/mcp.json` and a root `mcp.json` snippet; global `~/.cursor/mcp.json` documented in README
- Codex: `examples/codex.config.toml` for `~/.codex/config.toml` (`[mcp_servers.remote-connections]`)
- Snippets use `command` + `args` only. **No passwords, keys, or passphrases in client config.**

## Git

Initialize a local repo if needed. Branch: `cursor/linux-mcp-manager-cc05`. Commit locally. Open a PR **only** if this folder already has a remote the user uses. Do not create a GitHub repo.
