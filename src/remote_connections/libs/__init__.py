"""Library code for AI Remote Connections.

core/       paths, audit log, redaction, endpoint parsing, Nuitka splash
vault/      encrypted credential store, master key, GUI save helpers
auth/       TOTP, AI connection grants, history, GUI IPC, authorize()
gui/        Qt Authentication window and dialogs
protocols/  SSH and Telnet clients (no MCP)
plugin/     plugin framework: catalog, enable/disable, MCP gating
mcp_server  stdio MCP server

remote_connections.plugins holds only the protocol plugins that register MCP tools.
"""
