"""AI Remote Connections process entry: stdio MCP server, or vault CLI subcommands."""

from __future__ import annotations

import argparse
import json
import sys
from getpass import getpass

from remote_connections import MCP_SERVER_ID, PRODUCT_NAME
from remote_connections.libs.core.audit import record_event
from remote_connections.libs.vault.store import Vault, VaultError


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=MCP_SERVER_ID,
        description=f"{PRODUCT_NAME}. No arguments: start the stdio MCP server. Subcommands manage the local vault.",
    )
    sub = parser.add_subparsers(dest="command")

    add = sub.add_parser("add-credential", help="Add a named SSH credential to the encrypted vault.")
    add.add_argument("--name", required=True, help="Short name, e.g. lan65")
    add.add_argument("--host", required=True, help="Linux host, e.g. 192.168.65.100")
    add.add_argument("--username", required=True, help="SSH username on that host")
    add.add_argument("--port", type=int, default=22)
    add.add_argument("--key-path", dest="key_path", help="Local private key file to import once into the vault")

    sub.add_parser("list-credentials", help="List credential names and hosts. Never prints secrets.")
    sub.add_parser("vault-status", help="Show vault path and credential names.")

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2

    vault = Vault()
    try:
        if args.command == "add-credential":
            return _add(vault, args)
        if args.command == "list-credentials":
            items = vault.list_credentials()
            record_event("cli", "list", names=[item["name"] for item in items], count=len(items))
            print(json.dumps({"credentials": items}, ensure_ascii=False, indent=2))
            return 0
        if args.command == "vault-status":
            status = vault.status()
            record_event("cli", "vault_status", names=status.get("names"), count=status.get("credential_count"))
            print(json.dumps(status, ensure_ascii=False, indent=2))
            return 0
    except VaultError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 2


def _add(vault: Vault, args: argparse.Namespace) -> int:
    password = None
    passphrase = None
    key_path = args.key_path
    if key_path:
        entered = getpass("Key passphrase (empty if none): ")
        passphrase = entered or None
    else:
        password = getpass("SSH password (input hidden): ")
        if not password:
            print("Password is empty. Use --key-path for key auth.", file=sys.stderr)
            return 1
    public = vault.add(
        name=args.name,
        host=args.host,
        username=args.username,
        port=args.port,
        password=password,
        private_key_path=key_path,
        passphrase=passphrase,
    )
    print(json.dumps(public, ensure_ascii=False, indent=2))
    return 0


def main() -> None:
    if len(sys.argv) > 1:
        raise SystemExit(run_cli(sys.argv[1:]))
    from remote_connections.libs.mcp_server import run

    run()


if __name__ == "__main__":
    main()
