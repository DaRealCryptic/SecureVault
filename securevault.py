#!/usr/bin/env python3

"""SecureVault CLI entry point."""

from __future__ import annotations

import argparse
import sys
from getpass import getpass
from typing import Optional
from wsgiref.simple_server import make_server

try:
    from vault import VaultError, VaultStore
    from webapp import WebVaultApp
except ImportError as exc:  # pragma: no cover - dependency hint
    print(f"Error: {exc}", file=sys.stderr)
    sys.exit(1)


DEFAULT_STORE_PATH = "vault.json"


def cmd_init(args: argparse.Namespace) -> None:
    password = args.password or prompt_password(confirm=True)
    VaultStore.init_new(args.store, password)
    print(f"Vault initialized at {args.store}")


def cmd_add(args: argparse.Namespace) -> None:
    store = VaultStore.load(args.store)
    password = args.password or prompt_password()
    master_key = store.verify_password(password)

    payload = resolve_payload(args.data, args.file)
    store.create_record(args.alias, payload, master_key)
    print(f"Stored secret under alias {args.alias!r}")


def cmd_update(args: argparse.Namespace) -> None:
    store = VaultStore.load(args.store)
    password = args.password or prompt_password()
    master_key = store.verify_password(password)

    payload = resolve_payload(args.data, args.file)
    store.update_record(args.alias, payload, master_key)
    print(f"Updated secret {args.alias!r}")


def cmd_delete(args: argparse.Namespace) -> None:
    store = VaultStore.load(args.store)
    password = args.password or prompt_password()
    store.verify_password(password)
    store.delete_record(args.alias)
    print(f"Deleted secret {args.alias!r}")


def cmd_list(args: argparse.Namespace) -> None:
    store = VaultStore.load(args.store)
    password = args.password or prompt_password()
    store.verify_password(password)

    aliases = list(store.list_aliases())
    if not aliases:
        print("Vault is empty.")
        return

    print("Stored aliases:")
    for alias, meta in aliases:
        created = meta.get("created_at", "unknown")
        updated = meta.get("updated_at")
        updated_str = f", updated: {updated}" if updated else ""
        print(f"- {alias} (created: {created}{updated_str})")


def cmd_read(args: argparse.Namespace) -> None:
    store = VaultStore.load(args.store)
    password = args.password or prompt_password()
    master_key = store.verify_password(password)
    plaintext = store.read_record(args.alias, master_key)
    print(plaintext)


def cmd_change_password(args: argparse.Namespace) -> None:
    store = VaultStore.load(args.store)
    current_password = args.current or prompt_password(prompt="Current password: ")
    new_password = args.new or prompt_password(prompt="New password: ", confirm=True)
    store.change_password(current_password, new_password)
    print("Password updated successfully.")


def cmd_web(args: argparse.Namespace) -> None:
    app = WebVaultApp(args.store)
    host = args.host
    port = args.port
    try:
        with make_server(host, port, app) as httpd:
            print(f"Serving SecureVault web UI on http://{host}:{port}/ (Ctrl+C to stop)")
            httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    except OSError as exc:
        raise VaultError(f"Unable to start web server: {exc}") from exc


def resolve_payload(data_arg: Optional[str], file_arg: Optional[str]) -> str:
    if data_arg is not None and file_arg is not None:
        raise VaultError("Provide either --data or --file, not both.")
    if file_arg:
        return load_file_payload(file_arg)
    if data_arg is None:
        raise VaultError("No data provided. Use --data or --file.")
    return data_arg


def load_file_payload(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def prompt_password(prompt: str = "Password: ", confirm: bool = False) -> str:
    pwd = getpass(prompt)
    if not pwd:
        raise VaultError("Password cannot be empty.")
    if confirm:
        confirmation = getpass("Confirm password: ")
        if pwd != confirmation:
            raise VaultError("Passwords do not match.")
    return pwd


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SecureVault CLI and web UI")
    parser.add_argument("--store", default=DEFAULT_STORE_PATH, help="Path to the vault file (default: vault.json)")

    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="Initialize a new vault")
    init_parser.add_argument("--password", help="Master password (omit to be prompted)")
    init_parser.set_defaults(func=cmd_init)

    add_parser = subparsers.add_parser("add", help="Add a secret")
    add_parser.add_argument("alias", help="Alias to store the data under")
    add_parser.add_argument("--data", help="Raw data to encrypt")
    add_parser.add_argument("--file", help="Read data to encrypt from a file")
    add_parser.add_argument("--password", help="Master password (omit to be prompted)")
    add_parser.set_defaults(func=cmd_add)

    update_parser = subparsers.add_parser("update", help="Update an existing secret")
    update_parser.add_argument("alias", help="Alias to update")
    update_parser.add_argument("--data", help="Raw data to encrypt")
    update_parser.add_argument("--file", help="Read data to encrypt from a file")
    update_parser.add_argument("--password", help="Master password (omit to be prompted)")
    update_parser.set_defaults(func=cmd_update)

    delete_parser = subparsers.add_parser("delete", help="Remove a stored secret")
    delete_parser.add_argument("alias", help="Alias to delete")
    delete_parser.add_argument("--password", help="Master password (omit to be prompted)")
    delete_parser.set_defaults(func=cmd_delete)

    list_parser = subparsers.add_parser("list", help="List stored aliases")
    list_parser.add_argument("--password", help="Master password (omit to be prompted)")
    list_parser.set_defaults(func=cmd_list)

    read_parser = subparsers.add_parser("read", help="Decrypt and print a stored secret")
    read_parser.add_argument("alias", help="Alias to read")
    read_parser.add_argument("--password", help="Master password (omit to be prompted)")
    read_parser.set_defaults(func=cmd_read)

    change_parser = subparsers.add_parser("change-password", help="Change the vault master password")
    change_parser.add_argument("--current", help="Current password (omit to be prompted)")
    change_parser.add_argument("--new", dest="new", help="New password (omit to be prompted)")
    change_parser.set_defaults(func=cmd_change_password)

    web_parser = subparsers.add_parser("web", help="Launch the web UI")
    web_parser.add_argument("--host", default="127.0.0.1", help="Host interface to bind (default: 127.0.0.1)")
    web_parser.add_argument("--port", type=int, default=8080, help="Port to bind (default: 8080)")
    web_parser.set_defaults(func=cmd_web)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except VaultError as exc:
        parser.exit(status=1, message=f"Error: {exc}\n")


if __name__ == "__main__":
    main()

