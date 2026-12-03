"""Manage Heracross operator accounts from the command line.

Run from the backend folder:

    .venv\\Scripts\\python.exe -m app.users list
    .venv\\Scripts\\python.exe -m app.users add aman --role analyst
    .venv\\Scripts\\python.exe -m app.users passwd admin
    .venv\\Scripts\\python.exe -m app.users rename admin ops@example.com
    .venv\\Scripts\\python.exe -m app.users remove aman

Passwords are typed at a hidden prompt, never passed on the command line
(where they would end up in shell history).
"""

import argparse
import getpass
import sys

from app import auth


def _ask_password() -> str:
    first = getpass.getpass("New password: ")
    if getpass.getpass("Repeat password: ") != first:
        raise ValueError("Passwords don't match.")
    return first


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.users", description="Manage Heracross operator accounts.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="show accounts and roles")
    add = sub.add_parser("add", help="create an account")
    add.add_argument("username")
    add.add_argument("--role", choices=auth.ROLES, default="analyst")
    pw = sub.add_parser("passwd", help="change a password (signs that user out everywhere)")
    pw.add_argument("username")
    rn = sub.add_parser("rename", help="change a username, keeping its password and role")
    rn.add_argument("old")
    rn.add_argument("new")
    rm = sub.add_parser("remove", help="delete an account")
    rm.add_argument("username")
    args = parser.parse_args(argv)

    try:
        if args.cmd == "list":
            users = auth.list_users()
            if not users:
                print("No accounts yet. Start the backend once, or: python -m app.users add <name> --role admin")
            for u in users:
                print(f"{u.username:<20} {u.role}")
        elif args.cmd == "add":
            auth.create_user(args.username, _ask_password(), args.role)
            print(f"Created {args.username.lower()} ({args.role}).")
        elif args.cmd == "passwd":
            auth.set_password(args.username, _ask_password())
            print(f"Password changed for {args.username.lower()}; their sessions were signed out.")
            if args.username.lower() == "admin" and auth.FIRST_LOGIN_FILE.exists():
                auth.FIRST_LOGIN_FILE.unlink()
                print(f"Deleted {auth.FIRST_LOGIN_FILE.name}.")
        elif args.cmd == "rename":
            u = auth.rename_user(args.old, args.new)
            print(f"Renamed {args.old.lower()} to {u.username} ({u.role}); sign in with the new name and the same password.")
        elif args.cmd == "remove":
            auth.delete_user(args.username)
            print(f"Removed {args.username.lower()}.")
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
