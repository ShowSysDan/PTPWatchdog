#!/usr/bin/env python3
"""Accounts from the command line (install.sh uses this for the first admin).

    venv/bin/python manage.py create-admin NAME     add an admin
    venv/bin/python manage.py set-password NAME     forgotten password
    venv/bin/python manage.py has-users             exit code 0 when there are accounts

The password is asked for twice, or read from stdin when that is not a terminal.
Run it as the account the service runs as (not root), so the database file
keeps its owner.
"""
import getpass
import os
import sys

from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

from app import db  # noqa: E402
from app.services import auth_service  # noqa: E402
from config import Config  # noqa: E402


def read_password():
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass("Password (at least %d characters): " % auth_service.MIN_PASSWORD)
    if first != getpass.getpass("Again: "):
        sys.exit("The two did not match.")
    return first


def main(argv):
    if len(argv) not in (1, 2) or argv[0] not in ("create-admin", "set-password", "has-users") \
            or (argv[0] != "has-users") != (len(argv) == 2):
        sys.exit(__doc__)
    db.configure(Config.DATABASE_PATH)
    db.migrate()
    if argv[0] == "has-users":
        return 0 if auth_service.users() else 1
    try:
        if argv[0] == "create-admin":
            auth_service.create(argv[1], read_password(), True)
        else:
            rows = db.query("SELECT id FROM users WHERE username = ?", (argv[1],))
            if not rows:
                sys.exit("There is no user %s." % argv[1])
            auth_service.set_password(rows[0]["id"], read_password())
    except ValueError as exc:
        sys.exit(str(exc))
    print("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
