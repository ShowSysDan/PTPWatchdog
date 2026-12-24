#!/usr/bin/env python3
"""Database chores from the command line (install.sh uses both).

    venv/bin/python manage.py check          can the database be used? Names missing rights
    venv/bin/python manage.py import FILE    move an old install's data into PostgreSQL: the
                                             SQLite file of version 1.0.0, or a ptp_watch.ini
    venv/bin/python manage.py import-if-empty FILE    the same, unless there are listeners already

Run it as the account the service runs as (not root).
"""
import os
import sys

from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

from app import db  # noqa: E402
from app.services import egress, importer  # noqa: E402
from config import Config  # noqa: E402

CANT_CONNECT, NOT_READY = 2, 3            # exit codes, install.sh asks again for the first


def check() -> int:
    missing = db.problems(Config.AUTH_DB_SCHEMA)
    if missing:
        print("The connection is good, but some rights are not set. As a PostgreSQL superuser, do this in that database:")
        print("\n".join("  " + line for line in missing))
        return NOT_READY
    db.migrate()
    people = db.query("SELECT COUNT(*) AS n FROM %s.users WHERE is_app_user = 1 AND is_app_admin = 1"
                      % db.ident(Config.AUTH_DB_SCHEMA))[0]["n"]
    print("The database is prepared. Schema: %s. Schema with the accounts: %s."
          % (Config.DATABASE_SCHEMA, Config.AUTH_DB_SCHEMA))
    known = db.query("SELECT COUNT(*) AS n FROM listeners")[0]["n"]
    if known:
        print("This schema contains %d listeners, and this machine will use them. Make sure that no other "
              "PTPWatchdog uses this schema (DATABASE_SCHEMA)." % known)
    if not people:
        print("No account is app user and app admin. Thus, no user can make changes. To set the two "
              "boxes, open 321Theater, Settings, Users.")
    return 0


def main(argv) -> int:
    if argv != ["check"] and not (len(argv) == 2 and argv[0] in ("import", "import-if-empty")):
        sys.exit(__doc__)
    try:
        egress.configure(Config.MGMT_INTERFACE)
        db.configure(Config.DATABASE_URL, Config.DATABASE_SCHEMA)
        if argv == ["check"]:
            return check()
        if argv[0] == "import-if-empty" and db.query("SELECT 1 FROM listeners LIMIT 1"):
            print("The database contains listeners. Thus, nothing is imported.")
            return 0
        print("\n".join(importer.run(argv[1])))
        return 0
    except (db.DatabaseUnavailable, RuntimeError) as exc:
        print("PTPWatchdog cannot use the database: %s" % exc, file=sys.stderr)
        return CANT_CONNECT
    except ValueError as exc:
        print("Nothing is imported: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
