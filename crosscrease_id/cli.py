# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 CrossCrease (https://github.com/CrossCrease). Additional terms: see NOTICE.
import argparse
import sqlite3
from pathlib import Path

from .app import Config, serve
from .service import GAMES, connect


def main(argv=None):
    parser = argparse.ArgumentParser(prog="crosscrease-id", description="CrossCrease ID, friends and status service")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parent.parent),
                        help="folder holding config/ and data/ (default: the project folder)")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("serve", help="run the service")
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=8718)
    add = commands.add_parser("add-server", help="create (or replace) a game server's key and print it")
    add.add_argument("game", choices=GAMES)
    show = commands.add_parser("player", help="show one CrossCrease ID by its name or a linked game name")
    show.add_argument("name")
    args = parser.parse_args(argv)
    config = Config(args.root)

    if args.command == "serve":
        serve(config, args.host, args.port)
    elif args.command == "add-server":
        key = config.add_server(args.game)
        print(f"{args.game} server key (put it into that server's config, keep it secret):\n{key}")
    elif args.command == "player":
        db = connect(config.database())
        db.row_factory = sqlite3.Row
        row = db.execute("SELECT * FROM ids WHERE name=? COLLATE NOCASE", (args.name,)).fetchone() or db.execute(
            "SELECT i.* FROM ids i JOIN links l ON l.id=i.id WHERE l.name=? COLLATE NOCASE", (args.name,)).fetchone()
        if not row:
            print(f"No CrossCrease ID matches {args.name}.")
            return 1
        print(f"CrossCrease name: {row['name']}  (id {row['id']})")
        for link in db.execute("SELECT game, account, name FROM links WHERE id=? ORDER BY game", (row["id"],)):
            print(f"  {link['game']}: {link['name']} (account {link['account']})")
        friends = db.execute("SELECT COUNT(*) FROM friendships WHERE first=? OR second=?", (row["id"], row["id"])).fetchone()[0]
        print(f"  friends: {friends}")
    return 0
