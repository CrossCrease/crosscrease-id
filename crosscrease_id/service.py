# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 CrossCrease (https://github.com/CrossCrease). Additional terms: see NOTICE.
"""CrossCrease IDs, linked game accounts, friends, chat, status and Online Versus challenges.

The player side speaks the protocol of the CrossCrease friends panel (social v2, first written for
NHL 27: `state`, `send`, `search`, `request`, `respond`, `cancel_request`, `remove`, `block`,
`challenge`, `challenge_respond`, `challenge_cancel`), with ids being CrossCrease IDs and, for
every friend, the game they are running, their name there and where they are in it.

Two kinds of callers, both signing every request with HMAC-SHA256 over
"<signature>\\n<time>\\n<payload>" (the key never travels):

- players (the launcher), keyed by their CrossCrease ID secret; envelope
  {"id", "time", "payload", "signature"};
- game servers, keyed by their server key; envelope {"server", "time", "payload", "signature"}.
  In-game panels reach the service through their game server (`act`), so a game never holds the
  ID secret.

Only a game server can link a game account to an ID, and only with a ticket the ID's owner got
from this service shortly before (so a player cannot claim someone else's game account, and a
game server cannot attach its account to an ID whose owner did not ask for it).

Every ID has a password (kept only as a bcrypt hash). The launcher, or any game's friends panel,
creates an ID with `register` or signs a PC in with `signin`, always directly over HTTPS (never
through a game server); each sign-in gets its own device secret, which the PC keeps in one file
shared by the launcher and every game. Changing the password signs out every device.

Message text and signatures must never be logged.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
import uuid

import bcrypt  # third-party (requirements.txt): the only dependency

from .discord import DiscordError

PLAYER_SIGNATURE = "crosscrease-id-v1"
SERVER_SIGNATURE = "crosscrease-id-server-v1"
TICKET_SIGNATURE = "crosscrease-id-ticket-v1"
MAX_BODY = 64 * 1024
CLOCK_SKEW = 60
SIGNIN_CODE_TTL = 600              # a sign-in code for another PC lasts 10 minutes, works once
SIGNIN_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no 0/O, 1/I: easy to read out and type
SIGNIN_CODE_LENGTH = 8             # 32^8 = 10^12 codes
CODE_FAILURES = 10                 # wrong codes per address per 15 minutes
DISCORD_TTL = 600                  # a "Sign in with Discord" in the browser must finish within 10 minutes
TICKET_TTL = 120                   # a ticket links one game account, once
STATUS_TTL = 15                    # game servers report every few seconds
LAUNCHER_TTL = 45                  # the launcher says it is open every 15 seconds
PLAYERS_PAGE = 50                  # registered players per "players" answer
MAX_ONLINE = 200                   # players listed as online now
CHAT_TTL = 7 * 86400
CHALLENGE_PENDING_TTL = 120        # an unanswered challenge expires
CHALLENGE_ACCEPTED_TTL = 900       # time to start the game (from the launcher), pick a team and search
LOOK_TTL = 1800                    # a "looking for a match" post lasts 30 minutes unless renewed
LOOK_OFFLINE = 120                 # ... and ends after its player has been offline this long
LOOK_POSTS_PER_HOUR = 6            # new posts (not renewals) per ID per hour
MAX_LOOKING = 50                   # posts listed at once
MAX_NOTE = 48
MAX_FRIENDS = 200
MAX_TEXT = 240
NEW_CHATS_PER_HOUR = 10            # players who are not friends one ID may start a chat with per hour
NEW_INVITES_PER_HOUR = 20          # players who are not friends one ID may invite to play per hour
DECLINED_WAIT = 600                # a player who is not a friend and declined is not asked again this soon
MAX_OTHER_CHATS = 20               # chats with players who are not friends listed in "state"
MAX_STATUS_PLAYERS = 5000
GAMES = ("nhl17", "nhl19-overtime", "nhl20", "nhl24-icehouse", "nhl27")
# Games whose server CrossCrease runs itself: their panels send every friends request through the server.
# Any other game in GAMES has an outside server, whose key is limited (see OUTSIDE_ACT). A new game is
# limited until it is added here.
OWN_SERVERS = ("nhl17", "nhl20", "nhl27")
# What an outside server may ask for a player with "act", and with which fields. Friends, chat and
# settings go straight from the player's PC to this service, signed with that PC's secret.
OUTSIDE_ACT = {"state": {"where"}, "challenge": {"peer", "mode"}}
# Online Versus challenge modes per game (the panel offers these).
MODES = {"nhl17": ("versus",), "nhl19-overtime": ("versus",), "nhl20": ("competitive", "casual", "unranked"),
         "nhl24-icehouse": ("versus",), "nhl27": ("competitive", "casual")}
FOUR_PLAYER_MODES = {"otp2": "otp", "dropin2": "dropin"}
# Game versions whose servers offer team invites (game servers write "01.08", older ones "1.08").
TEAM_INVITE_VERSIONS = ("1.00", "01.00", "1.08", "01.08")
DIRECT_TEAM_MODES = {"nhl17": ("otp", "dropin", *FOUR_PLAYER_MODES)}
# What a player can be looking for, per game. CHEL / EASHL join a game's list once the game server can
# pair them; until then only Online Versus, which accepted challenges pair. NHL 19 and NHL 24 join once their
# servers report status and pair accepted challenges; without that an answered post would never become a match.
ACTIVITIES = {"nhl17": ("versus",), "nhl20": ("versus",), "nhl27": ("versus",)}
STATUSES = ("online", "versus", "searching", "match", "chel")
OPEN_CHALLENGE = ("pending", "accepted")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,15}")
GAME_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}")
PASSWORD_MIN, PASSWORD_MAX = 8, 128
MAX_DEVICES = 10                   # signed-in PCs per ID; the oldest is signed out
SIGNIN_FAILURES = 10               # wrong passwords per name from one address ...
SIGNIN_FAILURES_NAME = 100         # ... and per name from everywhere ...
SIGNIN_WINDOW = 900                # ... per 15 minutes (also wrong current passwords per ID)
BCRYPT_COST = 12                   # about 0.25 s per check
VERSION = re.compile(r"[0-9A-Za-z.]{1,16}")
ID = re.compile(r"[0-9a-f]{32}")
CHALLENGE_ID = re.compile(r"[0-9a-f-]{36}")
WHERE_PLACE = re.compile(r"[a-z0-9_]{1,32}")
WHERE_TEXT = re.compile(r"[^\x00-\x1f\x7f]{0,48}")


class Invalid(Exception):
    """A malformed request (400)."""


class Refused(Exception):
    def __init__(self, status, message, keep=False, extra=None):
        super().__init__(message)
        # keep: commit what the request wrote before it was refused (a counted wrong password).
        # extra: more fields for the answer.
        self.status, self.message, self.keep, self.extra = status, message, keep, extra or {}


SCHEMA = """
CREATE TABLE IF NOT EXISTS ids (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, secret TEXT NOT NULL,
    created INTEGER NOT NULL, password TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS devices (
    secret TEXT PRIMARY KEY, id TEXT NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS device_id ON devices(id);
CREATE TABLE IF NOT EXISTS hardware_pending (
    game TEXT NOT NULL, id TEXT NOT NULL, slot INTEGER NOT NULL, seen INTEGER NOT NULL,
    cpu TEXT NOT NULL, gpu TEXT NOT NULL, ram INTEGER NOT NULL, account TEXT, prior TEXT,
    PRIMARY KEY(game,id,slot));
CREATE TRIGGER IF NOT EXISTS hardware_signout AFTER DELETE ON devices BEGIN
    DELETE FROM hardware_pending WHERE id=OLD.id AND slot=OLD.rowid;
END;
CREATE TABLE IF NOT EXISTS hardware (
    game TEXT NOT NULL, id TEXT NOT NULL, account TEXT NOT NULL, seen INTEGER NOT NULL,
    cpu TEXT NOT NULL, gpu TEXT NOT NULL, ram INTEGER NOT NULL,
    PRIMARY KEY(game,id), UNIQUE(game,account));
CREATE INDEX IF NOT EXISTS hardware_seen ON hardware(seen);
CREATE TABLE IF NOT EXISTS discord_logins (
    state TEXT PRIMARY KEY, poll TEXT NOT NULL, purpose TEXT NOT NULL, id TEXT NOT NULL,
    created INTEGER NOT NULL, status TEXT NOT NULL, discord TEXT NOT NULL DEFAULT '',
    discord_name TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS signin_codes (
    hash TEXT PRIMARY KEY, id TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS used_tickets (
    mac TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS attempts (
    key TEXT NOT NULL, at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS attempt_key ON attempts(key, at);
CREATE TABLE IF NOT EXISTS links (
    game TEXT NOT NULL, account TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL,
    linked INTEGER NOT NULL, PRIMARY KEY(game, account), UNIQUE(id, game));
CREATE INDEX IF NOT EXISTS link_name ON links(name COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS requests (
    sender TEXT NOT NULL, recipient TEXT NOT NULL, created INTEGER NOT NULL,
    PRIMARY KEY(sender, recipient), CHECK(sender <> recipient));
CREATE TABLE IF NOT EXISTS friendships (
    first TEXT NOT NULL, second TEXT NOT NULL, created INTEGER NOT NULL,
    PRIMARY KEY(first, second), CHECK(first < second));
CREATE TABLE IF NOT EXISTS blocks (
    owner TEXT NOT NULL, peer TEXT NOT NULL, PRIMARY KEY(owner, peer));
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY, sender TEXT NOT NULL, recipient TEXT NOT NULL, nonce TEXT NOT NULL,
    text TEXT NOT NULL, created INTEGER NOT NULL, UNIQUE(sender, nonce));
CREATE INDEX IF NOT EXISTS message_pair ON messages(sender, recipient, id);
CREATE TABLE IF NOT EXISTS reads (
    owner TEXT NOT NULL, peer TEXT NOT NULL, last INTEGER NOT NULL, PRIMARY KEY(owner, peer));
CREATE TABLE IF NOT EXISTS status (
    game TEXT NOT NULL, account TEXT NOT NULL, version TEXT NOT NULL, status TEXT NOT NULL,
    mode TEXT NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY(game, account));
CREATE TABLE IF NOT EXISTS launchers (
    id TEXT PRIMARY KEY, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS custom_panels (
    game TEXT NOT NULL, account TEXT NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY(game, account));
CREATE TABLE IF NOT EXISTS team_panels (
    game TEXT NOT NULL, account TEXT NOT NULL, PRIMARY KEY(game, account));
CREATE TABLE IF NOT EXISTS places (
    game TEXT NOT NULL, account TEXT NOT NULL, place TEXT NOT NULL, updated INTEGER NOT NULL,
    PRIMARY KEY(game, account));
CREATE TABLE IF NOT EXISTS challenges (
    id TEXT PRIMARY KEY, sender TEXT NOT NULL, recipient TEXT NOT NULL, game TEXT NOT NULL,
    version TEXT NOT NULL, mode TEXT NOT NULL, state TEXT NOT NULL, created INTEGER NOT NULL,
    updated INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS challenge_recipient ON challenges(recipient, state);
CREATE INDEX IF NOT EXISTS challenge_sender ON challenges(sender, state);
CREATE TABLE IF NOT EXISTS team_slots (
    challenge TEXT NOT NULL, captain TEXT NOT NULL, member TEXT NOT NULL,
    created INTEGER NOT NULL, accepted INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(challenge, captain), UNIQUE(challenge, member)
);
CREATE INDEX IF NOT EXISTS slot_member ON team_slots(member);
CREATE VIEW IF NOT EXISTS challenge_players AS
    SELECT id AS challenge, sender AS player FROM challenges UNION ALL
    SELECT id, recipient FROM challenges UNION ALL
    SELECT challenge, member FROM team_slots;
CREATE TABLE IF NOT EXISTS looking (
    id TEXT PRIMARY KEY, game TEXT NOT NULL, version TEXT NOT NULL, activity TEXT NOT NULL,
    modes TEXT NOT NULL, note TEXT NOT NULL, public INTEGER NOT NULL, created INTEGER NOT NULL,
    renewed INTEGER NOT NULL, seen INTEGER NOT NULL);
"""


def connect(path):
    db = sqlite3.connect(path, timeout=10, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    if "password" not in [r[1] for r in db.execute("PRAGMA table_info(ids)")]:
        db.execute("ALTER TABLE ids ADD COLUMN password TEXT NOT NULL DEFAULT ''")  # IDs from before passwords
    columns = [r[1] for r in db.execute("PRAGMA table_info(ids)")]
    if "discord" not in columns:  # Discord user id (sign in with Discord) and the name shown for it
        db.execute("ALTER TABLE ids ADD COLUMN discord TEXT")
        db.execute("ALTER TABLE ids ADD COLUMN discord_name TEXT NOT NULL DEFAULT ''")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS id_discord ON ids(discord) WHERE discord IS NOT NULL")
    if "games" not in [r[1] for r in db.execute("PRAGMA table_info(launchers)")]:
        # The games installed where the launcher runs, with their versions: {"nhl17": "1.00", "nhl27": ""}.
        db.execute("ALTER TABLE launchers ADD COLUMN games TEXT NOT NULL DEFAULT '{}'")
    if "post" not in [r[1] for r in db.execute("PRAGMA table_info(challenges)")]:
        # 1: an answer to a "looking for a match" post (allowed between players who are not friends).
        db.execute("ALTER TABLE challenges ADD COLUMN post INTEGER NOT NULL DEFAULT 0")
    if "open_chat" not in [r[1] for r in db.execute("PRAGMA table_info(ids)")]:
        # 1 (the default): players who are not friends may message this ID; 0: only friends may.
        db.execute("ALTER TABLE ids ADD COLUMN open_chat INTEGER NOT NULL DEFAULT 1")
    if "open_invites" not in [r[1] for r in db.execute("PRAGMA table_info(ids)")]:
        # 1 (the default): players who are not friends may invite this ID to play; 0: only friends may.
        db.execute("ALTER TABLE ids ADD COLUMN open_invites INTEGER NOT NULL DEFAULT 1")
    if "last_seen" not in [r[1] for r in db.execute("PRAGMA table_info(ids)")]:
        # When this ID was last online (in a game or the launcher); 0: not since this column exists.
        db.execute("ALTER TABLE ids ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0")
    # Every secret is a device row (signout and MAX_DEVICES apply to all); ids.secret is no longer used.
    if db.execute("SELECT 1 FROM ids WHERE secret<>'' LIMIT 1").fetchone():
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT OR IGNORE INTO devices SELECT secret, id, created FROM ids WHERE secret<>''")
        db.execute("UPDATE ids SET secret=''")
        db.execute("COMMIT")
    return db


def _password_key(password):
    """bcrypt reads at most 72 bytes and stops at a zero byte; passwords may be 128 characters of any
    Unicode. So bcrypt gets base64(SHA-256(the NFC-normalised UTF-8 password)): 44 bytes, never zero."""
    normal = unicodedata.normalize("NFC", password).encode("utf-8")
    return base64.b64encode(hashlib.sha256(normal).digest())


def hash_password(password):
    return "bcrypt-sha256$" + bcrypt.hashpw(_password_key(password), bcrypt.gensalt(BCRYPT_COST)).decode("ascii")


def check_password(password, stored):
    kind, _, digest = (stored or "").partition("$")
    if kind != "bcrypt-sha256" or not digest:
        return False
    try:
        return bcrypt.checkpw(_password_key(password), digest.encode("ascii"))
    except (ValueError, TypeError):
        return False


# Spent on unknown names too, so a wrong name takes as long as a wrong password.
_DUMMY_HASH = hash_password("crosscrease-dummy-password")


def _sign(key, kind, stamp, payload):
    return hmac.new(key.encode(), f"{kind}\n{stamp}\n{payload}".encode(), hashlib.sha256).hexdigest()


def sign_envelope(field, who, key, data, now=None, kind=None):
    """Build a signed request (used by tests, tools and as the reference for clients)."""
    stamp = int(time.time()) if now is None else now
    # A fresh nonce per request: the service refuses a signature it has already seen.
    payload = json.dumps({**data, "rid": secrets.token_hex(16)}, separators=(",", ":"))
    kind = kind or (PLAYER_SIGNATURE if field == "id" else SERVER_SIGNATURE)
    return json.dumps({field: who, "time": stamp, "payload": payload, "signature": _sign(key, kind, stamp, payload)})


# --- Argument checks -----------------------------------------------------------------------------

def _text(value):
    if (not isinstance(value, str) or not 1 <= len(value.strip()) <= MAX_TEXT
            or any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value)):
        raise Invalid()
    return value.strip()


def _nonce(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", value):
        raise Invalid()
    return value


def _note(value):
    if value is None:
        return ""
    if (not isinstance(value, str) or len(value.strip()) > MAX_NOTE
            or any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value)):
        raise Invalid()
    return value.strip()


def _version(value):
    if value is None or value == "":
        return ""
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise Invalid()
    return value


def _cursor(value):
    if type(value) is not int or not 0 <= value < 2**63:
        raise Invalid()
    return value


def _where(value):
    """Where the player is in the game, as the game reports it (all fields optional but place)."""
    if not isinstance(value, dict) or not isinstance(value.get("place"), str) or not WHERE_PLACE.fullmatch(value["place"]):
        raise Invalid()
    where = {"place": value["place"]}
    for key in ("label", "home", "away", "period", "clock"):
        if key in value:
            if not isinstance(value[key], str) or not WHERE_TEXT.fullmatch(value[key]):
                raise Invalid()
            where[key] = value[key]
    for key in ("homeScore", "awayScore"):
        if key in value:
            if type(value[key]) is not int or not 0 <= value[key] <= 99:
                raise Invalid()
            where[key] = value[key]
    return where


SHAPES = {
    # peer: open conversation; after: its message cursor; room: the game server's match chat cursor
    # (match and party chat stay on each game server, which answers them itself).
    "state": {"peer", "after", "where", "room", "customInvites"},
    "send": {"peer", "text", "nonce"},
    # open: players who are not friends may message me (true, the default) or only friends may (false).
    "chat_settings": {"open"},
    # open: the same for invites to play (challenges and teammate invites).
    "invite_settings": {"open"},
    "search": {"query"},
    # launcher: the launcher is open (true) or closing (false); offset: the page of everyone;
    # game: only IDs linked to that game (a game's friends panel lists that game's players).
    # games (launcher only): the games installed on this PC and the version each would run.
    "players": {"launcher", "offset", "game", "games"},
    "request": {"peer"},
    "respond": {"peer", "accept"},
    "cancel_request": {"peer"},
    "remove": {"peer"},
    "block": {"peer"},
    "unblock": {"peer"},
    "challenge": {"peer", "mode"},
    "challenge_respond": {"id", "accept"},
    "challenge_cancel": {"id"},
    "challenge_teammate": {"id", "peer"},
    # Looking for a match: start or renew the post, end it, answer someone's post ("I'll play").
    "look": {"game", "activity", "modes", "note", "version", "public"},
    "look_stop": set(),
    "answer": {"peer", "mode"},
    "ticket": {"game", "account"},
    "password": {"old", "new"},
    "signout": set(),
    "make_code": set(),
    "discord_connect": {"poll"},
    "discord_disconnect": set(),
}
NEEDS_PEER = ("send", "request", "respond", "cancel_request", "remove", "block", "unblock", "challenge",
              "challenge_teammate", "answer")


RID = re.compile(r"[0-9a-f]{16,64}")


class ReplayGuard:
    """Signatures already accepted, kept while their time stamp is still inside the clock window.

    A signed request copied off the wire is refused the second time. Clients put a random "rid" in
    every payload, so two genuine requests are never alike. Kept in memory: after a restart the
    window (at most 2 x CLOCK_SKEW) starts empty, which only matters for the minute after a restart.
    """

    LIMIT = 200_000

    def __init__(self, skew):
        self.skew = skew
        self.lock = threading.Lock()
        self.seen = {}
        self.pruned = 0

    def first(self, signature, stamp, now):
        with self.lock:
            if len(self.seen) >= self.LIMIT or now - self.pruned >= 30:
                self.seen = {k: v for k, v in self.seen.items() if v >= now}
                self.pruned = now
            if signature in self.seen:
                return False
            self.seen[signature] = stamp + self.skew + 1
            return True


class Service:
    def __init__(self, db_path, server_keys, ticket_key, discord=None):
        self.db_path = db_path
        self.replays = ReplayGuard(CLOCK_SKEW)
        self.server_keys = dict(server_keys)
        self.ticket_key = ticket_key
        self.discord = discord  # discord.Discord, or None: Sign in with Discord is off

    # --- requests ----------------------------------------------------------------------------

    def handle(self, raw, now=None, address=None):
        """(HTTP status, JSON value) for one POST body. address: the caller's IP (sign-in limits)."""
        now = int(time.time()) if now is None else now
        try:
            if len(raw) > MAX_BODY:
                raise Invalid()
            envelope = json.loads(raw)
            if not isinstance(envelope, dict):
                raise Invalid()
            # Password hashing (about 0.25 s) never runs inside the database write lock.
            prepared = None
            if envelope.get("op") == "register" and set(envelope) in ({"op", "name", "password"}, {"op", "name"}):
                prepared = self._prepare_register(envelope["name"], envelope.get("password"), now)
            elif envelope.get("op") == "signin_code" and set(envelope) == {"op", "code"}:
                prepared = self._prepare_code(envelope["code"], now, address)
            elif envelope.get("op") == "discord_start" and set(envelope) == {"op", "poll"}:
                prepared = None
            elif envelope.get("op") == "discord_poll" and set(envelope) in ({"op", "state", "poll"}, {"op", "state", "poll", "name"}):
                prepared = None
            elif envelope.get("op") == "signin" and set(envelope) == {"op", "name", "password"}:
                prepared = self._prepare_signin(envelope["name"], envelope["password"], now, address)
            elif "server" not in envelope:
                prepared = self._prepare_password(envelope, now)
            return 200, self._transaction(lambda db: self._apply(db, envelope, prepared, now), now)
        except Refused as refused:
            return refused.status, {"error": refused.message, **refused.extra}
        except sqlite3.OperationalError:
            return 503, {"error": "CrossCreaseNet is busy; try again."}
        except (Invalid, ValueError, TypeError, KeyError, UnicodeError):
            return 400, {"error": "Invalid request."}

    def _transaction(self, work, now):
        db = connect(self.db_path)
        try:
            db.execute("BEGIN IMMEDIATE")
            try:
                self._expire(db, now)
                result = work(db)
                db.execute("COMMIT")
                return result
            except Refused as refused:
                db.execute("COMMIT" if refused.keep else "ROLLBACK")
                raise
            except BaseException:
                db.execute("ROLLBACK")
                raise
        finally:
            db.close()

    def _read(self, work):
        """A read without a transaction (no write lock), for the checks before hashing."""
        db = connect(self.db_path)
        try:
            return work(db)
        finally:
            db.close()

    def _apply(self, db, envelope, prepared, now):
        op = envelope.get("op") if "server" not in envelope and "id" not in envelope else None
        if op == "register":
            return self.register(db, *prepared, now)
        if op == "signin":
            return self.signin(db, *prepared, now)
        if op == "signin_code":
            return self.signin_with_code(db, prepared, now)
        if op == "discord_start":
            return self.discord_start(db, envelope["poll"], "signin", "", now)
        if op == "discord_poll":
            return self.discord_poll(db, envelope, now)
        if "server" in envelope:
            game, data = self._server_request(envelope, now)
            return self.server_op(db, game, data, now)
        identity, secret, data = self._player_request(db, envelope, now)
        if data["op"] == "password":
            return self.apply_password(db, identity, secret, prepared, now)
        if data["op"] == "signout":
            db.execute("DELETE FROM devices WHERE id=? AND secret=?", (identity, secret))
            return {"ok": True}
        if data["op"] == "discord_connect":
            if set(data) != {"op", "poll"}:
                raise Invalid()
            return self.discord_start(db, data["poll"], "connect", identity, now)
        if data["op"] == "discord_disconnect":
            if set(data) != {"op"}:
                raise Invalid()
            db.execute("UPDATE ids SET discord=NULL, discord_name='' WHERE id=?", (identity,))
            return {"ok": True}
        if data["op"] == "make_code":
            if set(data) != {"op"}:
                raise Invalid()
            return self.make_signin_code(db, identity, now)
        if data["op"] in ("hardware", "ticket"):
            slot = db.execute("SELECT rowid FROM devices WHERE id=? AND secret=?", (identity, secret)).fetchone()[0]
            if data["op"] == "hardware":
                return self._hardware(db, identity, slot, data, now)
            result = self.player_op(db, identity, data, now)
            db.execute("UPDATE hardware_pending SET account=? WHERE game=? AND id=? AND slot=?",
                       (self._account(data["account"]), data["game"], identity, slot))
            return result
        return self.player_op(db, identity, data, now)

    @staticmethod
    def _hardware(db, identity, device, data, now):
        """A voluntary launcher report, awaiting a game login from this same ID session."""
        if data == {"op": "hardware", "clear": True}:
            db.execute("DELETE FROM hardware_pending WHERE id=?", (identity,))
            db.execute("DELETE FROM hardware WHERE id=?", (identity,))
            return {"ok": True}
        if set(data) != {"op", "game", "cpu", "gpu", "ramMiB"} or data["game"] not in GAMES:
            raise Invalid()
        cpu, gpu, ram = data["cpu"], data["gpu"], data["ramMiB"]
        if type(ram) is not int or (ram != 0 and not 256 <= ram <= 16777216):
            raise Invalid()
        for model in (cpu, gpu):
            if not isinstance(model, str) or not re.fullmatch(r"[A-Za-z0-9 .()+,_@™®-]{0,112}", model):
                raise Invalid()
        cpu, gpu = " ".join(cpu.split()), " ".join(gpu.split())
        if not (cpu or gpu or ram):
            raise Invalid()
        # Existing links need no new ticket. Only consider an account that was
        # offline at launch, then wait for the game's signed presence report.
        prior = db.execute("SELECT l.account,s.updated FROM links l LEFT JOIN status s "
                           "ON s.game=l.game AND s.account=l.account AND s.updated>=? "
                           "WHERE l.id=? AND l.game=?",
                           (now - STATUS_TTL, identity, data["game"])).fetchone()
        if prior and prior[1] is not None:
            db.execute("DELETE FROM hardware_pending WHERE game=? AND id=? AND slot=?",
                       (data["game"], identity, device))
            return {"ok": True}
        db.execute("INSERT OR REPLACE INTO hardware_pending (game,id,slot,seen,cpu,gpu,ram,prior) "
                   "VALUES (?,?,?,?,?,?,?,?)", (data["game"], identity, device, now, cpu, gpu, ram,
                                                 prior[0] if prior else None))
        return {"ok": True}

    def _check(self, envelope, field, key, kind, now, record=True):
        if set(envelope) != {field, "time", "payload", "signature"}:
            raise Invalid()
        stamp, payload, signature = envelope["time"], envelope["payload"], envelope["signature"]
        if (type(stamp) is not int or not isinstance(payload, str)
                or not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature)):
            raise Invalid()
        if abs(now - stamp) > CLOCK_SKEW:
            # Not a sign-out: the caller's clock is off (clients must keep their ID file).
            raise Refused(401, "Your PC's clock is wrong. Set the date and time automatically and try again.",
                          extra={"clock": now})
        if key is None or not hmac.compare_digest(_sign(key, kind, stamp, payload), signature):
            raise Refused(401, "Sign in to CrossCreaseNet again.", extra={"signedOut": True})
        data = json.loads(payload)
        if not isinstance(data, dict) or not isinstance(data.get("op"), str):
            raise Invalid()
        rid = data.pop("rid", None)  # request id; chat "send" has its own message "nonce"
        if rid is not None and (not isinstance(rid, str) or not RID.fullmatch(rid)):
            raise Invalid()
        if record and not self.replays.first(signature, stamp, now):
            raise Refused(409, "This request was already received.", extra={"repeat": True})
        return data

    def _server_request(self, envelope, now):
        game = envelope.get("server")
        if game not in GAMES:
            raise Invalid()
        return game, self._check(envelope, "server", self.server_keys.get(game), SERVER_SIGNATURE, now)

    def _player_request(self, db, envelope, now, record=True):
        """(ID, the device secret that signed, payload)."""
        identity = envelope.get("id")
        if not isinstance(identity, str) or not ID.fullmatch(identity):
            raise Invalid()
        keys = [r[0] for r in db.execute("SELECT secret FROM devices WHERE id=?", (identity,))]
        for key in keys[:-1]:
            try:
                return identity, key, self._check(envelope, "id", key, PLAYER_SIGNATURE, now, record)
            except Refused as refused:
                if "clock" in refused.extra or "repeat" in refused.extra:
                    raise
        key = keys[-1] if keys else None
        return identity, key, self._check(envelope, "id", key, PLAYER_SIGNATURE, now, record)

    # --- registration ------------------------------------------------------------------------

    @staticmethod
    def _password(value):
        if not isinstance(value, str) or not PASSWORD_MIN <= len(value) <= PASSWORD_MAX:
            raise Refused(400, f"A password has {PASSWORD_MIN} to {PASSWORD_MAX} characters.")
        if any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise Refused(400, "A password cannot contain control characters.")
        return value

    @staticmethod
    def _attempts(db, key, window, now):
        return db.execute("SELECT COUNT(*) FROM attempts WHERE key=? AND at>=?", (key, now - window)).fetchone()[0]

    def _failed(self, keys, now):
        """Records wrong passwords in their own short transaction."""
        def record(db):
            db.executemany("INSERT INTO attempts VALUES (?, ?)", [(key, now) for key in keys])
        self._transaction(record, now)

    def _new_device(self, db, identity, now):
        """A secret for one PC; beyond MAX_DEVICES the oldest PC is signed out."""
        secret = secrets.token_hex(32)
        db.execute("INSERT INTO devices VALUES (?, ?, ?)", (secret, identity, now))
        db.execute("DELETE FROM devices WHERE id=? AND secret NOT IN (SELECT secret FROM devices WHERE id=? "
                   "ORDER BY created DESC, rowid DESC LIMIT ?)", (identity, identity, MAX_DEVICES))
        return secret

    def _prepare_register(self, name, password, now):
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise Refused(400, "A CrossCrease name has 3 to 16 letters, numbers, - or _, starting with a letter.")
        # No password: a one-click join. The ID then lives on this PC's secret; other PCs sign in
        # with a code made on a signed-in PC, and a password can be added at any time.
        if password is not None and password != "":
            password = self._password(password)
        if self._read(lambda db: db.execute("SELECT 1 FROM ids WHERE name=?", (name,)).fetchone()):
            raise Refused(409, "That CrossCrease name is taken.")
        return name, hash_password(password) if password else ""

    def register(self, db, name, password_hash, now):
        """A new CrossCrease ID; returns its id and this PC's secret."""
        if db.execute("SELECT 1 FROM ids WHERE name=?", (name,)).fetchone():
            raise Refused(409, "That CrossCrease name is taken.")
        identity = uuid.uuid4().hex
        db.execute("INSERT INTO ids (id, name, secret, created, password) VALUES (?, ?, '', ?, ?)",
                   (identity, name, now, password_hash))
        return {"id": identity, "secret": self._new_device(db, identity, now), "name": name}

    def _prepare_signin(self, name, password, now, address):
        """The ID for a name and password, or Refused. Wrong passwords are limited per name and
        address (so nobody can lock a player out from elsewhere) and, more loosely, per name."""
        if not isinstance(name, str) or not isinstance(password, str) or len(name) > 40 or len(password) > PASSWORD_MAX:
            raise Invalid()
        name_key = "signin:" + name.lower()
        keys = [name_key, f"{name_key}:{address or '-'}"]

        def look(db):
            counts = (self._attempts(db, keys[0], SIGNIN_WINDOW, now), self._attempts(db, keys[1], SIGNIN_WINDOW, now))
            row = db.execute("SELECT id, name, password FROM ids WHERE name=?", (name,)).fetchone() if NAME.fullmatch(name) else None
            return counts, row
        (for_name, for_address), row = self._read(look)
        if for_address >= SIGNIN_FAILURES or for_name >= SIGNIN_FAILURES_NAME:
            raise Refused(429, "Too many wrong passwords for this name. Wait 15 minutes and try again.")
        stored = row["password"] if row and row["password"] else _DUMMY_HASH
        if not check_password(password, stored) or not row or not row["password"]:
            self._failed(keys, now)
            raise Refused(401, "Wrong CrossCrease name or password.")
        return row["id"], row["name"]

    def signin(self, db, identity, name, now):
        """Signs a PC in: a new device secret for the ID."""
        return {"id": identity, "secret": self._new_device(db, identity, now), "name": name}

    def _prepare_password(self, envelope, now):
        """For a password change: checks the current password and hashes the new one before the
        write lock. None for every other player request."""
        try:
            data = json.loads(envelope.get("payload", ""))
        except (TypeError, ValueError):
            return None
        if not isinstance(data, dict) or data.get("op") != "password":
            return None
        if set(data) - {"rid"} != {"op", "old", "new"}:
            raise Invalid()
        identity, _, _ = self._read(lambda db: self._player_request(db, envelope, now, record=False))  # signed by this ID
        key = "password:" + identity
        stored = self._read(lambda db: (self._attempts(db, key, SIGNIN_WINDOW, now),
                                         db.execute("SELECT password FROM ids WHERE id=?", (identity,)).fetchone()))
        if stored[0] >= SIGNIN_FAILURES:
            raise Refused(429, "Too many wrong passwords. Wait 15 minutes and try again.")
        if stored[1] is not None and stored[1]["password"] == "":
            # Adding a first password to a one-click ID: this PC's signature is the proof.
            if data["old"] != "":
                raise Invalid()
            return identity, hash_password(self._password(data["new"])), True
        if not isinstance(data["old"], str) or not stored[1] or not check_password(data["old"], stored[1]["password"]):
            self._failed([key], now)
            raise Refused(401, "The current password is wrong.")
        return identity, hash_password(self._password(data["new"])), False

    @staticmethod
    def _code_hash(code):
        return hashlib.sha256(("crosscrease-id-signin-code\n" + code).encode()).hexdigest()

    @staticmethod
    def _normal_code(code):
        if not isinstance(code, str) or len(code) > 40:
            raise Invalid()
        return "".join(c for c in code.upper() if c.isalnum())

    def make_signin_code(self, db, me, now):
        """A one-time code to sign another PC in to this ID (10 minutes); replaces an older code."""
        code = "".join(secrets.choice(SIGNIN_CODE_ALPHABET) for _ in range(SIGNIN_CODE_LENGTH))
        db.execute("DELETE FROM signin_codes WHERE id=?", (me,))
        db.execute("INSERT INTO signin_codes VALUES (?, ?, ?)", (self._code_hash(code), me, now + SIGNIN_CODE_TTL))
        return {"code": code[:4] + "-" + code[4:], "expires": now + SIGNIN_CODE_TTL}

    def _prepare_code(self, code, now, address):
        """Wrong codes are limited per address (on top of the sign-in limit per address)."""
        key = f"code:{address or '-'}"
        if self._read(lambda db: self._attempts(db, key, SIGNIN_WINDOW, now)) >= CODE_FAILURES:
            raise Refused(429, "Too many wrong codes. Wait 15 minutes and try again.")
        normal = self._normal_code(code)
        row = self._read(lambda db: db.execute("SELECT id FROM signin_codes WHERE hash=? AND expires>=?",
                                               (self._code_hash(normal), now)).fetchone())
        if len(normal) != SIGNIN_CODE_LENGTH or row is None:
            self._failed([key], now)
            raise Refused(401, "That code is wrong or too old. Make a new one on a PC that is signed in.")
        return normal

    def signin_with_code(self, db, code, now):
        row = db.execute("SELECT id FROM signin_codes WHERE hash=? AND expires>=?",
                         (self._code_hash(code), now)).fetchone()
        db.execute("DELETE FROM signin_codes WHERE hash=?", (self._code_hash(code),))
        if row is None:  # used by someone else a moment ago
            raise Refused(401, "That code is wrong or too old. Make a new one on a PC that is signed in.")
        identity = row["id"]
        return {"id": identity, "secret": self._new_device(db, identity, now), "name": self._name(db, identity)}

    # --- Sign in with Discord ----------------------------------------------------------------
    #
    # The game or launcher makes a random poll secret and sends its SHA-256 (discord_start, or the
    # signed discord_connect for an ID that is signed in). It opens the returned Discord address in
    # the browser; Discord sends the browser back to /v1/discord/callback, where this service learns
    # the Discord user. Meanwhile the game asks discord_poll with the state and the secret itself,
    # so only the PC that started it can collect the result.

    def discord_start(self, db, poll, purpose, identity, now):
        if self.discord is None:
            raise Refused(503, "Sign in with Discord is not available right now.")
        if not isinstance(poll, str) or not re.fullmatch(r"[0-9a-f]{64}", poll):
            raise Invalid()
        state = secrets.token_urlsafe(24)
        db.execute("INSERT INTO discord_logins (state, poll, purpose, id, created, status) VALUES (?, ?, ?, ?, ?, 'pending')",
                   (state, poll, purpose, identity, now))
        return {"state": state, "url": self.discord.authorize_url(state), "expires": now + DISCORD_TTL}

    def discord_callback(self, state, code, error, now=None):
        """The browser's return from Discord. (ok, text for the page)."""
        now = int(time.time()) if now is None else now
        if not isinstance(state, str) or len(state) > 64:
            return False, "This sign-in link is not valid. Start again in the game or the launcher."
        row = self._read(lambda db: db.execute("SELECT status FROM discord_logins WHERE state=? AND created>=?",
                                               (state, now - DISCORD_TTL)).fetchone())
        if row is None or row["status"] != "pending":
            return False, "This sign-in has ended. Start again in the game or the launcher."
        result = ("denied", "", "")
        if not error and isinstance(code, str) and 0 < len(code) <= 200 and self.discord is not None:
            try:
                user_id, name = self.discord.user(code)  # network: outside the write lock
                result = ("ok", user_id, name)
            except DiscordError:
                result = ("failed", "", "")
        self._transaction(lambda db: db.execute(
            "UPDATE discord_logins SET status=?, discord=?, discord_name=? WHERE state=? AND status='pending'",
            (*result, state)), now)
        if result[0] == "ok":
            return True, "Done. Go back to the game or the launcher."
        if result[0] == "denied":
            return False, "Discord sign-in was cancelled. You can close this page."
        return False, "Discord could not be reached. Try again in a moment."

    @staticmethod
    def _suggest_name(db, discord_name):
        base = re.sub(r"[^A-Za-z0-9_-]", "", discord_name or "")
        base = re.sub(r"^[^A-Za-z]+", "", base)[:16]
        if len(base) < 3:
            base = "Player"
        name = base
        for number in range(2, 1000):
            if not db.execute("SELECT 1 FROM ids WHERE name=?", (name,)).fetchone():
                return name
            name = base[:16 - len(str(number))] + str(number)
        return ""

    def discord_poll(self, db, envelope, now):
        state, secret = envelope.get("state"), envelope.get("poll")
        if not isinstance(state, str) or not isinstance(secret, str) or len(secret) > 128:
            raise Invalid()
        row = db.execute("SELECT * FROM discord_logins WHERE state=? AND created>=?",
                         (state, now - DISCORD_TTL)).fetchone()
        if row is None or not hmac.compare_digest(hashlib.sha256(secret.encode()).hexdigest(), row["poll"]):
            raise Refused(404, "This Discord sign-in has ended. Start again.")
        if row["status"] == "pending":
            return {"pending": True}
        if row["status"] != "ok":
            db.execute("DELETE FROM discord_logins WHERE state=?", (state,))
            raise Refused(401, "Discord sign-in was cancelled." if row["status"] == "denied"
                          else "Discord could not be reached. Try again in a moment.", keep=True)
        owner = db.execute("SELECT id, name FROM ids WHERE discord=?", (row["discord"],)).fetchone()
        if row["purpose"] == "connect":
            db.execute("DELETE FROM discord_logins WHERE state=?", (state,))
            if owner is not None and owner["id"] != row["id"]:
                raise Refused(409, "That Discord account already signs in to the CrossCrease ID " + owner["name"] + ".",
                              keep=True)
            db.execute("UPDATE ids SET discord=?, discord_name=? WHERE id=?", (row["discord"], row["discord_name"], row["id"]))
            return {"connected": row["discord_name"]}
        if owner is not None:  # a returning player
            db.execute("DELETE FROM discord_logins WHERE state=?", (state,))
            return {"id": owner["id"], "secret": self._new_device(db, owner["id"], now), "name": owner["name"]}
        # A new player: the game asks for the CrossCrease name (the Discord name is suggested).
        name = envelope.get("name")
        if name is None:
            return {"needName": True, "discordName": row["discord_name"],
                    "suggested": self._suggest_name(db, row["discord_name"])}
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise Refused(400, "A CrossCrease name has 3 to 16 letters, numbers, - or _, starting with a letter.")
        if db.execute("SELECT 1 FROM ids WHERE name=?", (name,)).fetchone():
            raise Refused(409, "That CrossCrease name is taken.")
        identity = uuid.uuid4().hex
        db.execute("INSERT INTO ids (id, name, secret, created, password, discord, discord_name) VALUES (?, ?, '', ?, '', ?, ?)",
                   (identity, name, now, row["discord"], row["discord_name"]))
        db.execute("DELETE FROM discord_logins WHERE state=?", (state,))
        return {"id": identity, "secret": self._new_device(db, identity, now), "name": name}

    # --- player operations (the friends panel's protocol) ------------------------------------

    def player_op(self, db, me, data, now, game=None, account=None):
        op = data["op"]
        if op not in SHAPES or set(data) - SHAPES[op] - {"op"}:
            raise Invalid()
        args = {}
        if "peer" in data:
            args["peer"] = self._peer_id(db, me, data["peer"])
        elif op in NEEDS_PEER:
            raise Invalid()
        if op == "send":
            args["text"], args["nonce"] = _text(data.get("text")), _nonce(data.get("nonce"))
        if op in ("chat_settings", "invite_settings"):
            if type(data.get("open")) is not bool:
                raise Invalid()
            args["open"] = data["open"]
        if op in ("respond", "challenge_respond"):
            if type(data.get("accept")) is not bool:
                raise Invalid()
            args["accept"] = data["accept"]
        if op in ("challenge_respond", "challenge_cancel", "challenge_teammate"):
            if not isinstance(data.get("id"), str) or not CHALLENGE_ID.fullmatch(data["id"]):
                raise Invalid()
            args["id"] = data["id"]
        if op == "challenge":
            if not isinstance(data.get("mode"), str):
                raise Invalid()
            args["mode"] = data["mode"]
        if op == "search":
            query = data.get("query")
            if not isinstance(query, str) or not 1 <= len(query.strip()) <= 32:
                raise Invalid()
            args["query"] = query.strip()
        if op == "players":
            launcher = data.get("launcher")
            if launcher is not None and (type(launcher) is not bool or game is not None):
                raise Invalid()  # only the launcher itself says it is open, never a game server
            offset = data.get("offset", 0)
            if type(offset) is not int or not 0 <= offset <= 1_000_000:
                raise Invalid()
            only = data.get("game")
            if only is not None and only not in GAMES:
                raise Invalid()
            args["launcher"], args["offset"], args["only"] = launcher, offset, only
            games = data.get("games")
            if games is not None:
                if launcher is not True or not isinstance(games, dict) or len(games) > 64:
                    raise Invalid()
                # Games this service does not know (yet) are left out, so a newer launcher still works.
                games = {key: _version(value) for key, value in games.items() if key in GAMES}
            args["games"] = games
        if op == "state":
            args["after"] = _cursor(data.get("after", 0))
            if game == "nhl17" and account is not None:
                if data.get("customInvites") is True:
                    db.execute("INSERT OR REPLACE INTO custom_panels VALUES (?, ?, ?)", (game, account, now))
                else:
                    db.execute("DELETE FROM custom_panels WHERE game=? AND account=?", (game, account))
            if "where" in data and game is not None:
                self._store_where(db, game, account, _where(data["where"]), now)
        if op == "ticket":
            if game is not None or data.get("game") not in GAMES:
                raise Invalid()  # tickets come from the player's PC only, never through a game server
            args["game"], args["account"] = data["game"], self._account(data.get("account"))
        if op in ("password", "signout", "make_code", "discord_connect", "discord_disconnect"):
            raise Invalid()  # only straight from the player's PC (handled before player_op), never through a game server
        if op == "challenge":
            args["game"] = game
        if op == "look":
            look_game = data.get("game", game)
            if look_game not in GAMES or (game is not None and look_game != game):
                raise Invalid()  # a game's panel looks only for its own game
            activity = data.get("activity", "versus")
            modes = data.get("modes", [])
            public = data.get("public", True)
            if (activity not in ACTIVITIES.get(look_game, ()) or not isinstance(modes, list) or type(public) is not bool
                    or len(modes) > len(MODES[look_game]) or any(m not in MODES[look_game] for m in modes)):
                raise Invalid()
            args.update(game=look_game, activity=activity, modes=sorted(set(modes)), note=_note(data.get("note")),
                        version=_version(data.get("version")), public=public, via=game)
        if op == "answer":
            mode = data.get("mode")
            if mode is not None and not isinstance(mode, str):
                raise Invalid()
            args["mode"], args["via"] = mode, game
        return getattr(self, "op_" + op)(db, me, args, now)

    def _peer_id(self, db, me, value):
        """Peers are CrossCrease IDs (as the panel gets them from state and search)."""
        if not isinstance(value, str) or not ID.fullmatch(value) or value == me:
            raise Invalid()
        if not db.execute("SELECT 1 FROM ids WHERE id=?", (value,)).fetchone():
            raise Refused(404, "This player is gone.")
        return value

    @staticmethod
    def _blocked(db, one, two):
        return bool(db.execute("SELECT 1 FROM blocks WHERE (owner=? AND peer=?) OR (owner=? AND peer=?)",
                               (one, two, two, one)).fetchone())

    @staticmethod
    def _pair(one, two):
        return tuple(sorted((one, two)))

    def _friends(self, db, one, two):
        return not self._blocked(db, one, two) and bool(db.execute(
            "SELECT 1 FROM friendships WHERE first=? AND second=?", self._pair(one, two)).fetchone())

    def _can_message(self, db, me, peer):
        """Friends may always message each other; anyone else (not blocked) may message a player who
        allows messages from non-friends, or who has written to them in the last CHAT_TTL (a reply)."""
        if self._blocked(db, me, peer):
            return False
        if self._friends(db, me, peer):
            return True
        if db.execute("SELECT open_chat FROM ids WHERE id=?", (peer,)).fetchone()["open_chat"]:
            return True
        return bool(db.execute("SELECT 1 FROM messages WHERE sender=? AND recipient=? LIMIT 1", (peer, me)).fetchone())

    @staticmethod
    def _open_invites(db, identity):
        """Whether players who are not friends may invite this ID to play (the default)."""
        row = db.execute("SELECT open_invites FROM ids WHERE id=?", (identity,)).fetchone()
        return bool(row and row["open_invites"])

    def _check_invite(self, db, me, peer, now):
        """Refuses an invite to play the other player does not take, and limits invites to strangers."""
        if self._friends(db, me, peer):
            return
        name = self._name(db, peer)
        if self._blocked(db, me, peer):
            raise Refused(403, f"You cannot invite {name}.")
        if not self._open_invites(db, peer):
            raise Refused(403, f"{name} only takes invites from friends.")
        if db.execute("SELECT 1 FROM challenges WHERE sender=? AND recipient=? AND state='declined' AND updated>?",
                      (me, peer, now - DECLINED_WAIT)).fetchone():
            raise Refused(429, f"{name} declined. Please wait a while before inviting them again.")
        invited = {r[0] for r in db.execute(
            "SELECT recipient FROM challenges WHERE sender=? AND post=0 AND created>? UNION "
            "SELECT member FROM team_slots WHERE captain=? AND created>?", (me, now - 3600, me, now - 3600))}
        if peer not in invited and len(invited - set(self._friend_ids(db, me))) >= NEW_INVITES_PER_HOUR:
            raise Refused(429, "You have invited many players. Please wait a while.")

    def _contact(self, db, me, peer, reads, now):
        last = db.execute("SELECT id, sender, text, created FROM messages WHERE (sender=? AND recipient=?) OR "
                          "(sender=? AND recipient=?) ORDER BY id DESC LIMIT 1", (me, peer, peer, me)).fetchone()
        unread = db.execute("SELECT COUNT(*) FROM messages WHERE sender=? AND recipient=? AND id>?",
                            (peer, me, reads.get(peer, 0))).fetchone()[0]
        contact = {"id": peer, "name": self._name(db, peer), "unread": unread, "links": self._links(db, peer),
                   **self._presence(db, peer, now)}
        if last:
            contact["last"] = {"id": last["id"], "mine": last["sender"] == me, "text": last["text"],
                               "time": last["created"]}
        return contact

    @staticmethod
    def _friend_ids(db, me):
        return [r[0] for r in db.execute(
            "SELECT CASE WHEN first=? THEN second ELSE first END FROM friendships WHERE first=? OR second=? "
            "ORDER BY created LIMIT ?", (me, me, me, MAX_FRIENDS))]

    @staticmethod
    def _name(db, identity):
        row = db.execute("SELECT name FROM ids WHERE id=?", (identity,)).fetchone()
        return row["name"] if row else "?"

    @staticmethod
    def _links(db, identity):
        """The names an ID uses in each game ({"game", "name"}), for opening their stats."""
        return [{"game": r["game"], "name": r["name"]}
                for r in db.execute("SELECT game, name FROM links WHERE id=? ORDER BY game", (identity,))]

    def _store_where(self, db, game, account, where, now):
        db.execute("INSERT OR REPLACE INTO places VALUES (?, ?, ?, ?)", (game, account, json.dumps(where), now))

    @staticmethod
    def _last_seen(db, identity):
        """{"lastSeen": unix seconds} of an offline player, or {} when they were not online since it is kept."""
        row = db.execute("SELECT last_seen FROM ids WHERE id=?", (identity,)).fetchone()
        return {"lastSeen": row["last_seen"]} if row and row["last_seen"] else {}

    def _presence(self, db, identity, now):
        """What the ID is doing now: the most recently reported game wins (a player runs one game)."""
        row = db.execute(
            "SELECT s.game, s.version, s.status, s.mode, l.name, l.account FROM links l JOIN status s "
            "ON s.game=l.game AND s.account=l.account WHERE l.id=? AND s.updated>=? ORDER BY s.updated DESC LIMIT 1",
            (identity, now - STATUS_TTL)).fetchone()
        if row is None:
            # Not in a game: the launcher may be open.
            if db.execute("SELECT 1 FROM launchers WHERE id=? AND updated>=?", (identity, now - LAUNCHER_TTL)).fetchone():
                return {"status": "launcher"}
            return {"status": "offline", **self._last_seen(db, identity)}
        presence = {"status": row["status"], "game": row["game"], "gameName": row["name"]}
        if row["game"] == "nhl17" and row["version"] in TEAM_INVITE_VERSIONS and db.execute(
                "SELECT 1 FROM custom_panels WHERE game=? AND account=? AND updated>=?",
                (row["game"], row["account"], now - STATUS_TTL)).fetchone():
            presence["customInvites"] = True
        if row["game"] in DIRECT_TEAM_MODES and db.execute(
                "SELECT 1 FROM team_panels WHERE game=? AND account=?", (row["game"], row["account"])).fetchone():
            presence["teamInvites"] = True
        if row["version"]:
            presence["version"] = row["version"]
        if row["mode"] and (row["status"] == "searching" or (
                row["status"] == "match" and row["mode"] in DIRECT_TEAM_MODES.get(row["game"], ()))):
            presence["mode"] = row["mode"]
        place = db.execute("SELECT place FROM places WHERE game=? AND account=? AND updated>=?",
                           (row["game"], row["account"], now - STATUS_TTL)).fetchone()
        if place is not None:
            presence["where"] = json.loads(place["place"])
        return presence

    def op_state(self, db, me, args, now):
        reads = {r["peer"]: r["last"] for r in db.execute("SELECT peer, last FROM reads WHERE owner=?", (me,))}
        peer = args.get("peer")
        if peer is not None and self._blocked(db, me, peer):
            peer = None  # a chat may be open with any player who is not blocked (either way)
        friend_ids = self._friend_ids(db, me)
        contacts = [self._contact(db, me, friend, reads, now) for friend in friend_ids
                    if not self._blocked(db, me, friend)]
        # Chats with players who are not friends (messages kept CHAT_TTL), newest first.
        known = set(friend_ids)
        sent = {r[0] for r in db.execute("SELECT recipient FROM requests WHERE sender=?", (me,))}
        received = {r[0] for r in db.execute("SELECT sender FROM requests WHERE recipient=?", (me,))}
        others = []
        for r in db.execute("SELECT CASE WHEN sender=? THEN recipient ELSE sender END AS other, MAX(id) AS newest "
                            "FROM messages WHERE sender=? OR recipient=? GROUP BY other ORDER BY newest DESC",
                            (me, me, me)):
            if r["other"] in known or self._blocked(db, me, r["other"]):
                continue
            other = self._contact(db, me, r["other"], reads, now)
            other["relation"] = "sent" if r["other"] in sent else "received" if r["other"] in received else "none"
            other["canInvite"] = self._open_invites(db, r["other"])
            others.append(other)
            if len(others) >= MAX_OTHER_CHATS:
                break
        incoming = [{"id": r["sender"], "name": self._name(db, r["sender"]), "links": self._links(db, r["sender"]),
                     **self._presence(db, r["sender"], now)} for r in
                    db.execute("SELECT sender FROM requests WHERE recipient=? ORDER BY created DESC LIMIT 50", (me,))
                    if not self._blocked(db, me, r["sender"])]
        outgoing = [{"id": r["recipient"], "name": self._name(db, r["recipient"]), "links": self._links(db, r["recipient"]),
                     **self._presence(db, r["recipient"], now)} for r in
                    db.execute("SELECT recipient FROM requests WHERE sender=? ORDER BY created DESC LIMIT 50", (me,))]
        challenges = []
        # Open challenges always; finished ones for 30 seconds, so the panel can say how they ended.
        for r in db.execute("SELECT * FROM challenges WHERE id IN (SELECT challenge FROM challenge_players WHERE player=?) AND "
                            "(state IN ('pending','accepted') OR updated>?) ORDER BY created DESC LIMIT 5",
                            (me, now - 30)):
            other = r["recipient"] if r["sender"] == me else r["sender"]
            slots = self._slots(db, r)
            slot = next((s for s in slots if s["member"] == me), None)
            if slot:
                other = slot["captain"]
            challenge = {"id": r["id"], "peer": other, "name": self._name(db, other), "incoming": r["sender"] != me,
                         "game": r["game"], "mode": r["mode"], "state": r["state"]}
            challenge["peerFriend"] = other in known
            if r["post"]:
                challenge["post"] = True  # an answer to a "looking for a match" post
            if r["state"] in OPEN_CHALLENGE:
                ttl = CHALLENGE_PENDING_TTL if r["state"] == "pending" else CHALLENGE_ACCEPTED_TTL
                start = r["created"] if r["state"] == "pending" else r["updated"]
                challenge["expires"] = max(0, start + ttl - now)
                presence = self._presence(db, other, now)
                challenge["peerStatus"] = presence["status"]
                if "mode" in presence:
                    challenge["peerMode"] = presence["mode"]
            if slot:
                challenge["teammate"] = True
            if r["mode"] in FOUR_PLAYER_MODES and r["state"] == "accepted":
                if slot and not slot["accepted"]:
                    challenge.update(state="pending", expires=max(0, slot["created"] + CHALLENGE_PENDING_TTL - now))
                else:
                    challenge["readyCount"] = 2 + sum(s["accepted"] for s in slots)
                    challenge["canInvite"] = not slot and not any(s["captain"] == me for s in slots)
            challenges.append(challenge)
        messages, cursor = [], args["after"]
        if peer is not None:
            rows = db.execute("SELECT * FROM messages WHERE ((sender=? AND recipient=?) OR (sender=? AND recipient=?)) "
                              "AND id>? ORDER BY id DESC LIMIT 50", (me, peer, peer, me, args["after"])).fetchall()
            messages = [{"id": r["id"], "mine": r["sender"] == me, "text": r["text"], "time": r["created"]}
                        for r in reversed(rows)]
            newest = db.execute("SELECT MAX(id) FROM messages WHERE sender=? AND recipient=?", (peer, me)).fetchone()[0]
            if newest:
                db.execute("INSERT INTO reads VALUES (?, ?, ?) ON CONFLICT(owner, peer) DO UPDATE SET last=excluded.last",
                           (me, peer, newest))
                for contact in contacts + others:
                    if contact["id"] == peer:
                        contact["unread"] = 0
            cursor = max([args["after"]] + [m["id"] for m in messages])
        links = [{"game": r["game"], "name": r["name"]}
                 for r in db.execute("SELECT game, name FROM links WHERE id=? ORDER BY game", (me,))]
        mine = db.execute("SELECT password<>'' AS has, discord_name, open_chat, open_invites FROM ids WHERE id=?", (me,)).fetchone()
        me_value = {"id": me, "name": self._name(db, me), "links": links, "hasPassword": mine["has"] == 1,
                    "discord": mine["discord_name"] or "", "openChat": mine["open_chat"] == 1,
                    "openInvites": mine["open_invites"] == 1,
                    **self._presence(db, me, now)}
        answer = {"self": me_value, "friends": contacts, "others": others, "incoming": incoming, "outgoing": outgoing,
                  "challenges": challenges, "peer": peer, "messages": messages, "cursor": cursor}
        if peer is not None:
            answer["peerFriend"] = peer in known
            answer["peerCanSend"] = self._can_message(db, me, peer)  # whether "send" to the open chat is allowed
        answer.update(self._looking_for(db, me, now))
        return answer

    def op_send(self, db, me, args, now):
        peer, text, nonce = args["peer"], args["text"], args["nonce"]
        if not self._can_message(db, me, peer):
            raise Refused(403, "This player only takes messages from friends.")
        previous = db.execute("SELECT * FROM messages WHERE sender=? AND nonce=?", (me, nonce)).fetchone()
        if previous:
            if previous["recipient"] != peer or previous["text"] != text:
                raise Refused(409, "This message retry does not match.")
            return {"ok": True, "id": previous["id"]}
        if db.execute("SELECT COUNT(*) FROM messages WHERE sender=? AND created>?", (me, now - 60)).fetchone()[0] >= 20:
            raise Refused(429, "Please wait a moment before sending more messages.")
        if not self._friends(db, me, peer) and not db.execute(
                "SELECT 1 FROM messages WHERE (sender=? AND recipient=?) OR (sender=? AND recipient=?) LIMIT 1",
                (me, peer, peer, me)).fetchone():
            # A new chat with a player who is not a friend: at most NEW_CHATS_PER_HOUR an hour.
            started = db.execute(
                "SELECT COUNT(DISTINCT m.recipient) FROM messages m WHERE m.sender=? AND m.created>? AND NOT EXISTS "
                "(SELECT 1 FROM messages e WHERE ((e.sender=m.sender AND e.recipient=m.recipient) OR "
                "(e.sender=m.recipient AND e.recipient=m.sender)) AND e.id<m.id) AND NOT EXISTS "
                "(SELECT 1 FROM friendships f WHERE (f.first=m.sender AND f.second=m.recipient) OR "
                "(f.first=m.recipient AND f.second=m.sender))", (me, now - 3600)).fetchone()[0]
            if started >= NEW_CHATS_PER_HOUR:
                raise Refused(429, "You have started many new chats. Please wait a while.")
        message = db.execute("INSERT INTO messages(sender,recipient,nonce,text,created) VALUES (?,?,?,?,?)",
                             (me, peer, nonce, text, now))
        return {"ok": True, "id": message.lastrowid}

    def op_chat_settings(self, db, me, args, now):
        db.execute("UPDATE ids SET open_chat=? WHERE id=?", (int(args["open"]), me))
        return {"ok": True, "openChat": args["open"]}

    def op_invite_settings(self, db, me, args, now):
        db.execute("UPDATE ids SET open_invites=? WHERE id=?", (int(args["open"]), me))
        return {"ok": True, "openInvites": args["open"]}

    def op_search(self, db, me, args, now):
        """Players by CrossCrease name or by a name they use in a game."""
        query = args["query"].casefold()
        like = "%" + query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        found = {}
        for r in db.execute("SELECT id, name FROM ids WHERE name LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT 50", (like,)):
            found[r["id"]] = (r["name"], r["name"])
        for r in db.execute("SELECT l.id, l.name AS shown, i.name FROM links l JOIN ids i ON i.id=l.id "
                            "WHERE l.name LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT 50", (like,)):
            found.setdefault(r["id"], (r["name"], r["shown"]))
        friend_set = set(self._friend_ids(db, me))
        sent = {r[0] for r in db.execute("SELECT recipient FROM requests WHERE sender=?", (me,))}
        received = {r[0] for r in db.execute("SELECT sender FROM requests WHERE recipient=?", (me,))}
        ranked = sorted((matched.casefold() != query, not matched.casefold().startswith(query), name.casefold(), uid, name)
                        for uid, (name, matched) in found.items() if uid != me and not self._blocked(db, me, uid))
        players = []
        for *_, uid, name in ranked[:8]:
            relation = ("friend" if uid in friend_set else "sent" if uid in sent else
                        "received" if uid in received else "none")
            players.append({"id": uid, "name": name, "relation": relation, "links": self._links(db, uid),
                            "canInvite": relation == "friend" or self._open_invites(db, uid), **self._presence(db, uid, now)})
        return {"players": players}

    def op_players(self, db, me, args, now):
        """Everyone on CrossCreaseNet, for the launcher's and the panels' player lists: who is online
        now (in a game or in the launcher) and, a page at a time, every other registered player by name.

        Friends and blocked players are left out (friends come from state, with more detail), as
        is the asker. Calling it from the launcher with launcher=true shows the asker as "in the
        launcher" for LAUNCHER_TTL seconds; launcher=false (the launcher closing) ends that.
        With game, only IDs linked to that game are listed, each with its name there (gameName),
        and the counts cover that game's players. The first page (offset 0) also carries "linked":
        every game account linked to any ID (of that game, with game)."""
        if args["launcher"] is True:
            if args["games"] is not None:
                db.execute("INSERT INTO launchers (id, updated, games) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                           "updated=excluded.updated, games=excluded.games", (me, now, json.dumps(args["games"])))
            else:
                db.execute("INSERT INTO launchers (id, updated) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET "
                           "updated=excluded.updated", (me, now))
        elif args["launcher"] is False:
            db.execute("DELETE FROM launchers WHERE id=?", (me,))
        if args["launcher"] is not None:
            db.execute("UPDATE ids SET last_seen=? WHERE id=?", (now, me))
        only = args["only"]
        hidden = set(self._friend_ids(db, me)) | {me}
        hidden |= {r[0] for r in db.execute("SELECT peer FROM blocks WHERE owner=?", (me,))}
        hidden |= {r[0] for r in db.execute("SELECT owner FROM blocks WHERE peer=?", (me,))}
        sent = {r[0] for r in db.execute("SELECT recipient FROM requests WHERE sender=?", (me,))}
        received = {r[0] for r in db.execute("SELECT sender FROM requests WHERE recipient=?", (me,))}

        def relation(uid):
            return "sent" if uid in sent else "received" if uid in received else "none"

        # Everyone who may be listed: every ID, or the IDs linked to the game (with the name there).
        if only is None:
            members = {r["id"]: (r["name"], None) for r in db.execute("SELECT id, name FROM ids")}
        else:
            members = {r["id"]: (r["name"], r["shown"]) for r in db.execute(
                "SELECT l.id, i.name, l.name AS shown FROM links l JOIN ids i ON i.id=l.id WHERE l.game=?", (only,))}

        online_ids = {r[0] for r in db.execute(
            "SELECT l.id FROM links l JOIN status s ON s.game=l.game AND s.account=l.account WHERE s.updated>=?",
            (now - STATUS_TTL,))}
        online_ids |= {r[0] for r in db.execute("SELECT id FROM launchers WHERE updated>=?", (now - LAUNCHER_TTL,))}
        online_ids &= members.keys()
        online, everyone_online, in_game = [], 0, 0
        for uid in online_ids:
            presence = self._presence(db, uid, now)
            if presence["status"] == "offline":
                continue
            everyone_online += 1
            in_game += only is not None and presence.get("game") == only
            if uid in hidden:
                continue
            entry = {"id": uid, "name": members[uid][0], "relation": relation(uid), "links": self._links(db, uid),
                     "canInvite": self._open_invites(db, uid), **presence}
            if only is not None and presence.get("game") != only:
                entry["nameIn"] = members[uid][1]  # the name in the listed game, while they are elsewhere
            online.append(entry)
        # In the listed game (or any game) first, then other games, then the launcher; by name within each.
        online.sort(key=lambda p: (p["status"] == "launcher", only is not None and p.get("game") != only,
                                   p["name"].casefold()))
        online_count = len(online)
        online = online[:MAX_ONLINE]
        skip = hidden | {p["id"] for p in online}
        rest = sorted(((name, uid, shown) for uid, (name, shown) in members.items() if uid not in skip),
                      key=lambda r: (r[0].casefold(), r[1]))
        page = rest[args["offset"]:args["offset"] + PLAYERS_PAGE]
        players = []
        for name, uid, shown in page:
            player = {"id": uid, "name": name, "relation": relation(uid), "links": self._links(db, uid),
                      **self._last_seen(db, uid)}
            if only is not None:
                player["gameName"] = shown
            players.append(player)
        answer = {"online": online, "onlineCount": online_count, "players": players,
                  "total": len(rest), "offset": args["offset"], "registered": len(members),
                  "onlineTotal": everyone_online}
        if only is not None:
            answer["game"], answer["inGame"] = only, in_game
        if args["offset"] == 0:
            # Every game account linked to any ID (blocked and unlisted players and the asker included), so
            # a list of a game server's players can leave out everyone already on CrossCreaseNet without
            # loading every page. The names are public on crosscrease.com; this says only that they joined.
            query = "SELECT game, name FROM links" + (" WHERE game=?" if only is not None else "") + " ORDER BY game, name"
            answer["linked"] = [{"game": r["game"], "name": r["name"]}
                                for r in db.execute(query, (only,) if only is not None else ())]
        return answer

    def _befriend(self, db, me, peer, now):
        db.execute("INSERT OR IGNORE INTO friendships VALUES (?, ?, ?)", (*self._pair(me, peer), now))
        db.execute("DELETE FROM requests WHERE (sender=? AND recipient=?) OR (sender=? AND recipient=?)",
                   (me, peer, peer, me))
        return {"ok": True, "friends": True}

    def op_request(self, db, me, args, now):
        peer = args["peer"]
        if self._blocked(db, me, peer):
            raise Refused(403, "You cannot add this player.")
        if self._friends(db, me, peer):
            return {"ok": True, "friends": True}
        if db.execute("SELECT 1 FROM requests WHERE sender=? AND recipient=?", (peer, me)).fetchone():
            return self._befriend(db, me, peer, now)  # they asked first: this is an accept
        if len(self._friend_ids(db, me)) >= MAX_FRIENDS:
            raise Refused(409, f"Your friends list is full ({MAX_FRIENDS}).")
        if db.execute("SELECT COUNT(*) FROM requests WHERE sender=? AND created>?", (me, now - 3600)).fetchone()[0] >= 30:
            raise Refused(429, "Please wait before sending more friend requests.")
        db.execute("INSERT OR IGNORE INTO requests VALUES (?, ?, ?)", (me, peer, now))
        return {"ok": True, "friends": False}

    def op_respond(self, db, me, args, now):
        peer = args["peer"]
        if not db.execute("SELECT 1 FROM requests WHERE sender=? AND recipient=?", (peer, me)).fetchone():
            raise Refused(404, "This friend request is no longer open.")
        if args["accept"]:
            if self._blocked(db, me, peer):
                raise Refused(403, "You cannot add this player.")
            return self._befriend(db, me, peer, now)
        db.execute("DELETE FROM requests WHERE sender=? AND recipient=?", (peer, me))
        return {"ok": True}

    def op_cancel_request(self, db, me, args, now):
        db.execute("DELETE FROM requests WHERE sender=? AND recipient=?", (me, args["peer"]))
        return {"ok": True}

    def _end_challenges_between(self, db, one, two, now):
        db.execute("UPDATE challenges SET state='cancelled', updated=? WHERE state IN ('pending','accepted') AND "
                   "id IN (SELECT challenge FROM challenge_players WHERE player=?) AND "
                   "id IN (SELECT challenge FROM challenge_players WHERE player=?)", (now, one, two))

    def op_remove(self, db, me, args, now):
        peer = args["peer"]
        db.execute("DELETE FROM friendships WHERE first=? AND second=?", self._pair(me, peer))
        self._end_challenges_between(db, me, peer, now)
        return {"ok": True}

    def op_block(self, db, me, args, now):
        peer = args["peer"]
        db.execute("INSERT OR IGNORE INTO blocks VALUES (?, ?)", (me, peer))
        db.execute("DELETE FROM friendships WHERE first=? AND second=?", self._pair(me, peer))
        for table in ("requests", "messages"):
            db.execute(f"DELETE FROM {table} WHERE (sender=? AND recipient=?) OR (sender=? AND recipient=?)",
                       (me, peer, peer, me))
        self._end_challenges_between(db, me, peer, now)
        return {"ok": True}

    def op_unblock(self, db, me, args, now):
        db.execute("DELETE FROM blocks WHERE owner=? AND peer=?", (me, args["peer"]))
        return {"ok": True}

    def _open_challenge(self, db, identity):
        return db.execute("SELECT * FROM challenges WHERE state IN ('pending','accepted') AND "
                          "id IN (SELECT challenge FROM challenge_players WHERE player=?) "
                          "ORDER BY created DESC LIMIT 1", (identity,)).fetchone()

    @staticmethod
    def _slots(db, row):
        if row["mode"] not in FOUR_PLAYER_MODES:
            return []
        return db.execute("SELECT * FROM team_slots WHERE challenge=?", (row["id"],)).fetchall()

    def _check_free(self, db, me):
        current = self._open_challenge(db, me)
        if current and current["mode"] in FOUR_PLAYER_MODES and current["state"] == "accepted":
            raise Refused(409, "Cancel your 2v2 invite first.")

    def check_team_invite(self, db, game, mode, sender, recipient, now, version=None):
        if mode == "custom" and game == "nhl17":
            for identity in (sender, recipient):
                player = self._presence(db, identity, now)
                if (not player.get("customInvites") or player["status"] in ("searching", "match")
                        or (version is not None and player.get("version") != version)):
                    raise Refused(409, "Both players need Custom Match available and must leave matchmaking.")
            return
        if mode not in DIRECT_TEAM_MODES.get(game, ()):
            return
        for identity in (sender, recipient):
            player = self._presence(db, identity, now)
            if (player.get("game") != game or not player.get("teamInvites")
                    or (version is not None and player.get("version") != version)):
                raise Refused(409, "Both players need team invites enabled in the same game version.")
            if player["status"] in ("match", "searching"):
                raise Refused(409, "Both players must leave matchmaking before accepting a team invite.")

    def op_challenge(self, db, me, args, now):
        self._check_free(db, me)
        peer, mode, game = args["peer"], args["mode"], args["game"]
        name = self._name(db, peer)
        if game is None:
            raise Refused(409, "Challenge from inside the game.")
        if mode not in MODES[game] + DIRECT_TEAM_MODES.get(game, ()) and (game, mode) != ("nhl17", "custom"):
            raise Invalid()
        crossed = db.execute("SELECT * FROM challenges WHERE sender=? AND recipient=? AND state='pending'",
                             (peer, me)).fetchone()
        if not crossed:  # an invite from them may always be answered with one
            self._check_invite(db, me, peer, now)
        mine, theirs = self._presence(db, me, now), self._presence(db, peer, now)
        if mine.get("game") != game:
            raise Refused(409, "Start the game first.")
        if theirs["status"] == "offline":
            raise Refused(409, f"{name} is offline.")
        if theirs["status"] == "launcher":
            raise Refused(409, f"{name} is in the launcher, not in a game.")
        if theirs.get("game") != game:
            raise Refused(409, f"{name} is playing another game.")
        if theirs.get("version") != mine.get("version"):
            raise Refused(409, f"{name} plays version {theirs.get('version', '?')}; you play {mine.get('version', '?')}.")
        if theirs["status"] == "match":
            raise Refused(409, f"{name} is playing a match.")
        self.check_team_invite(db, game, mode, me, peer, now)
        if crossed:
            if (crossed["mode"] != mode and
                    any(m == "custom" or m in DIRECT_TEAM_MODES.get(game, ()) for m in (crossed["mode"], mode))):
                raise Refused(409, "Answer the existing invite before choosing another mode.")
            # Both challenged each other: take theirs.
            return self.op_challenge_respond(db, me, {"id": crossed["id"], "accept": True}, now)
        open_theirs = self._open_challenge(db, peer)
        if open_theirs and me not in (open_theirs["sender"], open_theirs["recipient"]):
            raise Refused(409, f"{name} already has an open challenge.")
        if db.execute("SELECT COUNT(*) FROM challenges WHERE sender=? AND created>?", (me, now - 60)).fetchone()[0] >= 6:
            raise Refused(429, "Please wait a moment before challenging again.")
        # One open challenge per player: a new one replaces yours.
        db.execute("UPDATE challenges SET state='cancelled', updated=? WHERE state IN ('pending','accepted') AND "
                   "(sender=? OR recipient=?)", (now, me, me))
        challenge = str(uuid.uuid4())
        db.execute("INSERT INTO challenges (id, sender, recipient, game, version, mode, state, created, updated) "
                   "VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)", (challenge, me, peer, game, mine.get("version", ""), mode, now, now))
        return {"ok": True, "id": challenge}

    def op_challenge_teammate(self, db, me, args, now):
        row = self._open_challenge(db, me)
        peer = args["peer"]
        if (not row or row["id"] != args["id"] or row["state"] != "accepted"
                or row["mode"] not in FOUR_PLAYER_MODES or me not in (row["sender"], row["recipient"])):
            raise Refused(409, "Accept a 2v2 challenge first.")
        slots = self._slots(db, row)
        if any(s["captain"] == me for s in slots) or self._open_challenge(db, peer):
            raise Refused(409, "That slot or player is already taken.")
        self._check_invite(db, me, peer, now)
        if any(self._blocked(db, peer, p) for p in
                (row["sender"], row["recipient"], *(s["member"] for s in slots))):
            raise Refused(403, "Player unavailable.")
        if db.execute("SELECT COUNT(*) FROM team_slots WHERE captain=? AND created>?", (me, now - 60)).fetchone()[0] >= 6:
            raise Refused(429, "Please wait before inviting again.")
        self.check_team_invite(db, row["game"], row["mode"], me, peer, now, row["version"])
        db.execute("INSERT INTO team_slots (challenge,captain,member,created) VALUES (?,?,?,?)",
                   (row["id"], me, peer, now))
        return {"ok": True}

    def op_challenge_respond(self, db, me, args, now):
        slot = db.execute("SELECT c.*, s.captain FROM challenges c JOIN team_slots s ON c.id=s.challenge "
                          "WHERE c.id=? AND c.state='accepted' AND s.member=? AND s.accepted=0",
                          (args["id"], me)).fetchone()
        if slot:
            if not args["accept"]:
                db.execute("UPDATE challenges SET state='cancelled', updated=? WHERE id=?", (now, slot["id"]))
                return {"ok": True}
            self.check_team_invite(db, slot["game"], slot["mode"], slot["captain"], me, now, slot["version"])
            db.execute("UPDATE team_slots SET accepted=1 WHERE challenge=? AND member=?", (slot["id"], me))
            db.execute("UPDATE challenges SET updated=? WHERE id=?", (now, slot["id"]))
            return {"ok": True, "id": slot["id"], "mode": slot["mode"]}
        row = db.execute("SELECT * FROM challenges WHERE id=? AND recipient=?", (args["id"], me)).fetchone()
        if row is None or row["state"] != "pending":
            raise Refused(404, "This challenge is no longer open.")
        if not args["accept"]:
            db.execute("UPDATE challenges SET state='declined', updated=? WHERE id=?", (now, row["id"]))
            return {"ok": True}
        if self._blocked(db, me, row["sender"]):
            raise Refused(403, "You cannot play this player.")
        self.check_team_invite(db, row["game"], row["mode"], row["sender"], me, now, row["version"])
        if row["post"]:
            # A match is on: the post has done its job, and the other answers to it are told so.
            db.execute("DELETE FROM looking WHERE id=?", (me,))
            db.execute("UPDATE challenges SET state='taken', updated=? WHERE recipient=? AND post=1 AND state='pending' "
                       "AND id<>?", (now, me, row["id"]))
        # Accepting ends your other open challenges.
        db.execute("UPDATE challenges SET state='cancelled', updated=? WHERE state IN ('pending','accepted') AND "
                   "(sender=? OR recipient=?) AND id<>?", (now, me, me, row["id"]))
        db.execute("UPDATE challenges SET state='accepted', updated=? WHERE id=?", (now, row["id"]))
        return {"ok": True, "id": row["id"], "mode": row["mode"]}

    def op_challenge_cancel(self, db, me, args, now):
        row = db.execute("SELECT * FROM challenges WHERE id=? AND id IN "
                         "(SELECT challenge FROM challenge_players WHERE player=?)", (args["id"], me)).fetchone()
        if row is not None and row["state"] in OPEN_CHALLENGE:
            db.execute("UPDATE challenges SET state='cancelled', updated=? WHERE id=?", (now, row["id"]))
        return {"ok": True}

    # --- looking for a match ----------------------------------------------------------------

    def _launcher_games(self, db, identity, now):
        row = db.execute("SELECT games FROM launchers WHERE id=? AND updated>=?", (identity, now - LAUNCHER_TTL)).fetchone()
        return json.loads(row["games"]) if row else {}

    def _playable(self, db, identity, now):
        """The games this ID can play, with the version where known: the launcher's installed games, the
        games it is linked to, and the game it is running now (whose version wins)."""
        games = {r["game"]: "" for r in db.execute("SELECT game FROM links WHERE id=?", (identity,))}
        games.update(self._launcher_games(db, identity, now))
        presence = self._presence(db, identity, now)
        if presence.get("game"):
            games[presence["game"]] = presence.get("version", "")
        return games

    def op_look(self, db, me, args, now):
        game = args["game"]
        presence = self._presence(db, me, now)
        if presence["status"] == "match":
            raise Refused(409, "You are playing a match.")
        if args["via"] is None and game not in self._playable(db, me, now):
            raise Refused(409, "Set up the game first.")
        # The version: the game's own while the player is in it, else what the launcher found.
        version = presence.get("version", "") if presence.get("game") == game else args["version"]
        old = db.execute("SELECT * FROM looking WHERE id=?", (me,)).fetchone()
        if old is not None and old["game"] == game and old["activity"] == args["activity"]:
            created = old["created"]  # a renewal (or a change of mode or note): not a new post
        else:
            if db.execute("SELECT COUNT(*) FROM attempts WHERE key=? AND at>?", ("look:" + me, now - 3600)).fetchone()[0] \
                    >= LOOK_POSTS_PER_HOUR:
                raise Refused(429, "Please wait a while before posting again.")
            db.execute("INSERT INTO attempts VALUES (?, ?)", ("look:" + me, now))
            created = now
        db.execute("INSERT OR REPLACE INTO looking VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (me, game, version, args["activity"], json.dumps(args["modes"]), args["note"], int(args["public"]),
                    created, now, now))
        return {"ok": True, "expires": LOOK_TTL}

    def op_look_stop(self, db, me, args, now):
        db.execute("DELETE FROM looking WHERE id=?", (me,))
        return {"ok": True}

    def _post_open(self, db, row, now):
        """Whether a post still stands: its player not in a match and not gone (ends it otherwise)."""
        presence = self._presence(db, row["id"], now)
        if presence["status"] == "offline":
            if row["seen"] < now - LOOK_OFFLINE:
                db.execute("DELETE FROM looking WHERE id=?", (row["id"],))
            return None
        if presence["status"] == "match" and presence.get("game") == row["game"]:
            db.execute("DELETE FROM looking WHERE id=?", (row["id"],))
            return None
        db.execute("UPDATE looking SET seen=? WHERE id=?", (now, row["id"]))
        return presence

    def _post(self, db, row, presence, now):
        name = db.execute("SELECT name FROM links WHERE id=? AND game=?", (row["id"], row["game"])).fetchone()
        post = {"id": row["id"], "name": self._name(db, row["id"]), "game": row["game"], "version": row["version"],
                "activity": row["activity"], "modes": json.loads(row["modes"]), "note": row["note"],
                "since": row["created"], "age": max(0, now - row["created"]), "status": presence["status"],
                "inGame": presence.get("game") == row["game"]}
        if name:
            post["gameName"] = name["name"]
        return post

    @staticmethod
    def _same_version(one, two):
        """Versions match, or one is unknown. Game servers report "01.00", the launcher "1.00"."""
        def plain(value):
            parts = value.split(".")
            return ".".join([parts[0].lstrip("0") or "0"] + parts[1:])
        return not one or not two or plain(one) == plain(two)

    def _looking_for(self, db, me, now):
        """The "looking for a match" part of state: my own post and the open posts in games I can play."""
        playable = self._playable(db, me, now)
        friends = set(self._friend_ids(db, me))
        answered = {r["recipient"]: r["state"] for r in db.execute(
            "SELECT recipient, state FROM challenges WHERE sender=? AND post=1 AND state IN ('pending','accepted')", (me,))}
        posts, mine = [], None
        for row in db.execute("SELECT * FROM looking WHERE renewed>=? ORDER BY created DESC", (now - LOOK_TTL,)).fetchall():
            if row["id"] == me:
                presence = self._presence(db, me, now)
                mine = self._post(db, row, presence, now)
                mine["expires"] = max(0, row["renewed"] + LOOK_TTL - now)
                mine["public"] = bool(row["public"])
                continue
            if row["game"] not in playable or self._blocked(db, me, row["id"]):
                continue
            presence = self._post_open(db, row, now)
            if presence is None:
                continue
            post = self._post(db, row, presence, now)
            post["friend"] = row["id"] in friends
            mine_version = playable[row["game"]]
            post["sameVersion"] = self._same_version(row["version"], mine_version)
            if row["id"] in answered:
                post["answered"] = answered[row["id"]]
            posts.append(post)
        posts.sort(key=lambda p: (not p["friend"], -p["since"]))
        return {"looking": posts[:MAX_LOOKING], "myPost": mine,
                "lookGames": [{"game": game, "activities": list(ACTIVITIES[game]), "modes": list(MODES[game])}
                              for game in sorted(playable) if game in ACTIVITIES]}

    def op_answer(self, db, me, args, now):
        """ "I'll play": a challenge to a player who is looking for a match (friends or not). The poster
        accepts it like any challenge; the game server then pairs the two in Online Versus."""
        peer = args["peer"]
        name = self._name(db, peer)
        self._check_free(db, me)
        self._check_free(db, peer)
        row = db.execute("SELECT * FROM looking WHERE id=? AND renewed>=?", (peer, now - LOOK_TTL)).fetchone()
        if row is None or self._blocked(db, me, peer) or self._post_open(db, row, now) is None:
            raise Refused(404, f"{name} is no longer looking for a match.")
        game = row["game"]
        if args["via"] is not None and args["via"] != game:
            raise Refused(409, f"{name} is looking for a match in another game.")
        playable = self._playable(db, me, now)
        if game not in playable:
            raise Refused(409, "Set up the game first.")
        if not self._same_version(row["version"], playable[game]):
            raise Refused(409, f"{name} plays version {row['version']}; you play {playable[game]}.")
        modes = json.loads(row["modes"]) or list(MODES[game])
        mode = args["mode"] or modes[0]
        if mode not in modes:
            raise Invalid()
        if self._presence(db, me, now)["status"] == "match":
            raise Refused(409, "You are playing a match.")
        if db.execute("SELECT COUNT(*) FROM challenges WHERE sender=? AND created>?", (me, now - 60)).fetchone()[0] >= 6:
            raise Refused(429, "Please wait a moment before answering again.")
        # One open challenge per player: an answer replaces yours.
        db.execute("UPDATE challenges SET state='cancelled', updated=? WHERE state IN ('pending','accepted') AND "
                   "(sender=? OR recipient=?)", (now, me, me))
        challenge = str(uuid.uuid4())
        db.execute("INSERT INTO challenges (id, sender, recipient, game, version, mode, state, created, updated, post) "
                   "VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, 1)", (challenge, me, peer, game, row["version"], mode, now, now))
        return {"ok": True, "id": challenge, "mode": mode}

    def public_looking(self, now=None):
        """The open posts for crosscrease.com (no sign-in): only the name the player uses in that game
        (public on the website already), never the CrossCrease ID. A player who is not linked to the game
        yet (a new player posting from the launcher) shows with their CrossCrease ID name. Posts from players who unticked "Show on crosscrease.com" are left out."""
        now = int(time.time()) if now is None else now

        def work(db):
            out = []
            for row in db.execute("SELECT * FROM looking WHERE renewed>=? AND public=1 ORDER BY created DESC",
                                  (now - LOOK_TTL,)).fetchall():
                link = db.execute("SELECT name FROM links WHERE id=? AND game=?", (row["id"], row["game"])).fetchone()
                if link is None:
                    link = db.execute("SELECT name FROM ids WHERE id=?", (row["id"],)).fetchone()
                presence = self._presence(db, row["id"], now)
                if link is None or presence["status"] == "offline" or presence["status"] == "match":
                    continue
                out.append({"game": row["game"], "name": link["name"], "version": row["version"],
                            "activity": row["activity"], "modes": json.loads(row["modes"]), "note": row["note"],
                            "age": max(0, now - row["created"])})
            return out[:MAX_LOOKING]
        posts = self._read(work)
        return {"looking": posts, "count": len(posts)}

    def op_ticket(self, db, me, args, now):
        """A short-lived, single-use proof that this ID wants one game account linked: the panel
        hands it to its game server, which may link only that account with it.

        The layout (id.game.account.expires.nonce.signature) is read by outside servers, which make their
        account from the ID in it. Agree a change with them first (test_ticket_layout)."""
        expires = now + TICKET_TTL
        body = f"{me}.{args['game']}.{args['account']}.{expires}.{secrets.token_hex(8)}"
        mac = hmac.new(self.ticket_key.encode(), f"{TICKET_SIGNATURE}\n{body}".encode(), hashlib.sha256).hexdigest()
        return {"ticket": f"{body}.{mac}", "expires": expires}

    def apply_password(self, db, me, secret, prepared, now):
        """Sets the password (checked and hashed before the lock). A change signs out every PC and
        returns a new secret for this one; a first password (one-click ID) keeps every PC signed in."""
        identity, password_hash, first = prepared
        if identity != me:
            raise Invalid()
        db.execute("UPDATE ids SET password=? WHERE id=?", (password_hash, me))
        if first:
            return {"ok": True, "secret": secret}
        db.execute("DELETE FROM devices WHERE id=?", (me,))
        return {"ok": True, "secret": self._new_device(db, me, now)}

    # --- game server operations --------------------------------------------------------------

    def server_op(self, db, game, data, now):
        handler = {"link": self.server_link, "status": self.server_status, "act": self.server_act,
                   "challenges": self.server_challenges, "challenge_matched": self.server_challenge_matched}.get(data["op"])
        if handler is None:
            raise Invalid()
        return handler(db, game, data, now)

    @staticmethod
    def _account(value):
        value = str(value) if type(value) is int else value
        if not isinstance(value, str) or not re.fullmatch(r"[0-9A-Za-z_-]{1,40}", value):
            raise Invalid()
        return value

    def _ticket_id(self, db, ticket, game, account, now):
        if not isinstance(ticket, str) or len(ticket) > 260 or ticket.count(".") != 5:
            raise Invalid()
        identity, ticket_game, ticket_account, expires, nonce, mac = ticket.split(".")
        body = f"{identity}.{ticket_game}.{ticket_account}.{expires}.{nonce}"
        expected = hmac.new(self.ticket_key.encode(), f"{TICKET_SIGNATURE}\n{body}".encode(), hashlib.sha256).hexdigest()
        if (not hmac.compare_digest(expected, mac) or ticket_game != game or ticket_account != account
                or not expires.isdigit() or int(expires) < now):
            raise Refused(403, "The CrossCrease ID ticket is not valid; try again.")
        if db.execute("SELECT 1 FROM used_tickets WHERE mac=?", (mac,)).fetchone():
            raise Refused(403, "The CrossCrease ID ticket was already used; try again.")
        db.execute("INSERT INTO used_tickets VALUES (?, ?)", (mac, int(expires)))
        return identity

    def server_link(self, db, game, data, now):
        if game not in OWN_SERVERS and data.get("friends"):
            raise Refused(403, "This game server cannot add friends. Players send friend requests themselves.")
        identity = self._ticket_id(db, data.get("ticket"), game, self._account(data.get("account")), now)
        if not db.execute("SELECT 1 FROM ids WHERE id=?", (identity,)).fetchone():
            raise Refused(404, "Unknown CrossCrease ID.")
        return self._link(db, game, data, identity, now)

    def _link(self, db, game, data, identity, now):
        account = self._account(data.get("account"))
        name = data.get("name")
        if not isinstance(name, str) or not GAME_NAME.fullmatch(name):
            raise Invalid()
        # One account per game and ID: linking another account of the same game moves the link.
        db.execute("DELETE FROM links WHERE (game=? AND account=?) OR (game=? AND id=?)", (game, account, game, identity))
        db.execute("INSERT INTO links VALUES (?, ?, ?, ?, ?)", (game, account, identity, name, now))
        db.execute("DELETE FROM hardware WHERE game=? AND ((id=? AND account<>?) OR (account=? AND id<>?))",
                   (game, identity, account, account, identity))
        db.execute("INSERT OR REPLACE INTO hardware SELECT game,id,account,seen,cpu,gpu,ram "
                   "FROM hardware_pending WHERE game=? AND id=? AND account=? ORDER BY seen DESC LIMIT 1",
                   (game, identity, account))
        db.execute("DELETE FROM hardware_pending WHERE game=? AND id=? AND account=?", (game, identity, account))
        return {"ok": True, "name": self._name(db, identity), "carried": self._carry_friends(db, game, identity, data, now)}

    def _carry_friends(self, db, game, identity, data, now):
        """Friends the player had on the game server alone ("friends": their accounts there) become
        CrossCreaseNet friends once both have joined: the second of the two to link makes it."""
        friends = data.get("friends", [])
        if not isinstance(friends, list) or len(friends) > MAX_FRIENDS:
            raise Invalid()
        carried = 0
        for account in friends:
            row = db.execute("SELECT id FROM links WHERE game=? AND account=?", (game, self._account(account))).fetchone()
            peer = row["id"] if row else None
            if peer is None or peer == identity or self._blocked(db, identity, peer):
                continue
            if peer in self._friend_ids(db, identity):
                continue
            if len(self._friend_ids(db, identity)) >= MAX_FRIENDS or len(self._friend_ids(db, peer)) >= MAX_FRIENDS:
                break
            self._befriend(db, identity, peer, now)
            carried += 1
        return carried

    def server_status(self, db, game, data, now):
        """Every signed-in player of this game: replaces the game's previous report."""
        players = data.get("players")
        if not isinstance(players, list) or len(players) > MAX_STATUS_PLAYERS:
            raise Invalid()
        panels = []
        rows = []
        for player in players:
            if not isinstance(player, dict):
                raise Invalid()
            account = self._account(player.get("account"))
            version, status, mode = player.get("version", ""), player.get("status", "online"), player.get("mode", "")
            if not isinstance(version, str) or (version and not VERSION.fullmatch(version)):
                raise Invalid()
            if (status not in STATUSES or not isinstance(mode, str)
                    or (mode and mode not in MODES[game] + DIRECT_TEAM_MODES.get(game, ()))):
                raise Invalid()
            if game in DIRECT_TEAM_MODES and version in TEAM_INVITE_VERSIONS and player.get("teamInvites") is True:
                panels.append((game, account))
            name = player.get("name")
            if name is not None:
                if not isinstance(name, str) or not GAME_NAME.fullmatch(name):
                    raise Invalid()
                db.execute("UPDATE links SET name=? WHERE game=? AND account=?", (name, game, account))
            rows.append((game, account, version, status, mode, now))
        db.execute("DELETE FROM status WHERE game=?", (game,))
        db.execute("DELETE FROM team_panels WHERE game=?", (game,))
        db.executemany("INSERT OR IGNORE INTO team_panels VALUES (?, ?)", panels)
        db.executemany("INSERT OR REPLACE INTO status VALUES (?, ?, ?, ?, ?, ?)", rows)
        if rows:
            pending = db.execute(
                "SELECT p.id,p.prior,p.seen,p.cpu,p.gpu,p.ram FROM hardware_pending p "
                "JOIN links l ON l.game=p.game AND l.id=p.id AND l.account=p.prior AND l.linked<=p.seen "
                "JOIN status s ON s.game=p.game AND s.account=p.prior "
                "WHERE p.game=? AND p.account IS NULL AND (SELECT count(*) FROM hardware_pending c "
                "WHERE c.game=p.game AND c.id=p.id)=1", (game,)).fetchall()
            for report in pending:
                db.execute("INSERT OR REPLACE INTO hardware VALUES (?,?,?,?,?,?,?)", (game, *report))
                db.execute("DELETE FROM hardware_pending WHERE game=? AND id=?", (game, report[0]))
        db.executemany("UPDATE ids SET last_seen=? WHERE id=(SELECT id FROM links WHERE game=? AND account=?)",
                       [(now, game, row[1]) for row in rows])
        return {"ok": True, "players": len(rows)}

    def server_act(self, db, game, data, now):
        """A friends-panel request for the ID linked to one of this server's accounts.

        In-game panels talk to their own game server over the player's signed-in connection; the
        server passes the request on here. A server can act only for IDs linked to its own
        accounts, and cannot get tickets (those link accounts and come from the launcher only).

        An outside server (not in OWN_SERVERS) gets only what OUTSIDE_ACT lists, and its "state" says
        only that the account is linked: never friends, messages, names in other games or settings."""
        account = self._account(data.get("account"))
        request = data.get("request")
        if not isinstance(request, dict) or not isinstance(request.get("op"), str):
            raise Invalid()
        outside = game not in OWN_SERVERS
        if outside:
            allowed = OUTSIDE_ACT.get(request["op"])
            if allowed is None and request["op"] in SHAPES:
                raise Refused(403, "This game server cannot do that. Use CrossCreaseNet directly from the player's PC.")
            if allowed is None or set(request) - allowed - {"op"}:
                raise Invalid()
        row = db.execute("SELECT id FROM links WHERE game=? AND account=?", (game, account)).fetchone()
        if not row:
            # notLinked: the friends panel offers "Join CrossCreaseNet" (create an ID or sign in).
            raise Refused(404, "Join CrossCreaseNet to use friends.", extra={"notLinked": True, "account": account})
        if outside and request["op"] == "state":
            if "where" in request:
                self._store_where(db, game, account, _where(request["where"]), now)
            return {"linked": True}
        return self.player_op(db, row["id"], request, now, game=game, account=account)

    def server_challenges(self, db, game, data, now):
        """Accepted challenges in this game, with both players' accounts here, for pairing them."""
        out = []
        for r in db.execute("SELECT * FROM challenges WHERE game=? AND state='accepted'", (game,)):
            if r["mode"] in FOUR_PLAYER_MODES:
                accounts = dict(db.execute("SELECT id, account FROM links WHERE game=? AND id IN "
                                           "(SELECT player FROM challenge_players WHERE challenge=?)", (game, r["id"])))
                mates = {s["captain"]: s["member"] for s in self._slots(db, r) if s["accepted"]}
                teams = [[accounts[i] for i in (p, mates.get(p)) if i in accounts]
                         for p in (r["sender"], r["recipient"])]
                out.append({"id": r["id"], "mode": FOUR_PLAYER_MODES[r["mode"]], "teams": teams,
                            "version": r["version"]})
                continue
            accounts = {row["id"]: row["account"] for row in db.execute(
                "SELECT id, account FROM links WHERE game=? AND id IN (?, ?)", (game, r["sender"], r["recipient"]))}
            if r["sender"] in accounts and r["recipient"] in accounts:
                out.append({"id": r["id"], "sender": accounts[r["sender"]], "recipient": accounts[r["recipient"]],
                            "version": r["version"], "mode": "versus" if r["mode"] == "custom" else r["mode"]})
                if r["mode"] == "custom":
                    out[-1]["custom"] = True
        return {"challenges": out}

    def server_challenge_matched(self, db, game, data, now):
        challenge = data.get("id")
        if not isinstance(challenge, str) or not CHALLENGE_ID.fullmatch(challenge):
            raise Invalid()
        db.execute("UPDATE challenges SET state='matched', updated=? WHERE id=? AND game=? AND state='accepted'",
                   (now, challenge, game))
        return {"ok": True}

    # --- housekeeping ------------------------------------------------------------------------

    @staticmethod
    def _expire(db, now):
        db.execute("DELETE FROM hardware_pending WHERE seen<?", (now - 900,))
        db.execute("DELETE FROM hardware WHERE seen<?", (now - 30 * 86400,))
        db.execute("UPDATE challenges SET state='expired', updated=? WHERE state='accepted' AND id IN "
                   "(SELECT challenge FROM team_slots WHERE accepted=0 AND created<?)", (now, now - CHALLENGE_PENDING_TTL))
        db.execute("UPDATE challenges SET state='expired', updated=? WHERE state='pending' AND created<?",
                   (now, now - CHALLENGE_PENDING_TTL))
        db.execute("UPDATE challenges SET state='expired', updated=? WHERE state='accepted' AND updated<?",
                   (now, now - CHALLENGE_ACCEPTED_TTL))
        db.execute("DELETE FROM challenges WHERE state NOT IN ('pending','accepted') AND updated<?", (now - 3600,))
        db.execute("DELETE FROM team_slots WHERE challenge NOT IN (SELECT id FROM challenges)")
        db.execute("DELETE FROM messages WHERE created<?", (now - CHAT_TTL,))
        db.execute("DELETE FROM looking WHERE renewed<?", (now - LOOK_TTL,))
        db.execute("DELETE FROM status WHERE updated<?", (now - STATUS_TTL,))
        db.execute("DELETE FROM places WHERE updated<?", (now - STATUS_TTL,))
        db.execute("DELETE FROM launchers WHERE updated<?", (now - LAUNCHER_TTL,))
        db.execute("DELETE FROM attempts WHERE at<?", (now - SIGNIN_WINDOW,))
        db.execute("DELETE FROM used_tickets WHERE expires<?", (now,))
        db.execute("DELETE FROM signin_codes WHERE expires<?", (now,))
        db.execute("DELETE FROM discord_logins WHERE created<?", (now - DISCORD_TTL,))
