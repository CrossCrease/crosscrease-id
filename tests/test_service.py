import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from crosscrease_id import service
service.BCRYPT_COST = 4  # the lowest cost: tests hash many passwords

from crosscrease_id.service import (CHALLENGE_PENDING_TTL, LAUNCHER_TTL, PLAYERS_PAGE, STATUS_TTL, TICKET_TTL, Service,
                                    sign_envelope)

NOW = 1_800_000_000
KEYS = {"nhl17": "k17", "nhl19-overtime": "k19", "nhl20": "k20", "nhl24-icehouse": "k24", "nhl27": "k27"}


class Harness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.service = Service(Path(self.tmp.name) / "id.sqlite3", KEYS, "ticket-key")
        self.accounts = {}

    def tearDown(self):
        self.tmp.cleanup()

    def register(self, name, now=NOW, password="correct horse"):
        status, value = self.service.handle(json.dumps({"op": "register", "name": name, "password": password}), now)
        self.assertEqual(status, 200, value)
        return value

    def player(self, who, data, now=NOW, expect=200):
        status, value = self.service.handle(sign_envelope("id", who["id"], who["secret"], data, now), now)
        self.assertEqual(status, expect, value)
        return value

    def server(self, game, data, now=NOW, expect=200, key=None):
        status, value = self.service.handle(sign_envelope("server", game, key or KEYS[game], data, now), now)
        self.assertEqual(status, expect, value)
        return value

    def link(self, who, game, account, name, now=NOW, friends=None):
        ticket = self.player(who, {"op": "ticket", "game": game, "account": str(account)}, now)["ticket"]
        self.accounts[(who["name"], game)] = account
        data = {"op": "link", "ticket": ticket, "account": account, "name": name}
        if friends is not None:
            data["friends"] = friends
        return self.server(game, data, now)

    def act(self, who, game, request, now=NOW, expect=200):
        return self.server(game, {"op": "act", "account": self.accounts[(who["name"], game)], "request": request},
                           now, expect)

    def befriend(self, one, two):
        self.player(one, {"op": "request", "peer": two["id"]})
        self.player(two, {"op": "respond", "peer": one["id"], "accept": True})


class Identity(Harness):
    def test_hardware_needs_same_session_and_verified_game_link(self):
        who = self.register("Harbor")
        code = self.player(who, {"op": "make_code"})["code"]
        _, other = self.service.handle(json.dumps({"op": "signin_code", "code": code}), NOW)
        for game in KEYS:
            packet = dict(op="hardware", game=game, cpu="AMD Ryzen 7 7800X3D", gpu="RTX 4080", ramMiB=32768)
            self.player(who, packet)
            self.link(other, game, 18, "Away")
            count = lambda: self.service._read(lambda db: db.execute(
                "SELECT count(*) FROM hardware WHERE game=?", (game,)).fetchone()[0])
            self.assertEqual(count(), 0)
            self.link(who, game, 42, "Home", NOW+10)
            self.assertEqual(count(), 1)
            row = self.service._read(lambda db: db.execute(
                "SELECT account,cpu,gpu,ram FROM hardware WHERE game=?", (game,)).fetchone())
            self.assertEqual(tuple(row), ("42", packet["cpu"], packet["gpu"], 32768))
            self.link(who, game, 43, "Second", NOW+20)
            self.assertEqual(count(), 0)

    def test_returning_hardware_requires_new_presence_on_same_link(self):
        who = self.register("Shore")
        for game in KEYS:
            self.link(who, game, 34, "Shore")
            report = dict(op="hardware", game=game, cpu="Ryzen", gpu="RTX", ramMiB=8192)
            presence = dict(op="status", players=[{"account": "34"}])
            self.player(who, report, NOW+1)
            self.server(game, dict(op="status", players=[{"account": "35"}]), NOW+2)
            def seen():
                return self.service._read(lambda db: db.execute("SELECT seen FROM hardware WHERE game=?", (game,)).fetchall())
            self.assertFalse(seen())
            self.server(game, presence, NOW+3)
            self.assertEqual(seen()[0][0], NOW+1)
            self.player(who, report, NOW+4)
            self.server(game, presence, NOW+5)
            self.assertEqual(seen()[0][0], NOW+1)
            self.link(who, game, 35, "Other", NOW+6)
            self.server(game, presence, NOW+7)
            self.assertFalse(seen())

    def test_hardware_validation_expiry_and_clear(self):
        who = self.register("Cove")
        packet = dict(op="hardware", game="nhl20", cpu="Intel(R) Core(TM) i7", gpu="", ramMiB=0)
        for change in (dict(ramMiB=True), dict(game="wrong"), dict(cpu=""), dict(gpu="C:/Users/name"),
                       dict(cpu="x"*113), dict(serial="id"), dict(account="12"), dict(ramMiB=-40)):
            self.player(who, packet | change, expect=400)
        self.player(who, packet)
        self.link(who, "nhl20", 12, "Home", NOW+901)
        def count():
            return self.service._read(lambda db: db.execute("SELECT COUNT(*) FROM hardware").fetchone()[0])
        self.assertEqual(count(), 0)
        self.act(who, "nhl20", packet, NOW+902, expect=400)
        for t in (NOW+1000, NOW+2000):
            self.player(who, packet, t)
            self.link(who, "nhl20", 12, "Home", t+1)
            self.assertEqual(count(), 1)
            if t == NOW+1000:
                self.player(who, {"op": "hardware", "clear": True}, t+3)
                self.assertEqual(count(), 0)
        self.player(who, {"op": "state"}, NOW+2001+30*86400)
        self.assertEqual(count(), 0)

    def test_game_server_friends_carry_over(self):
        ann, bob, cat = self.register("Ann"), self.register("Bob"), self.register("Cat")
        # NHL 27 accounts 1 (Ann), 2 (Bob), 3 (Cat) were friends on that server alone.
        self.assertEqual(self.link(ann, "nhl27", "1", "AnnP", friends=["2", "3"])["carried"], 0)  # nobody else yet
        self.assertEqual(self.link(bob, "nhl27", "2", "BobP", friends=["1"])["carried"], 1)
        self.assertEqual([f["name"] for f in self.player(ann, {"op": "state"})["friends"]], ["Bob"])
        self.player(cat, {"op": "block", "peer": ann["id"]})
        self.assertEqual(self.link(cat, "nhl27", "3", "CatP", friends=["1"])["carried"], 0)  # blocked: not carried
        # Only accounts of the same game count; bad lists are refused.
        self.assertEqual(self.link(cat, "nhl20", "1", "CatT", friends=["2"])["carried"], 0)
        ticket = self.player(cat, {"op": "ticket", "game": "nhl27", "account": "3"})["ticket"]
        self.server("nhl27", {"op": "link", "ticket": ticket, "account": "3", "name": "CatP", "friends": "1"}, expect=400)

    def test_register_and_names(self):
        ann = self.register("Ann")
        self.assertEqual(len(ann["id"]), 32)
        self.assertEqual(self.service.handle(json.dumps({"op": "register", "name": "ann", "password": "12345678"}), NOW)[0], 409)
        for bad in ("ab", "1abc", "a b", "x" * 17):
            self.assertEqual(self.service.handle(json.dumps({"op": "register", "name": bad, "password": "12345678"}), NOW)[0], 400)

    def test_signatures(self):
        ann = self.register("Ann")
        self.player({"id": ann["id"], "secret": "wrong"}, {"op": "state"}, expect=401)
        status, value = self.service.handle(sign_envelope("id", ann["id"], ann["secret"], {"op": "state"}, NOW), NOW + 61)
        self.assertEqual((status, value.get("clock"), value.get("signedOut")), (401, NOW + 61, None))  # a wrong clock is not a sign-out
        status, value = self.service.handle(sign_envelope("id", ann["id"], "f" * 64, {"op": "state"}, NOW), NOW)
        self.assertEqual((status, value.get("signedOut")), (401, True))
        self.server("nhl20", {"op": "status", "players": []}, key="k17", expect=401)

    def test_link_needs_valid_ticket_for_that_game(self):
        ann = self.register("Ann")
        ticket = self.player(ann, {"op": "ticket", "game": "nhl20", "account": "5"})["ticket"]
        self.server("nhl17", {"op": "link", "ticket": ticket, "account": 5, "name": "AnnSeventeen"}, expect=403)
        self.server("nhl20", {"op": "link", "ticket": ticket, "account": 5, "name": "Ann20"},
                    now=NOW + TICKET_TTL + 1, expect=403)
        forged = ticket[:-1] + ("0" if ticket[-1] != "0" else "1")
        self.server("nhl20", {"op": "link", "ticket": forged, "account": 5, "name": "Ann20"}, expect=403)
        # A ticket links only the account it was made for: a sniffed ticket is no use to another player.
        self.server("nhl20", {"op": "link", "ticket": ticket, "account": 6, "name": "Thief"}, expect=403)
        self.assertEqual(self.server("nhl20", {"op": "link", "ticket": ticket, "account": 5, "name": "Ann20"})["name"], "Ann")
        # ... and only once.
        self.server("nhl20", {"op": "link", "ticket": ticket, "account": 5, "name": "Ann20"}, expect=403)

    def test_different_name_per_game(self):
        ann = self.register("Ann")
        self.link(ann, "nhl17", "100", "IceQueen")
        self.link(ann, "nhl20", "7", "AnnPlays20")
        links = self.player(ann, {"op": "state"})["self"]["links"]
        self.assertEqual(links, [{"game": "nhl17", "name": "IceQueen"}, {"game": "nhl20", "name": "AnnPlays20"}])
        self.link(ann, "nhl17", "101", "SecondAccount")  # another account of the same game moves the link
        self.assertEqual(self.player(ann, {"op": "state"})["self"]["links"][0], {"game": "nhl17", "name": "SecondAccount"})

    def test_server_acts_only_for_its_linked_accounts(self):
        ann = self.register("Ann")
        self.link(ann, "nhl20", "1", "Ann20")
        self.assertEqual(self.act(ann, "nhl20", {"op": "state"})["self"]["name"], "Ann")
        self.server("nhl20", {"op": "act", "account": "99", "request": {"op": "state"}}, expect=404)
        self.server("nhl17", {"op": "act", "account": "1", "request": {"op": "state"}}, expect=404)
        self.act(ann, "nhl20", {"op": "ticket", "game": "nhl20", "account": "5"}, expect=400)


class Friends(Harness):
    def test_search_by_crosscrease_or_game_name(self):
        ann, bob = self.register("Ann"), self.register("Bob")
        self.link(bob, "nhl17", "9", "Bobby17")
        found = self.player(ann, {"op": "search", "query": "bobby"})["players"]
        self.assertEqual([(p["id"], p["name"], p["relation"]) for p in found], [(bob["id"], "Bob", "none")])
        self.assertEqual(self.player(ann, {"op": "search", "query": "zz"})["players"], [])

    def test_request_accept_and_crossing(self):
        ann, bob, cid = self.register("Ann"), self.register("Bob"), self.register("Cid")
        self.assertFalse(self.player(ann, {"op": "request", "peer": bob["id"]})["friends"])
        self.assertEqual([(p["id"], p["name"]) for p in self.player(bob, {"op": "state"})["incoming"]], [(ann["id"], "Ann")])
        self.player(bob, {"op": "respond", "peer": ann["id"], "accept": True})
        self.assertEqual([f["name"] for f in self.player(ann, {"op": "state"})["friends"]], ["Bob"])
        self.player(ann, {"op": "request", "peer": cid["id"]})
        self.assertTrue(self.player(cid, {"op": "request", "peer": ann["id"]})["friends"])

    def test_block(self):
        ann, bob = self.register("Ann"), self.register("Bob")
        self.befriend(ann, bob)
        self.player(bob, {"op": "block", "peer": ann["id"]})
        self.assertEqual(self.player(ann, {"op": "state"})["friends"], [])
        self.player(ann, {"op": "request", "peer": bob["id"]}, expect=403)
        self.player(bob, {"op": "unblock", "peer": ann["id"]})
        self.assertFalse(self.player(ann, {"op": "request", "peer": bob["id"]})["friends"])

    def test_chat_with_cursor_and_unread(self):
        ann, bob = self.register("Ann"), self.register("Bob")
        self.befriend(ann, bob)
        self.player(ann, {"op": "send", "peer": bob["id"], "text": "Game?", "nonce": "nonce-0001"})
        self.player(ann, {"op": "send", "peer": bob["id"], "text": "Game?", "nonce": "nonce-0001"})  # retry: once
        friend = self.player(bob, {"op": "state"})["friends"][0]
        self.assertEqual((friend["unread"], friend["last"]["text"]), (1, "Game?"))
        state = self.player(bob, {"op": "state", "peer": ann["id"], "after": 0, "room": 0})
        self.assertEqual([m["text"] for m in state["messages"]], ["Game?"])
        self.assertEqual(state["friends"][0]["unread"], 0)
        self.assertEqual(self.player(bob, {"op": "state", "peer": ann["id"], "after": state["cursor"]})["messages"], [])
        cid = self.register("Cid")
        self.player(bob, {"op": "chat_settings", "open": False})
        self.player(cid, {"op": "send", "peer": bob["id"], "text": "hi", "nonce": "nonce-0002"}, expect=403)

    def test_chat_with_players_who_are_not_friends(self):
        ann, bob = self.register("Ann"), self.register("Bob")
        self.assertTrue(self.player(bob, {"op": "state"})["self"]["openChat"])  # on by default
        self.player(ann, {"op": "send", "peer": bob["id"], "text": "Game?", "nonce": "nonce-0001"})
        state = self.player(bob, {"op": "state"})
        self.assertEqual(state["friends"], [])
        self.assertEqual([(o["name"], o["unread"], o["last"]["text"], o["relation"]) for o in state["others"]],
                         [("Ann", 1, "Game?", "none")])
        opened = self.player(bob, {"op": "state", "peer": ann["id"], "after": 0})
        self.assertEqual(([m["text"] for m in opened["messages"]], opened["peerFriend"], opened["peerCanSend"]),
                         (["Game?"], False, True))
        self.assertEqual(opened["others"][0]["unread"], 0)
        # Off: players who are not friends are refused, unless Bob wrote to them first (a reply); Bob
        # may still start chats himself (the other player's setting decides).
        self.assertFalse(self.player(bob, {"op": "chat_settings", "open": False})["openChat"])
        self.assertFalse(self.player(bob, {"op": "state"})["self"]["openChat"])
        cid = self.register("Cid")
        self.player(cid, {"op": "send", "peer": bob["id"], "text": "hi", "nonce": "nonce-0002"}, expect=403)
        self.assertFalse(self.player(cid, {"op": "state", "peer": bob["id"]})["peerCanSend"])
        # Bob never answered Ann, so she cannot go on writing.
        self.player(ann, {"op": "send", "peer": bob["id"], "text": "Still?", "nonce": "nonce-0003"}, expect=403)
        self.player(bob, {"op": "send", "peer": cid["id"], "text": "Hello", "nonce": "nonce-0004"})
        self.player(cid, {"op": "send", "peer": bob["id"], "text": "Hi back", "nonce": "nonce-0005"})
        self.player(bob, {"op": "chat_settings", "open": "no"}, expect=400)
        # Blocking ends the chat and stops messages both ways.
        self.player(bob, {"op": "block", "peer": ann["id"]})
        self.assertEqual([o["name"] for o in self.player(bob, {"op": "state"})["others"]], ["Cid"])
        self.player(ann, {"op": "send", "peer": bob["id"], "text": "?", "nonce": "nonce-0006"}, expect=403)

    def test_new_chats_with_strangers_are_limited(self):
        ann = self.register("Ann")
        others = [self.register("P%03d" % n) for n in range(11)]
        for n, other in enumerate(others[:10]):
            self.player(ann, {"op": "send", "peer": other["id"], "text": "hi", "nonce": "nonce-1%03d" % n})
        self.player(ann, {"op": "send", "peer": others[10]["id"], "text": "hi", "nonce": "nonce-2000"}, expect=429)
        self.player(ann, {"op": "send", "peer": others[0]["id"], "text": "again", "nonce": "nonce-2001"})  # same chat
        self.player(ann, {"op": "send", "peer": others[10]["id"], "text": "hi", "nonce": "nonce-2002"}, now=NOW + 3601)


class Presence(Harness):
    def setUp(self):
        super().setUp()
        self.ann, self.bob = self.register("Ann"), self.register("Bob")
        self.befriend(self.ann, self.bob)
        self.link(self.ann, "nhl20", "1", "AnnTwenty")
        self.link(self.bob, "nhl20", "2", "BobTwenty")
        self.link(self.bob, "nhl17", "50", "BobSeventeen")

    def report(self, game, players, now=NOW):
        return self.server(game, {"op": "status", "players": players}, now)

    def test_friend_shows_game_name_and_where(self):
        self.report("nhl17", [{"account": "50", "version": "1.00", "status": "online"}])
        where = {"place": "be_a_pro", "label": "Be A Pro"}
        self.act(self.bob, "nhl17", {"op": "state", "where": where})
        bob = self.player(self.ann, {"op": "state"})["friends"][0]
        self.assertEqual({k: bob[k] for k in ("status", "game", "gameName", "version", "where")},
                         {"status": "online", "game": "nhl17", "gameName": "BobSeventeen", "version": "1.00",
                          "where": where})
        self.assertEqual(self.player(self.ann, {"op": "state"}, now=NOW + STATUS_TTL + 1)["friends"][0]["status"],
                         "offline")

    def test_match_score(self):
        self.report("nhl20", [{"account": "2", "version": "1.00", "status": "match"}])
        where = {"place": "online_versus_match", "home": "TOR", "away": "MTL", "homeScore": 2, "awayScore": 1,
                 "period": "2nd", "clock": "12:31"}
        self.act(self.bob, "nhl20", {"op": "state", "where": where})
        self.assertEqual(self.player(self.ann, {"op": "state"})["friends"][0]["where"], where)
        self.act(self.bob, "nhl20", {"op": "state", "where": {"place": "x", "homeScore": 100}}, expect=400)


class Directory(Harness):
    """The launcher's friends list: everyone online now, every registered player, "in the launcher"."""

    def setUp(self):
        super().setUp()
        self.ann, self.bob, self.cat, self.dan = (self.register(n) for n in ("Ann", "Bob", "Cat", "Dan"))
        self.befriend(self.ann, self.bob)
        self.link(self.cat, "nhl17", "7", "CatSeventeen")

    def test_launcher_presence(self):
        self.player(self.bob, {"op": "players", "launcher": True})
        self.assertEqual(self.player(self.ann, {"op": "state"})["friends"][0]["status"], "launcher")
        # A game wins over the launcher.
        self.link(self.bob, "nhl17", "8", "BobSeventeen")
        self.server("nhl17", {"op": "status", "players": [{"account": "8", "version": "1.00", "status": "online"}]})
        self.assertEqual(self.player(self.ann, {"op": "state"})["friends"][0]["game"], "nhl17")
        # Closing the launcher, or not hearing from it, is offline.
        self.player(self.bob, {"op": "players", "launcher": False}, now=NOW + 1)
        self.assertEqual(self.player(self.ann, {"op": "state"}, now=NOW + STATUS_TTL + 1)["friends"][0]["status"], "offline")
        self.player(self.bob, {"op": "players", "launcher": True}, now=NOW + 100)
        self.assertEqual(self.player(self.ann, {"op": "state"}, now=NOW + 100 + LAUNCHER_TTL + 1)["friends"][0]["status"],
                         "offline")

    def test_last_seen(self):
        def friend(now):
            return self.player(self.ann, {"op": "state"}, now=now)["friends"][0]

        self.assertNotIn("lastSeen", friend(NOW))  # Bob was never online
        self.player(self.bob, {"op": "players", "launcher": True})
        self.assertNotIn("lastSeen", friend(NOW))  # online now
        self.player(self.bob, {"op": "players", "launcher": False}, now=NOW + 10)
        self.assertEqual((friend(NOW + 5000)["status"], friend(NOW + 5000)["lastSeen"]), ("offline", NOW + 10))
        # A game counts too, for the list of everyone, search and requests.
        self.server("nhl17", {"op": "status", "players": [{"account": "7", "version": "1.00", "status": "match"}]},
                    now=NOW + 20)
        later = NOW + 5000
        self.player(self.ann, {"op": "request", "peer": self.cat["id"]}, now=later)
        everyone = {p["name"]: p.get("lastSeen") for p in self.player(self.ann, {"op": "players"}, now=later)["players"]}
        self.assertEqual(everyone, {"Cat": NOW + 20, "Dan": None})
        self.assertEqual(self.player(self.ann, {"op": "search", "query": "cat"}, now=later)["players"][0]["lastSeen"], NOW + 20)
        self.assertEqual(self.player(self.ann, {"op": "state"}, now=later)["outgoing"][0]["lastSeen"], NOW + 20)
        # Asking for the list alone (a game's panel) is not being online.
        self.player(self.bob, {"op": "players"}, now=later)
        self.assertEqual(friend(later)["lastSeen"], NOW + 10)

    def test_online_and_everyone(self):
        self.server("nhl17", {"op": "status", "players": [{"account": "7", "version": "1.00", "status": "match"}]})
        self.player(self.dan, {"op": "players", "launcher": True})
        self.player(self.ann, {"op": "request", "peer": self.dan["id"]})
        answer = self.player(self.ann, {"op": "players", "launcher": True})
        # Bob is a friend (in state, not here); Cat plays (first), Dan is in the launcher.
        self.assertEqual([(p["name"], p["status"], p["relation"]) for p in answer["online"]],
                         [("Cat", "match", "none"), ("Dan", "launcher", "sent")])
        self.assertEqual(answer["online"][0]["gameName"], "CatSeventeen")
        self.assertEqual(answer["online"][0]["links"], [{"game": "nhl17", "name": "CatSeventeen"}])
        self.assertEqual((answer["players"], answer["total"], answer["registered"]), ([], 0, 4))
        # Dan sees Ann's request; once both are offline they are in "players".
        dan = self.player(self.dan, {"op": "players"}, now=NOW + LAUNCHER_TTL + 1)
        self.assertEqual([(p["name"], p["relation"]) for p in dan["players"]],
                         [("Ann", "received"), ("Bob", "none"), ("Cat", "none")])
        # Blocks hide both ways.
        self.player(self.cat, {"op": "block", "peer": self.dan["id"]})
        dan = self.player(self.dan, {"op": "players"}, now=NOW + LAUNCHER_TTL + 1)
        self.assertEqual([p["name"] for p in dan["players"]], ["Ann", "Bob"])

    def test_linked_accounts(self):
        # Every linked game account, beyond the page, the asker's own and blocked players included.
        self.link(self.ann, "nhl27", "1", "AnnTwentySeven")
        self.link(self.dan, "nhl27", "4", "DanTwentySeven")
        self.player(self.dan, {"op": "block", "peer": self.ann["id"]})
        for i in range(PLAYERS_PAGE + 5):
            self.register(f"P{i:03d}")
        late = self.register("Zed")
        self.link(late, "nhl17", "9", "ZedSeventeen")
        answer = self.player(self.ann, {"op": "players"})
        self.assertNotIn("Zed", [p["name"] for p in answer["players"]])
        self.assertEqual(answer["linked"], [{"game": "nhl17", "name": "CatSeventeen"},
                                            {"game": "nhl17", "name": "ZedSeventeen"},
                                            {"game": "nhl27", "name": "AnnTwentySeven"},
                                            {"game": "nhl27", "name": "DanTwentySeven"}])
        self.assertEqual(self.player(self.ann, {"op": "players", "game": "nhl17"})["linked"],
                         [{"game": "nhl17", "name": "CatSeventeen"}, {"game": "nhl17", "name": "ZedSeventeen"}])
        self.assertNotIn("linked", self.player(self.ann, {"op": "players", "offset": PLAYERS_PAGE}))

    def test_pages_and_checks(self):
        for i in range(PLAYERS_PAGE + 5):
            self.register(f"P{i:03d}")
        first = self.player(self.ann, {"op": "players"})
        self.assertEqual((len(first["players"]), first["total"]), (PLAYERS_PAGE, PLAYERS_PAGE + 7))
        second = self.player(self.ann, {"op": "players", "offset": PLAYERS_PAGE})
        self.assertEqual(len(second["players"]), 7)
        self.assertFalse({p["id"] for p in first["players"]} & {p["id"] for p in second["players"]})
        for bad in ({"launcher": "yes"}, {"offset": -1}, {"offset": 1.5}, {"other": 1}):
            self.player(self.ann, {"op": "players", **bad}, expect=400)
        # A game server cannot say a player has the launcher open.
        self.link(self.ann, "nhl17", "1", "AnnSeventeen")
        self.act(self.ann, "nhl17", {"op": "players", "launcher": True}, expect=400)
        self.assertIn("online", self.act(self.ann, "nhl17", {"op": "players"}))

    def test_one_game(self):
        # Ann (asker) and Bob (her friend) play NHL 27; Cat plays NHL 17 only; Dan plays both.
        self.link(self.ann, "nhl27", "1", "AnnTwentySeven")
        self.link(self.bob, "nhl27", "2", "BobTwentySeven")
        self.link(self.dan, "nhl27", "4", "DanTwentySeven")
        self.link(self.dan, "nhl17", "8", "DanSeventeen")
        eve = self.register("Eve")
        self.link(eve, "nhl27", "5", "EveTwentySeven")
        answer = self.player(self.ann, {"op": "players", "game": "nhl27"})
        self.assertEqual((answer["registered"], answer["onlineTotal"], answer["inGame"]), (4, 0, 0))
        self.assertEqual([(p["name"], p["gameName"]) for p in answer["players"]],
                         [("Dan", "DanTwentySeven"), ("Eve", "EveTwentySeven")])
        # Bob in NHL 27, Dan in NHL 17, Eve in the launcher: counts include the friend; Dan (elsewhere)
        # carries his NHL 27 name.
        self.server("nhl27", {"op": "status", "players": [{"account": "2", "version": "1.03", "status": "online"}]})
        self.server("nhl17", {"op": "status", "players": [{"account": "8", "version": "1.00", "status": "online"},
                                                          {"account": "7", "version": "1.00", "status": "online"}]})
        self.player(eve, {"op": "players", "launcher": True})
        answer = self.player(self.ann, {"op": "players", "game": "nhl27"})
        self.assertEqual((answer["onlineTotal"], answer["inGame"], answer["onlineCount"]), (3, 1, 2))
        self.assertEqual([(p["name"], p["status"], p.get("nameIn")) for p in answer["online"]],
                         [("Dan", "online", "DanTwentySeven"), ("Eve", "launcher", "EveTwentySeven")])
        self.assertEqual((answer["players"], answer["total"]), ([], 0))
        # Through the NHL 27 server too; an unknown game is refused.
        self.assertEqual(self.act(self.ann, "nhl27", {"op": "players", "game": "nhl27"})["registered"], 4)
        self.player(self.ann, {"op": "players", "game": "nhl99"}, expect=400)

    def test_cannot_challenge_a_friend_in_the_launcher(self):
        self.link(self.ann, "nhl17", "1", "AnnSeventeen")
        self.server("nhl17", {"op": "status", "players": [{"account": "1", "version": "1.00", "status": "online"}]})
        self.player(self.bob, {"op": "players", "launcher": True})
        answer = self.act(self.ann, "nhl17", {"op": "challenge", "peer": self.bob["id"], "mode": "versus"}, expect=409)
        self.assertIn("launcher", answer["error"])


class Challenges(Harness):
    def setUp(self):
        super().setUp()
        self.ann, self.bob = self.register("Ann"), self.register("Bob")
        self.befriend(self.ann, self.bob)
        self.link(self.ann, "nhl20", "1", "AnnTwenty")
        self.link(self.bob, "nhl20", "2", "BobTwenty")

    def report(self, bob_version="1.00", bob_status="versus", now=NOW):
        self.server("nhl20", {"op": "status", "players": [
            {"account": "1", "version": "1.00", "status": "online"},
            {"account": "2", "version": bob_version, "status": bob_status}]}, now)

    def test_team_slots_are_exclusive_and_cancel_together(self):
        cid, dan = self.register("Cid"), self.register("Dan")
        self.befriend(self.ann, cid)
        self.befriend(self.bob, dan)
        for i, player in enumerate((self.ann, self.bob, cid, dan), 1):
            self.link(player, "nhl17", str(i), "Ice" + str(i))
        self.server("nhl17", {"op": "status", "players": [
            {"account": str(i), "version": "01.00", "teamInvites": True} for i in range(1, 5)]})
        for mode in ("dropin2", "otp2"):
            result = self.act(self.ann, "nhl17", {"op": "challenge", "peer": self.bob["id"], "mode": mode})
            answer = {"op": "challenge_respond", "id": result["id"], "accept": True}
            self.act(self.bob, "nhl17", answer)
            invite = {"op": "challenge_teammate", "id": result["id"], "peer": cid["id"]}
            self.act(dan, "nhl17", invite, expect=409)
            self.act(self.ann, "nhl17", invite)
            self.act(self.bob, "nhl17", invite, expect=409)
            self.act(self.bob, "nhl17", dict(invite, peer=dan["id"]))
            self.act(cid, "nhl17", answer)
            self.assertEqual(self.server("nhl17", {"op": "challenges"})["challenges"][0]["teams"], [["1", "3"], ["2"]])
            self.act(dan, "nhl17", answer)
            self.assertEqual(self.server("nhl17", {"op": "challenges"})["challenges"][0]["teams"], [["1", "3"], ["2", "4"]])
            self.act(cid, "nhl17", {"op": "challenge_cancel", "id": result["id"]})
            self.assertFalse(self.server("nhl17", {"op": "challenges"})["challenges"])

    def test_team_invites_on_the_update(self):
        for i, player in enumerate((self.ann, self.bob), 1):
            self.link(player, "nhl17", str(i), "Ice" + str(i))
        invite = {"op": "challenge", "peer": self.bob["id"], "mode": "dropin"}
        for versions, answer in ((("01.08", "01.00"), 409), (("01.08", "01.08"), 200)):
            self.server("nhl17", {"op": "status", "players": [
                {"account": str(i), "version": version, "teamInvites": True}
                for i, version in enumerate(versions, 1)]})
            result = self.act(self.ann, "nhl17", invite, expect=answer)
        self.act(self.bob, "nhl17", {"op": "challenge_respond", "id": result["id"], "accept": True})

    def test_teammate_decline_expiry_and_block_release_both_captains(self):
        cid = self.register("Cid")
        self.befriend(self.ann, cid)
        for i, player in enumerate((self.ann, self.bob, cid), 1):
            self.link(player, "nhl17", str(i), "Ice" + str(i))
        self.server("nhl17", {"op": "status", "players": [
            {"account": str(i), "version": "01.00", "teamInvites": True} for i in range(1, 4)]})
        for action in ("decline", "block", "expire"):
            result = self.act(self.ann, "nhl17", {"op": "challenge", "peer": self.bob["id"], "mode": "otp2"})
            answer = {"op": "challenge_respond", "id": result["id"], "accept": True}
            self.act(self.bob, "nhl17", answer)
            self.act(self.ann, "nhl17", {"op": "challenge_teammate", "id": result["id"], "peer": cid["id"]})
            state = self.act(cid, "nhl17", {"op": "state"})
            card = next(c for c in state["challenges"] if c["id"] == result["id"])
            self.assertTrue(card["teammate"] and card["incoming"])
            self.assertEqual(card["state"], "pending")
            now = NOW
            if action == "decline":
                self.act(cid, "nhl17", dict(answer, accept=False))
            elif action == "expire":
                now += CHALLENGE_PENDING_TTL + 1
            else:
                self.act(cid, "nhl17", answer)
                self.player(self.bob, {"op": "block", "peer": cid["id"]})
                self.player(self.bob, {"op": "unblock", "peer": cid["id"]})
            self.assertFalse(self.server("nhl17", {"op": "challenges"}, now=now)["challenges"])

    def test_base_team_invites_require_two_current_panels(self):
        self.link(self.ann, "nhl17", "1", "AnnIce")
        self.link(self.bob, "nhl17", "2", "BobIce")
        players = [{"account": str(i), "version": "01.00", "teamInvites": i == 1} for i in (1, 2)]

        def report():
            self.server("nhl17", {"op": "status", "players": players})

        report()
        invite = {"op": "challenge", "peer": self.bob["id"], "mode": "otp"}
        self.act(self.ann, "nhl17", invite, expect=409)
        players[1]["teamInvites"] = True
        report()
        for mode in ("otp", "dropin"):
            result = self.act(self.ann, "nhl17", dict(invite, mode=mode))
            answer = {"op": "challenge_respond", "id": result["id"], "accept": True}
            self.act(self.bob, "nhl17", dict(invite, peer=self.ann["id"], mode="versus"), expect=409)
            players[1]["teamInvites"] = False
            report()
            self.act(self.bob, "nhl17", answer, expect=409)
            players[1]["teamInvites"] = True
            report()
            self.act(self.bob, "nhl17", answer)
            accepted, = self.server("nhl17", {"op": "challenges"})["challenges"]
            self.assertEqual(accepted["mode"], mode)
            self.server("nhl17", {"op": "challenge_matched", "id": result["id"]})
        players[1].update(status="match", mode="dropin")
        report()
        friend, = self.act(self.ann, "nhl17", {"op": "state"})["friends"]
        self.assertEqual(friend["mode"], "dropin")

    def test_custom_versus_requires_current_clients_and_routes_to_versus(self, version="01.00"):
        self.link(self.ann, "nhl17", "1", "AnnIce")
        self.link(self.bob, "nhl17", "2", "BobIce")
        self.server("nhl17", {"op": "status", "players": [
            {"account": str(i), "version": version} for i in (1, 2)]})
        invite = {"op": "challenge", "peer": self.bob["id"], "mode": "custom"}
        poll = {"op": "state", "customInvites": True}
        self.act(self.ann, "nhl17", poll)
        self.act(self.ann, "nhl17", invite, expect=409)
        self.act(self.bob, "nhl17", poll)
        result = self.act(self.ann, "nhl17", invite)
        self.assertEqual(self.act(self.bob, "nhl17", poll)["challenges"][0]["mode"], "custom")
        answer = {"op": "challenge_respond", "id": result["id"], "accept": True}
        self.act(self.ann, "nhl17", {"op": "state"})
        self.act(self.bob, "nhl17", answer, expect=409)
        self.act(self.ann, "nhl17", poll)
        self.act(self.bob, "nhl17", answer)
        pair, = self.server("nhl17", {"op": "challenges"})["challenges"]
        self.assertEqual((pair["mode"], pair["custom"]), ("versus", True))

    def test_custom_versus_on_the_update(self):
        self.test_custom_versus_requires_current_clients_and_routes_to_versus("01.08")

    def test_nhl20_unranked_mode(self):
        self.report()
        challenge = self.act(self.ann, "nhl20", {"op": "challenge", "peer": self.bob["id"], "mode": "unranked"})["id"]
        self.act(self.bob, "nhl20", {"op": "challenge_respond", "id": challenge, "accept": True})
        self.assertEqual([c["mode"] for c in self.server("nhl20", {"op": "challenges"})["challenges"]], ["unranked"])
        self.act(self.ann, "nhl20", {"op": "look", "modes": ["unranked"]})
        self.assertEqual(self.player(self.ann, {"op": "state"})["myPost"]["modes"], ["unranked"])
        self.assertIn({"game": "nhl20", "activities": ["versus"], "modes": ["competitive", "casual", "unranked"]},
                      self.player(self.ann, {"op": "state"})["lookGames"])
        # A game server may report a player searching in it. Unknown modes stay refused.
        self.server("nhl20", {"op": "status", "players": [
            {"account": "1", "version": "1.00", "status": "searching", "mode": "unranked"}]})
        self.act(self.ann, "nhl20", {"op": "challenge", "peer": self.bob["id"], "mode": "shootout"}, expect=400)

    def test_nhl19(self):
        self.link(self.ann, "nhl19-overtime", "191", "AnnOT")
        self.link(self.bob, "nhl19-overtime", "192", "BobOT")
        self.server("nhl19-overtime", {"op": "status", "players": [
            {"account": "191", "version": "1.60"}, {"account": "192", "version": "1.60"}]})
        # An outside server with a limited key, as NHL 24.
        self.assertEqual(self.act(self.ann, "nhl19-overtime", {"op": "state"}), {"linked": True})
        friend = self.player(self.ann, {"op": "state"})["friends"][0]
        self.assertEqual((friend["game"], friend["gameName"]), ("nhl19-overtime", "BobOT"))
        # No match posts until the NHL 19 server can pair the players who answer them.
        self.player(self.ann, {"op": "look", "game": "nhl19-overtime"}, expect=400)
        self.act(self.ann, "nhl19-overtime", {"op": "challenge", "peer": self.bob["id"], "mode": "casual"}, expect=400)
        challenge = self.act(self.ann, "nhl19-overtime", {"op": "challenge", "peer": self.bob["id"], "mode": "versus"})["id"]
        self.player(self.bob, {"op": "challenge_respond", "id": challenge, "accept": True})
        self.assertEqual(self.server("nhl19-overtime", {"op": "challenges"})["challenges"],
                         [{"id": challenge, "sender": "191", "recipient": "192", "version": "1.60", "mode": "versus"}])

    def test_nhl24(self):
        self.link(self.ann, "nhl24-icehouse", "241", "AnnIce")
        self.link(self.bob, "nhl24-icehouse", "242", "BobIce")
        self.server("nhl24-icehouse", {"op": "status", "players": [
            {"account": "241", "version": "1.00"}, {"account": "242", "version": "1.00"}]})
        # An outside server: friends and answers to invites come from the PC, not through the server.
        self.assertEqual(self.act(self.ann, "nhl24-icehouse", {"op": "state"}), {"linked": True})
        friend = self.player(self.ann, {"op": "state"})["friends"][0]
        self.assertEqual((friend["game"], friend["gameName"]), ("nhl24-icehouse", "BobIce"))
        # No match posts until the NHL 24 server can pair the players who answer them.
        self.assertNotIn("nhl24-icehouse", [g["game"] for g in self.player(self.ann, {"op": "state"})["lookGames"]])
        self.player(self.ann, {"op": "look", "game": "nhl24-icehouse"}, expect=400)
        self.act(self.ann, "nhl24-icehouse", {"op": "look"}, expect=403)
        self.act(self.ann, "nhl24-icehouse", {"op": "challenge", "peer": self.bob["id"], "mode": "casual"}, expect=400)
        challenge = self.act(self.ann, "nhl24-icehouse", {"op": "challenge", "peer": self.bob["id"], "mode": "versus"})["id"]
        self.act(self.bob, "nhl24-icehouse", {"op": "challenge_respond", "id": challenge, "accept": True}, expect=403)
        self.player(self.bob, {"op": "challenge_respond", "id": challenge, "accept": True})
        self.assertEqual(self.server("nhl24-icehouse", {"op": "challenges"})["challenges"],
                         [{"id": challenge, "sender": "241", "recipient": "242", "version": "1.00", "mode": "versus"}])

    def test_challenge_flow(self):
        self.report()
        challenge = self.act(self.ann, "nhl20", {"op": "challenge", "peer": self.bob["id"], "mode": "casual"})["id"]
        received = self.act(self.bob, "nhl20", {"op": "state"})["challenges"][0]
        self.assertEqual((received["incoming"], received["name"], received["state"], received["game"]),
                         (True, "Ann", "pending", "nhl20"))
        self.assertEqual(self.server("nhl20", {"op": "challenges"})["challenges"], [])
        self.act(self.bob, "nhl20", {"op": "challenge_respond", "id": challenge, "accept": True})
        later = self.act(self.ann, "nhl20", {"op": "state"}, now=NOW + 300)["challenges"]
        self.assertEqual([(c["id"], c["state"]) for c in later], [(challenge, "accepted")])
        self.assertEqual(self.server("nhl20", {"op": "challenges"})["challenges"],
                         [{"id": challenge, "sender": "1", "recipient": "2", "version": "1.00", "mode": "casual"}])
        self.server("nhl20", {"op": "challenge_matched", "id": challenge})
        self.assertEqual(self.server("nhl20", {"op": "challenges"})["challenges"], [])

    def test_challenge_rules(self):
        peer = self.bob["id"]
        self.server("nhl20", {"op": "status", "players": [{"account": "1", "version": "1.00", "status": "online"}]})
        self.act(self.ann, "nhl20", {"op": "challenge", "peer": peer, "mode": "casual"}, expect=409)  # offline
        self.report(bob_version="1.08")
        self.act(self.ann, "nhl20", {"op": "challenge", "peer": peer, "mode": "casual"}, expect=409)  # other version
        self.report(bob_status="match")
        self.act(self.ann, "nhl20", {"op": "challenge", "peer": peer, "mode": "casual"}, expect=409)  # in a match
        self.report()
        self.act(self.ann, "nhl20", {"op": "challenge", "peer": peer, "mode": "versus"}, expect=400)  # not a NHL 20 mode
        self.player(self.ann, {"op": "challenge", "peer": peer, "mode": "casual"}, expect=409)  # not from the launcher
        challenge = self.act(self.ann, "nhl20", {"op": "challenge", "peer": peer, "mode": "casual"})["id"]
        self.report(now=NOW + CHALLENGE_PENDING_TTL + 1)
        self.act(self.bob, "nhl20", {"op": "challenge_respond", "id": challenge, "accept": True},
                 now=NOW + CHALLENGE_PENDING_TTL + 1, expect=404)

    def test_crossed_challenges_accept(self):
        self.report(bob_status="online")
        first = self.act(self.ann, "nhl20", {"op": "challenge", "peer": self.bob["id"], "mode": "casual"})["id"]
        reply = self.act(self.bob, "nhl20", {"op": "challenge", "peer": self.ann["id"], "mode": "casual"})
        self.assertEqual(reply["id"], first)
        self.assertEqual(self.server("nhl20", {"op": "challenges"})["challenges"][0]["id"], first)

    def test_no_challenges_across_games(self):
        """Friends in different games cannot challenge each other (no cross-game play yet)."""
        self.link(self.bob, "nhl17", "50", "BobSeventeen")
        self.server("nhl20", {"op": "status", "players": [{"account": "1", "version": "1.00", "status": "online"}]})
        self.server("nhl17", {"op": "status", "players": [{"account": "50", "version": "1.00", "status": "online"}]})
        status, value = self.service.handle(sign_envelope("server", "nhl20", KEYS["nhl20"], {
            "op": "act", "account": "1", "request": {"op": "challenge", "peer": self.bob["id"], "mode": "casual"}},
            NOW), NOW)
        self.assertEqual((status, value["error"]), (409, "Bob is playing another game."))
        self.act(self.bob, "nhl17", {"op": "challenge", "peer": self.ann["id"], "mode": "versus"}, expect=409)
        self.assertEqual(self.player(self.ann, {"op": "state"})["challenges"], [])

    def stranger(self, name="Cid", account="3"):
        """A player who is nobody's friend, in NHL 20 like Ann and Bob."""
        who = self.register(name)
        self.link(who, "nhl20", account, name + "Twenty")
        self.server("nhl20", {"op": "status", "players": [
            {"account": str(i), "version": "1.00", "status": "online"} for i in range(1, int(account) + 1)]})
        return who

    def test_invite_players_who_are_not_friends(self):
        cid = self.stranger()
        listed = next(p for p in self.player(self.ann, {"op": "players", "game": "nhl20"})["online"] if p["name"] == "Cid")
        self.assertTrue(listed["canInvite"])
        self.assertTrue(self.player(self.ann, {"op": "search", "query": "cid"})["players"][0]["canInvite"])
        invite = {"op": "challenge", "peer": cid["id"], "mode": "casual"}
        challenge = self.act(self.ann, "nhl20", invite)["id"]
        card = self.act(cid, "nhl20", {"op": "state"})["challenges"][0]
        self.assertEqual((card["name"], card["incoming"], card["peerFriend"]), ("Ann", True, False))
        self.act(cid, "nhl20", {"op": "challenge_respond", "id": challenge, "accept": True})
        pair, = self.server("nhl20", {"op": "challenges"})["challenges"]
        self.assertEqual((pair["sender"], pair["recipient"]), ("1", "3"))
        self.server("nhl20", {"op": "challenge_matched", "id": challenge})
        # A challenge between friends says so.
        self.act(self.ann, "nhl20", dict(invite, peer=self.bob["id"]))
        self.assertTrue(self.act(self.bob, "nhl20", {"op": "state"})["challenges"][0]["peerFriend"])

    def test_invites_from_friends_only(self):
        cid = self.stranger()
        self.assertTrue(self.player(cid, {"op": "state"})["self"]["openInvites"])  # on by default
        self.assertFalse(self.player(cid, {"op": "invite_settings", "open": False})["openInvites"])
        self.assertFalse(self.player(cid, {"op": "state"})["self"]["openInvites"])
        self.assertTrue(self.player(cid, {"op": "state"})["self"]["openChat"])  # a setting of its own
        listed = next(p for p in self.player(self.ann, {"op": "players", "game": "nhl20"})["online"] if p["name"] == "Cid")
        self.assertFalse(listed["canInvite"])
        invite = {"op": "challenge", "peer": cid["id"], "mode": "casual"}
        self.act(self.ann, "nhl20", invite, expect=403)
        # Cid may still invite Ann, who may answer with an invite of her own.
        theirs = self.act(cid, "nhl20", dict(invite, peer=self.ann["id"]))["id"]
        self.assertEqual(self.act(self.ann, "nhl20", invite)["id"], theirs)
        self.act(self.ann, "nhl20", {"op": "challenge_cancel", "id": theirs})
        self.befriend(self.ann, cid)
        self.act(self.ann, "nhl20", invite)
        self.player(cid, {"op": "invite_settings", "open": 1}, expect=400)

    def test_blocked_and_declined_strangers(self):
        cid = self.stranger()
        invite = {"op": "challenge", "peer": cid["id"], "mode": "casual"}
        challenge = self.act(self.ann, "nhl20", invite)["id"]
        self.act(cid, "nhl20", {"op": "challenge_respond", "id": challenge, "accept": False})
        self.act(self.ann, "nhl20", invite, expect=429)  # not again right after a no
        later = NOW + service.DECLINED_WAIT + 1
        self.server("nhl20", {"op": "status", "players": [
            {"account": str(i), "version": "1.00", "status": "online"} for i in (1, 2, 3)]}, later)
        challenge = self.act(self.ann, "nhl20", invite, now=later)["id"]
        self.player(cid, {"op": "block", "peer": self.ann["id"]}, now=later)  # blocking ends the invite
        self.act(cid, "nhl20", {"op": "challenge_respond", "id": challenge, "accept": True}, now=later, expect=404)
        self.act(self.ann, "nhl20", invite, now=later, expect=403)
        # A friend who declined may be asked again at once.
        friendly = dict(invite, peer=self.bob["id"])
        challenge = self.act(self.ann, "nhl20", friendly, now=later)["id"]
        self.act(self.bob, "nhl20", {"op": "challenge_respond", "id": challenge, "accept": False}, now=later)
        self.act(self.ann, "nhl20", friendly, now=later)

    def test_invites_to_strangers_are_limited(self):
        cid, dan = self.stranger("Cid", "3"), self.stranger("Dan", "4")
        before, service.NEW_INVITES_PER_HOUR = service.NEW_INVITES_PER_HOUR, 1
        self.addCleanup(setattr, service, "NEW_INVITES_PER_HOUR", before)
        invite = {"op": "challenge", "peer": cid["id"], "mode": "casual"}
        self.act(self.ann, "nhl20", invite)
        self.act(self.ann, "nhl20", invite)  # the same player again does not count twice
        self.act(self.ann, "nhl20", dict(invite, peer=dan["id"]), expect=429)
        self.act(self.ann, "nhl20", dict(invite, peer=self.bob["id"]))  # friends are not counted

    def test_teammate_who_is_not_a_friend(self):
        cid = self.register("Cid")
        for i, player in enumerate((self.ann, self.bob, cid), 1):
            self.link(player, "nhl17", str(i), "Ice" + str(i))
        self.server("nhl17", {"op": "status", "players": [
            {"account": str(i), "version": "01.00", "teamInvites": True} for i in range(1, 4)]})
        challenge = self.act(self.ann, "nhl17", {"op": "challenge", "peer": self.bob["id"], "mode": "otp2"})["id"]
        self.act(self.bob, "nhl17", {"op": "challenge_respond", "id": challenge, "accept": True})
        invite = {"op": "challenge_teammate", "id": challenge, "peer": cid["id"]}
        self.player(cid, {"op": "invite_settings", "open": False})
        self.act(self.ann, "nhl17", invite, expect=403)
        self.player(cid, {"op": "invite_settings", "open": True})
        self.act(self.ann, "nhl17", invite)
        self.act(cid, "nhl17", {"op": "challenge_respond", "id": challenge, "accept": True})
        self.assertEqual(self.server("nhl17", {"op": "challenges"})["challenges"][0]["teams"], [["1", "3"], ["2"]])


class OutsideServer(Harness):
    """A game whose server CrossCrease does not run: its key links, reports and pairs, nothing more."""
    GAME = "nhl99-outside"

    def setUp(self):
        for target, value in (("GAMES", service.GAMES + (self.GAME,)),
                              ("MODES", {**service.MODES, self.GAME: ("versus",)})):
            patch = mock.patch.object(service, target, value)
            patch.start()
            self.addCleanup(patch.stop)
        super().setUp()
        self.service.server_keys[self.GAME] = "outside-key"
        self.ann, self.bob = self.register("Ann"), self.register("Bob")
        self.link(self.ann, self.GAME, "1", "AnnOut")
        self.link(self.bob, self.GAME, "2", "BobOut")
        self.link(self.ann, "nhl17", "17", "Ann17")
        self.link(self.bob, "nhl17", "18", "Bob17")
        self.befriend(self.ann, self.bob)

    def server(self, game, data, now=NOW, expect=200, key=None):
        return super().server(game, data, now, expect, key or {**KEYS, self.GAME: "outside-key"}[game])

    def report(self, *accounts):
        self.server(self.GAME, {"op": "status", "players": [{"account": a, "version": "1.60"} for a in accounts]})

    def test_own_servers_are_exactly_ours(self):
        self.assertEqual(service.OWN_SERVERS, ("nhl17", "nhl20", "nhl27"))

    def test_state_says_only_linked(self):
        self.player(self.bob, {"op": "send", "peer": self.ann["id"], "text": "private hello", "nonce": "abcdefgh1"})
        self.assertEqual(self.act(self.ann, self.GAME, {"op": "state"}), {"linked": True})
        for extra in ({"peer": self.bob["id"]}, {"after": 0}, {"room": 1}, {"customInvites": True}):
            self.act(self.ann, self.GAME, {"op": "state", **extra}, expect=400)
        answer = self.server(self.GAME, {"op": "act", "account": "77", "request": {"op": "state"}}, expect=404)
        self.assertEqual((answer["notLinked"], answer["account"]), (True, "77"))

    def test_every_other_operation_is_refused(self):
        peer = {"peer": self.bob["id"]}
        requests = {"send": {**peer, "text": "as Ann", "nonce": "abcdefgh1"}, "remove": peer, "block": peer,
                    "search": {"query": "Bob"}, "players": {}, "chat_settings": {"open": False}}
        for op in sorted(set(service.SHAPES) - {"state", "challenge"}):
            self.act(self.ann, self.GAME, {"op": op, **requests.get(op, {})}, expect=403)
        self.act(self.ann, self.GAME, {"op": "nonsense"}, expect=400)
        # Nothing happened: still friends, no message, chat still open.
        state = self.player(self.ann, {"op": "state", "peer": self.bob["id"]})
        self.assertEqual(([f["id"] for f in state["friends"]], state["messages"], state["self"]["openChat"]),
                         ([self.bob["id"]], [], True))

    def test_link_cannot_make_friends(self):
        cat = self.register("Cat")
        ticket = self.player(cat, {"op": "ticket", "game": self.GAME, "account": "3"})["ticket"]
        data = {"op": "link", "ticket": ticket, "account": "3", "name": "CatOut"}
        self.server(self.GAME, {**data, "friends": ["1"]}, expect=403)
        self.assertEqual(self.player(cat, {"op": "state"})["self"]["links"], [])
        self.server(self.GAME, {**data, "friends": []})  # the refused try did not use up the ticket
        self.assertEqual(self.player(cat, {"op": "state"})["friends"], [])

    def test_ticket_layout(self):
        """Outside servers read the ID from the ticket (ICEHOUSE signs its players in this way): tell them first."""
        answer = self.player(self.ann, {"op": "ticket", "game": self.GAME, "account": "made-from-the-id"})
        identity, game, account, expires, nonce, signature = answer["ticket"].split(".")
        self.assertEqual((identity, game, account, expires),
                         (self.ann["id"], self.GAME, "made-from-the-id", str(answer["expires"])))
        self.assertRegex(nonce, "^[0-9a-f]{16}$")
        self.assertRegex(signature, "^[0-9a-f]{64}$")

    def test_status_and_place_reach_friends(self):
        self.report("1")
        self.act(self.ann, self.GAME, {"op": "state", "where": {"place": "menu", "label": "Main menu"}})
        self.act(self.ann, self.GAME, {"op": "state", "where": {"place": "NOT VALID"}}, expect=400)
        friend = self.act(self.bob, "nhl17", {"op": "state"})["friends"][0]
        self.assertEqual((friend["game"], friend["gameName"], friend["where"]["label"]),
                         (self.GAME, "AnnOut", "Main menu"))

    def test_invite_from_the_game_answered_on_the_pc(self):
        invite = {"op": "challenge", "peer": self.bob["id"], "mode": "versus"}
        self.act(self.ann, self.GAME, invite, expect=409)  # not in the game
        self.report("1", "2")
        challenge = self.act(self.ann, self.GAME, invite)["id"]
        self.act(self.bob, self.GAME, {"op": "challenge_respond", "id": challenge, "accept": True}, expect=403)
        self.assertEqual(self.player(self.bob, {"op": "state"})["challenges"][0]["id"], challenge)
        self.player(self.bob, {"op": "challenge_respond", "id": challenge, "accept": True})
        self.assertEqual(self.server("nhl17", {"op": "challenges"})["challenges"], [])
        self.assertEqual(self.server(self.GAME, {"op": "challenges"})["challenges"],
                         [{"id": challenge, "sender": "1", "recipient": "2", "version": "1.60", "mode": "versus"}])
        self.server(self.GAME, {"op": "challenge_matched", "id": challenge})
        self.assertEqual(self.server(self.GAME, {"op": "challenges"})["challenges"], [])

    def test_chat_with_other_games_from_the_pc(self):
        self.player(self.ann, {"op": "send", "peer": self.bob["id"], "text": "from outside", "nonce": "abcdefgh1"})
        self.act(self.bob, "nhl17", {"op": "send", "peer": self.ann["id"], "text": "from NHL 17", "nonce": "abcdefgh2"})
        for messages in (self.player(self.ann, {"op": "state", "peer": self.bob["id"]})["messages"],
                         self.act(self.bob, "nhl17", {"op": "state", "peer": self.ann["id"]})["messages"]):
            self.assertEqual([m["text"] for m in messages], ["from outside", "from NHL 17"])


class PasswordTests(Harness):
    def test_bcrypt_hash(self):
        stored = service.hash_password("correct horse")
        self.assertTrue(stored.startswith("bcrypt-sha256$$2b$"))
        self.assertTrue(service.check_password("correct horse", stored))
        self.assertFalse(service.check_password("correct horsE", stored))
        self.assertFalse(service.check_password("correct horse", "scrypt$1$2$3$4$5"))
        self.assertFalse(service.check_password("correct horse", ""))
        # Past bcrypt's 72-byte limit the end of a password still counts.
        long = "x" * 100
        self.assertFalse(service.check_password(long + "a", service.hash_password(long + "b")))
        # The same password typed as composed or decomposed Unicode is the same password.
        self.assertTrue(service.check_password("caf\u00e9-p\u00e4ss", service.hash_password("cafe\u0301-pa\u0308ss")))

    def call(self, body, now=NOW):
        return self.service.handle(json.dumps(body), now)

    def test_register_without_password_is_a_one_click_id(self):
        self.assertEqual(self.call({"op": "register", "name": "Zed"})[0], 200)
        self.assertEqual(self.call({"op": "register", "name": "Ann", "password": "short"})[0], 400)
        self.assertEqual(self.call({"op": "register", "name": "Ann", "password": "x" * 129})[0], 400)
        self.assertEqual(self.call({"op": "register", "name": "Ann", "password": "tab\there!"})[0], 400)
        self.assertEqual(self.call({"op": "register", "name": "Ann", "password": "12345678"})[0], 200)

    def test_signin_gives_each_pc_its_own_secret(self):
        ann = self.register("Ann")
        status, pc2 = self.call({"op": "signin", "name": "ann", "password": "correct horse"})
        self.assertEqual(status, 200, pc2)
        self.assertEqual((pc2["id"], pc2["name"]), (ann["id"], "Ann"))
        self.assertNotEqual(pc2["secret"], ann["secret"])
        self.player(ann, {"op": "state"})
        self.player(pc2, {"op": "state"})
        self.assertEqual(self.call({"op": "signin", "name": "Ann", "password": "wrong horse"}),
                         (401, {"error": "Wrong CrossCrease name or password."}))
        self.assertEqual(self.call({"op": "signin", "name": "Nobody", "password": "correct horse"})[0], 401)

    def test_oldest_devices_are_signed_out(self):
        ann = self.register("Ann")
        pcs = [self.call({"op": "signin", "name": "Ann", "password": "correct horse"}, NOW + i)[1] for i in range(11)]
        self.player(pcs[0], {"op": "state"}, NOW + 20, expect=401)
        self.player(pcs[-1], {"op": "state"}, NOW + 20)
        self.player(ann, {"op": "state"}, NOW + 20, expect=401)   # the register secret is a device like the others

    def test_wrong_passwords_are_limited_per_name_and_address(self):
        self.register("Ann")
        signin = lambda password, now, address: self.service.handle(
            json.dumps({"op": "signin", "name": "Ann", "password": password}), now, address=address)[0]
        for i in range(10):
            self.assertEqual(signin("wrong" + str(i) * 4, NOW + i, "203.0.113.9"), 401)
        self.assertEqual(signin("correct horse", NOW + 20, "203.0.113.9"), 429)
        # Someone guessing elsewhere does not lock the owner out.
        self.assertEqual(signin("correct horse", NOW + 20, "198.51.100.7"), 200)
        self.assertEqual(signin("correct horse", NOW + 1000, "203.0.113.9"), 200)

    def test_signout_revokes_only_this_pc(self):
        ann = self.register("Ann")
        pc2 = self.call({"op": "signin", "name": "Ann", "password": "correct horse"})[1]
        self.player(pc2, {"op": "signout"})
        self.player(pc2, {"op": "state"}, expect=401)
        self.player(ann, {"op": "state"})

    def test_current_password_guesses_are_limited(self):
        ann = self.register("Ann")
        for i in range(10):
            self.player(ann, {"op": "password", "old": "guess" + str(i) * 4, "new": "battery staple"}, NOW + i, expect=401)
        self.player(ann, {"op": "password", "old": "correct horse", "new": "battery staple"}, NOW + 20, expect=429)

    def test_password_change_signs_out_every_device(self):
        ann = self.register("Ann")
        pc2 = self.call({"op": "signin", "name": "Ann", "password": "correct horse"})[1]
        self.player(ann, {"op": "password", "old": "wrong horse", "new": "battery staple"}, expect=401)
        new = self.player(ann, {"op": "password", "old": "correct horse", "new": "battery staple"})
        self.player(ann, {"op": "state"}, expect=401)
        self.player(pc2, {"op": "state"}, expect=401)
        self.player({"id": ann["id"], "secret": new["secret"]}, {"op": "state"})
        self.assertEqual(self.call({"op": "signin", "name": "Ann", "password": "battery staple"})[0], 200)
        self.assertEqual(self.call({"op": "signin", "name": "Ann", "password": "correct horse"})[0], 401)

    def test_unlinked_accounts_are_marked(self):
        status, value = self.service.handle(sign_envelope("server", "nhl20", KEYS["nhl20"],
                                                          {"op": "act", "account": "5", "request": {"op": "state"}}, NOW), NOW)
        self.assertEqual((status, value.get("notLinked")), (404, True))
        # Tickets and password changes never go through a game server.
        ann = self.register("Ann")
        self.link(ann, "nhl20", "5", "AnnP")
        self.act(ann, "nhl20", {"op": "password", "old": "correct horse", "new": "battery staple"}, expect=400)
        self.act(ann, "nhl20", {"op": "ticket", "game": "nhl20", "account": "5"}, expect=400)
        self.act(ann, "nhl20", {"op": "signout"}, expect=400)

class OneClickTests(Harness):
    def call(self, body, now=NOW, address="203.0.113.9"):
        return self.service.handle(json.dumps(body), now, address=address)

    def join(self, name="Puck"):
        status, value = self.call({"op": "register", "name": name})
        self.assertEqual(status, 200, value)
        return value

    def test_join_without_password(self):
        puck = self.join()
        state = self.player(puck, {"op": "state"})
        self.assertEqual((state["self"]["name"], state["self"]["hasPassword"]), ("Puck", False))
        # No password means no password sign-in, not an empty one.
        self.assertEqual(self.call({"op": "signin", "name": "Puck", "password": ""})[0], 401)
        self.assertEqual(self.call({"op": "signin", "name": "Puck", "password": "anything at all"})[0], 401)
        self.assertEqual(self.call({"op": "register", "name": "puck"})[0], 409)

    def test_signin_code_for_another_pc(self):
        puck = self.join()
        made = self.player(puck, {"op": "make_code"})
        self.assertRegex(made["code"], r"^[A-Z2-9]{4}-[A-Z2-9]{4}$")
        self.assertEqual(made["expires"], NOW + service.SIGNIN_CODE_TTL)
        # Typed in lower case without the dash still works, once.
        status, pc2 = self.call({"op": "signin_code", "code": made["code"].replace("-", " ").lower()})
        self.assertEqual((status, pc2["id"], pc2["name"]), (200, puck["id"], "Puck"))
        self.player(pc2, {"op": "state"})
        self.player(puck, {"op": "state"})          # the first PC stays signed in
        self.assertEqual(self.call({"op": "signin_code", "code": made["code"]})[0], 401)

    def test_signin_code_expires_and_is_replaced(self):
        puck = self.join()
        old = self.player(puck, {"op": "make_code"})["code"]
        late = self.player(puck, {"op": "make_code"}, NOW + 1)["code"]
        self.assertEqual(self.call({"op": "signin_code", "code": old}, NOW + 2)[0], 401)  # replaced
        self.assertEqual(self.call({"op": "signin_code", "code": late}, NOW + 1 + service.SIGNIN_CODE_TTL + 1)[0], 401)

    def test_wrong_codes_are_limited_per_address(self):
        puck = self.join()
        code = self.player(puck, {"op": "make_code"})["code"]
        for i in range(10):
            self.assertEqual(self.call({"op": "signin_code", "code": "AAAA-AAA" + "BCDEFGHJKL"[i]}, NOW + i)[0], 401)
        self.assertEqual(self.call({"op": "signin_code", "code": code}, NOW + 20)[0], 429)
        self.assertEqual(self.call({"op": "signin_code", "code": code}, NOW + 20, address="198.51.100.7")[0], 200)

    def test_add_password_later(self):
        puck = self.join()
        pc2 = self.call({"op": "signin_code", "code": self.player(puck, {"op": "make_code"})["code"]})[1]
        self.player(puck, {"op": "password", "old": "x", "new": "battery staple"}, expect=400)
        new = self.player(puck, {"op": "password", "old": "", "new": "battery staple"})
        self.assertEqual(new["secret"], puck["secret"])   # a first password signs nobody out
        self.player(pc2, {"op": "state"})
        self.assertTrue(self.player({"id": puck["id"], "secret": new["secret"]}, {"op": "state"})["self"]["hasPassword"])
        self.assertEqual(self.call({"op": "signin", "name": "Puck", "password": "battery staple"})[0], 200)
        # Once set, changing it needs the current one.
        self.player({"id": puck["id"], "secret": new["secret"]}, {"op": "password", "old": "", "new": "other staple"}, expect=401)

    def test_codes_never_through_a_game_server(self):
        puck = self.join()
        self.link(puck, "nhl27", "9", "PuckP")
        self.act(puck, "nhl27", {"op": "make_code"}, expect=400)


if __name__ == "__main__":
    unittest.main()


class Looking(Harness):
    """Looking for a match: posts, who sees them, answering, the public list."""

    def setUp(self):
        super().setUp()
        self.ann, self.bob, self.cat = (self.register(n) for n in ("Ann", "Bob", "Cat"))
        self.link(self.ann, "nhl27", "1", "AnnTwentySeven")
        self.link(self.bob, "nhl27", "2", "BobTwentySeven")
        self.link(self.cat, "nhl17", "3", "CatSeventeen")

    def report(self, game, players, now=NOW):
        return self.server(game, {"op": "status", "players": players}, now)

    def launcher(self, who, games, now=NOW):
        return self.player(who, {"op": "players", "launcher": True, "games": games}, now)

    def test_post_seen_by_players_of_that_game_only(self):
        self.report("nhl27", [{"account": "1", "version": "1.00", "status": "online"}])
        self.act(self.ann, "nhl27", {"op": "look", "modes": ["competitive"], "note": "one game"})
        bob = self.player(self.bob, {"op": "state"})
        self.assertEqual([(p["name"], p["gameName"], p["modes"], p["note"], p["friend"]) for p in bob["looking"]],
                         [("Ann", "AnnTwentySeven", ["competitive"], "one game", False)])
        self.assertEqual(self.player(self.cat, {"op": "state"})["looking"], [])  # Cat has no NHL 27
        self.assertEqual(self.player(self.ann, {"op": "state"})["myPost"]["game"], "nhl27")
        self.assertEqual(self.player(self.ann, {"op": "state"})["lookGames"],
                         [{"game": "nhl27", "activities": ["versus"], "modes": ["competitive", "casual"]}])
        # The public list shows only the game name.
        public = self.service.public_looking(NOW)["looking"]
        self.assertEqual(public[0]["name"], "AnnTwentySeven")
        self.assertNotIn("id", public[0])

    def test_public_list_shows_id_name_before_the_game_is_linked(self):
        dan = self.register("Dan")  # new player: launcher only, never played the game online
        self.launcher(dan, {"nhl17": "1.00"})
        self.player(dan, {"op": "look", "game": "nhl17", "version": "1.00"})
        public = self.service.public_looking(NOW)["looking"]
        self.assertEqual([(p["game"], p["name"]) for p in public], [("nhl17", "Dan")])
        self.assertNotIn("id", public[0])
        # Once linked, the name used in the game replaces it.
        self.link(dan, "nhl17", "4", "DanSeventeen")
        self.assertEqual(self.service.public_looking(NOW)["looking"][0]["name"], "DanSeventeen")

    def test_launcher_post_needs_the_game_and_ends_after_offline(self):
        self.player(self.cat, {"op": "look", "game": "nhl27"}, expect=409)  # not installed, not linked
        self.launcher(self.cat, {"nhl17": "1.00", "nhl99": "1.00"})  # an unknown game is left out
        self.player(self.cat, {"op": "look", "game": "nhl17", "version": "1.00"})
        self.report("nhl17", [{"account": "3", "version": "01.00", "status": "online"}])
        self.launcher(self.bob, {"nhl17": "1.00"})  # the launcher writes "1.00", the game server "01.00"
        self.assertTrue(self.player(self.bob, {"op": "state"})["looking"][0]["sameVersion"])
        same = service.Service._same_version
        self.assertTrue(same("01.00", "1.00") and same("", "1.08") and not same("01.08", "1.00"))
        self.launcher(self.ann, {"nhl17": "1.08"})
        post = self.player(self.ann, {"op": "state"})["looking"][0]
        self.assertFalse(post["sameVersion"])
        self.player(self.ann, {"op": "answer", "peer": self.cat["id"]}, expect=409)  # other version
        # Cat closes the launcher: the post is hidden, and ends after LOOK_OFFLINE.
        later = NOW + service.LAUNCHER_TTL + service.LOOK_OFFLINE + 5
        self.launcher(self.ann, {"nhl17": "1.00"}, now=later)
        self.assertEqual(self.player(self.ann, {"op": "state"}, now=later)["looking"], [])

    def test_answer_accept_pairs_and_ends_the_post(self):
        self.report("nhl27", [{"account": "1", "version": "1.00", "status": "online"},
                              {"account": "2", "version": "1.00", "status": "online"}])
        self.act(self.ann, "nhl27", {"op": "look"})
        answer = self.act(self.bob, "nhl27", {"op": "answer", "peer": self.ann["id"]})
        self.assertEqual(answer["mode"], "competitive")
        self.assertEqual(self.player(self.bob, {"op": "state"})["looking"][0]["answered"], "pending")
        incoming = self.player(self.ann, {"op": "state"})["challenges"][0]
        self.assertTrue(incoming["incoming"])
        self.assertTrue(incoming["post"])  # the panel words it as an answer to the post
        self.assertTrue(self.player(self.ann, {"op": "state"})["myPost"]["public"])
        self.act(self.ann, "nhl27", {"op": "challenge_respond", "id": incoming["id"], "accept": True})  # not friends
        self.assertIsNone(self.player(self.ann, {"op": "state"})["myPost"])
        pairs = self.server("nhl27", {"op": "challenges"})["challenges"]
        self.assertEqual((pairs[0]["sender"], pairs[0]["recipient"]), ("2", "1"))

    def test_no_answer_without_a_post_blocked_or_in_match(self):
        self.report("nhl27", [{"account": "1", "version": "1.00", "status": "online"},
                              {"account": "2", "version": "1.00", "status": "online"}])
        self.act(self.bob, "nhl27", {"op": "answer", "peer": self.ann["id"]}, expect=404)
        self.act(self.ann, "nhl27", {"op": "look"})
        self.player(self.ann, {"op": "block", "peer": self.bob["id"]})
        self.assertEqual(self.player(self.bob, {"op": "state"})["looking"], [])
        self.act(self.bob, "nhl27", {"op": "answer", "peer": self.ann["id"]}, expect=404)
        self.player(self.ann, {"op": "unblock", "peer": self.bob["id"]})
        self.report("nhl27", [{"account": "1", "version": "1.00", "status": "match"},
                              {"account": "2", "version": "1.00", "status": "online"}])
        self.assertEqual(self.player(self.bob, {"op": "state"})["looking"], [])  # a match ends the post
        self.assertIsNone(self.player(self.ann, {"op": "state"})["myPost"])

    def test_rate_limit_renewal_and_checks(self):
        self.report("nhl27", [{"account": "1", "version": "1.00", "status": "online"}])
        for _ in range(10):
            self.act(self.ann, "nhl27", {"op": "look", "note": "renewal is free"})
        for n in range(service.LOOK_POSTS_PER_HOUR - 1):
            self.act(self.ann, "nhl27", {"op": "look_stop"})
            self.act(self.ann, "nhl27", {"op": "look"})
        self.act(self.ann, "nhl27", {"op": "look_stop"})
        self.act(self.ann, "nhl27", {"op": "look"}, expect=429)
        self.act(self.ann, "nhl27", {"op": "look", "game": "nhl17"}, expect=400)  # a panel posts for its own game
        self.act(self.ann, "nhl27", {"op": "look", "activity": "chel"}, expect=400)  # not offered yet
        self.act(self.ann, "nhl27", {"op": "look", "note": "x" * 49}, expect=400)
        self.player(self.ann, {"op": "players", "games": {"nhl17": "1.00"}}, expect=400)  # games only with launcher

    def test_post_expires(self):
        self.launcher(self.ann, {"nhl27": ""})
        self.player(self.ann, {"op": "look", "game": "nhl27"})
        later = NOW + service.LOOK_TTL + 1
        self.launcher(self.ann, {"nhl27": ""}, now=later)
        self.assertIsNone(self.player(self.ann, {"op": "state"}, now=later)["myPost"])
