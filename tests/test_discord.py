"""Sign in with Discord, against a stand-in Discord (no network)."""
import hashlib
import json
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from crosscrease_id import service
from crosscrease_id.discord import Discord, DiscordError
from crosscrease_id.service import Service, sign_envelope

NOW = 1_800_000_000
service.BCRYPT_COST = 4


class FakeDiscord(Discord):
    def __init__(self):
        super().__init__("123", "client-secret", "https://id.example/v1/discord/callback")
        self.users = {}       # code -> (user id, name)

    def user(self, code):
        if code not in self.users:
            raise DiscordError("bad code")
        return self.users[code]


class DiscordTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.discord = FakeDiscord()
        self.service = Service(Path(self.tmp.name) / "id.sqlite3", {}, "ticket-key", self.discord)

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, body, now=NOW):
        return self.service.handle(json.dumps(body), now)

    def start(self, secret="s" * 40, now=NOW):
        status, value = self.call({"op": "discord_start", "poll": hashlib.sha256(secret.encode()).hexdigest()}, now)
        self.assertEqual(status, 200, value)
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(value["url"]).query)
        self.assertEqual((query["state"][0], query["scope"][0], query["client_id"][0]), (value["state"], "identify", "123"))
        return value["state"], secret

    def browser(self, state, user=("111", "Ice Cold!"), code="c1", now=NOW):
        self.discord.users[code] = user
        return self.service.discord_callback(state, code, None, now)

    def poll(self, state, secret, name=None, now=NOW):
        body = {"op": "discord_poll", "state": state, "poll": secret}
        if name is not None:
            body["name"] = name
        return self.call(body, now)

    def test_new_player_picks_a_name(self):
        state, secret = self.start()
        self.assertEqual(self.poll(state, secret), (200, {"pending": True}))
        self.assertEqual(self.browser(state)[0], True)
        status, value = self.poll(state, secret)
        self.assertEqual((status, value["needName"], value["suggested"]), (200, True, "IceCold"))
        status, joined = self.poll(state, secret, name="IceCold")
        self.assertEqual((status, joined["name"]), (200, "IceCold"))
        me = self.service.handle(sign_envelope("id", joined["id"], joined["secret"], {"op": "state"}, NOW), NOW)[1]["self"]
        self.assertEqual((me["discord"], me["hasPassword"]), ("Ice Cold!", False))
        self.assertEqual(self.poll(state, secret)[0], 404)   # used up

    def test_returning_player_signs_in(self):
        state, secret = self.start()
        self.browser(state)
        first = self.poll(state, secret, name="IceCold")[1]
        state, secret = self.start("t" * 40)
        self.browser(state, code="c2")
        status, again = self.poll(state, secret)
        self.assertEqual((status, again["id"], again["name"]), (200, first["id"], "IceCold"))
        self.assertNotEqual(again["secret"], first["secret"])

    def test_only_the_starting_pc_collects(self):
        state, secret = self.start()
        self.browser(state)
        self.assertEqual(self.poll(state, "x" * 40)[0], 404)
        self.assertEqual(self.poll("other", secret)[0], 404)

    def test_cancelled_and_expired(self):
        state, secret = self.start()
        self.assertEqual(self.service.discord_callback(state, None, "access_denied", NOW)[0], False)
        self.assertEqual(self.poll(state, secret)[0], 401)
        state, secret = self.start()
        self.assertEqual(self.browser(state, now=NOW + service.DISCORD_TTL + 1)[0], False)
        self.assertEqual(self.browser("no-such-state")[0], False)
        state, secret = self.start()
        self.assertEqual(self.service.discord_callback(state, "unknown-code", None, NOW)[0], False)  # Discord said no

    def test_taken_name_is_suggested_with_a_number(self):
        self.call({"op": "register", "name": "IceCold"})
        state, secret = self.start()
        self.browser(state)
        self.assertEqual(self.poll(state, secret)[1]["suggested"], "IceCold2")
        self.assertEqual(self.poll(state, secret, name="IceCold")[0], 409)

    def test_connect_to_an_existing_id(self):
        ann = self.call({"op": "register", "name": "Ann"})[1]
        secret = "u" * 40
        status, started = self.service.handle(sign_envelope("id", ann["id"], ann["secret"], {
            "op": "discord_connect", "poll": hashlib.sha256(secret.encode()).hexdigest()}, NOW), NOW)
        self.assertEqual(status, 200, started)
        self.browser(started["state"], user=("222", "AnnD"))
        self.assertEqual(self.poll(started["state"], secret), (200, {"connected": "AnnD"}))
        # Now Discord signs in to Ann's ID on another PC.
        state, secret = self.start()
        self.browser(state, user=("222", "AnnD"), code="c3")
        self.assertEqual(self.poll(state, secret)[1]["id"], ann["id"])
        # The same Discord account cannot be connected to a second ID.
        bob = self.call({"op": "register", "name": "Bob"})[1]
        status, started = self.service.handle(sign_envelope("id", bob["id"], bob["secret"], {
            "op": "discord_connect", "poll": hashlib.sha256(secret.encode()).hexdigest()}, NOW), NOW)
        self.browser(started["state"], user=("222", "AnnD"), code="c4")
        self.assertEqual(self.poll(started["state"], secret)[0], 409)

    def test_off_without_configuration(self):
        off = Service(Path(self.tmp.name) / "off.sqlite3", {}, "ticket-key")
        status, _ = off.handle(json.dumps({"op": "discord_start", "poll": "0" * 64}), NOW)
        self.assertEqual(status, 503)


if __name__ == "__main__":
    unittest.main()
