import json
import unittest

from crosscrease_id.service import CLOCK_SKEW, sign_envelope

from test_service import KEYS, NOW, Harness


class Replay(Harness):
    """A signed request copied off the wire works once (security review 2026-12-11)."""

    def test_player_request_twice_is_refused(self):
        ann, bob = self.register("Ann"), self.register("Bob")
        envelope = sign_envelope("id", ann["id"], ann["secret"], {"op": "request", "peer": bob["id"]}, NOW)
        self.assertEqual(self.service.handle(envelope, NOW)[0], 200)
        status, value = self.service.handle(envelope, NOW + 5)
        self.assertEqual(status, 409, value)
        self.assertTrue(value.get("repeat"))
        self.assertNotIn("signedOut", value)  # never makes a client drop its ID file

    def test_repeat_with_several_devices_is_not_a_sign_out(self):
        ann = self.register("Ann")
        code = self.player(ann, {"op": "make_code"})["code"]
        status, second = self.service.handle(json.dumps({"op": "signin_code", "code": code}), NOW)
        self.assertEqual(status, 200, second)
        envelope = sign_envelope("id", ann["id"], ann["secret"], {"op": "state"}, NOW)
        self.assertEqual(self.service.handle(envelope, NOW)[0], 200)
        status, value = self.service.handle(envelope, NOW)
        self.assertEqual(status, 409, value)
        self.assertNotIn("signedOut", value)

    def test_server_request_twice_is_refused(self):
        envelope = sign_envelope("server", "nhl17", KEYS["nhl17"], {"op": "status", "players": []}, NOW)
        self.assertEqual(self.service.handle(envelope, NOW)[0], 200)
        self.assertEqual(self.service.handle(envelope, NOW + CLOCK_SKEW)[0], 409)

    def test_same_request_with_new_rid_works(self):
        ann = self.register("Ann")
        self.player(ann, {"op": "state"})
        self.player(ann, {"op": "state"})  # sign_envelope adds a fresh rid each time

    def test_bad_rid_is_invalid(self):
        ann = self.register("Ann")
        envelope = json.loads(sign_envelope("id", ann["id"], ann["secret"], {"op": "state"}, NOW))
        payload = json.loads(envelope["payload"])
        payload["rid"] = "not hex"
        from crosscrease_id.service import PLAYER_SIGNATURE, _sign
        envelope["payload"] = json.dumps(payload)
        envelope["signature"] = _sign(ann["secret"], PLAYER_SIGNATURE, NOW, envelope["payload"])
        self.assertEqual(self.service.handle(json.dumps(envelope), NOW)[0], 400)

    def test_password_change_checks_signature_once(self):
        ann = self.register("Ann")
        self.player(ann, {"op": "password", "old": "correct horse", "new": "battery staple"})


if __name__ == "__main__":
    unittest.main()
