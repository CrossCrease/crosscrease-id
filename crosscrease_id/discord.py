# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 CrossCrease (https://github.com/CrossCrease). Additional terms: see NOTICE.
"""Log in with Discord (OAuth2, scope "identify"): who a Discord user is, nothing else.

config/discord.json: {"client_id": ..., "client_secret": ..., "redirect_uri": "https://net.crosscrease.com/v1/discord/callback"}
The client secret stays on this server; games and the launcher never see it.
"""
import json
import urllib.error
import urllib.parse
import urllib.request

AUTHORIZE = "https://discord.com/oauth2/authorize"
TOKEN = "https://discord.com/api/oauth2/token"
ME = "https://discord.com/api/users/@me"
USER_AGENT = "CrossCreaseID (https://crosscrease.com, 1)"


class DiscordError(Exception):
    pass


class Discord:
    def __init__(self, client_id, client_secret, redirect_uri):
        self.client_id, self.client_secret, self.redirect_uri = str(client_id), client_secret, redirect_uri

    @classmethod
    def from_file(cls, path):
        if not path.exists():
            return None
        value = json.loads(path.read_text(encoding="utf-8"))
        if not all(value.get(k) for k in ("client_id", "client_secret", "redirect_uri")):
            return None
        return cls(value["client_id"], value["client_secret"], value["redirect_uri"])

    def authorize_url(self, state):
        # prompt=none: a player who already allowed CrossCrease is sent straight back.
        return AUTHORIZE + "?" + urllib.parse.urlencode({
            "response_type": "code", "client_id": self.client_id, "scope": "identify",
            "state": state, "redirect_uri": self.redirect_uri, "prompt": "none"})

    def _request(self, url, data=None, token=None):
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            data = urllib.parse.urlencode(data).encode()
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers), timeout=15) as reply:
                return json.loads(reply.read())
        except (urllib.error.URLError, ValueError, OSError) as error:
            raise DiscordError(str(error)) from None

    def user(self, code):
        """(Discord user id, display name) for an authorization code from the callback."""
        token = self._request(TOKEN, {
            "client_id": self.client_id, "client_secret": self.client_secret,
            "grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri}).get("access_token")
        if not isinstance(token, str) or not token:
            raise DiscordError("no access token")
        me = self._request(ME, token=token)
        user_id = me.get("id")
        if not isinstance(user_id, str) or not user_id.isdigit():
            raise DiscordError("no user id")
        name = me.get("global_name") or me.get("username") or ""
        return user_id, str(name)[:64]
