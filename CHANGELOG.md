# Changelog

Changes to the CrossCrease ID service. Semantic versioning; the version is in `VERSION`.

## Unreleased

- NHL 19 players on the Overtime server can link their account, use friends and chat, and send Online Versus challenges
  (`versus`). The game id is `nhl19-overtime`. Its server gets a limited key: `add-server nhl19-overtime`. "Looking for a
  match" stays off for NHL 19 until that server pairs accepted challenges. Test: `test_nhl19`.
- NHL 24 players on the ICEHOUSE server can link their account, use friends and chat, and send Online Versus challenges
  (`versus`). The game id is `nhl24-icehouse`. Its server gets a limited key (see below): `add-server nhl24-icehouse`.
  "Looking for a match" stays off for NHL 24 until that server pairs accepted
  challenges. Test: `test_nhl24`.
- **Limited keys for game servers that CrossCrease does not run.** Such a server can link accounts, report status and place,
  send a match invite for a player who is in its game, and collect accepted invites. It cannot read or send chats, see or
  change friends, list players or change settings: the player's PC asks the service for those directly. Every game not
  listed in `OWN_SERVERS` is limited. NHL 17, NHL 20 and NHL 27 work as before. Tests: `OutsideServer`.
- The project now has a license: GNU AGPL, version 3 or later, with credit terms in `NOTICE`.
- Shorter README. The protocol is in `docs/PROTOCOL.md` and the design in `docs/DESIGN.md`; old planning notes are gone.

- Accept voluntary launcher hardware reports and associate them with verified game links for private diagnostics.

- NHL 20: "unranked" is a third Online Versus mode for challenges and "looking for a match" posts (live since 2026-12-26 20:24 UTC).
  Older NHL 20 panels show the new mode in lower case in
  "Look for a match". Test: `test_nhl20_unranked_mode`.

- Support NHL 17 custom Versus challenges between compatible friends (1.00 and 1.08, both on the same version).

- Team invites (2v2, Online Team Play and Drop-In) also work for NHL 17 players on update 1.08. Both players still need the
  same game version. Test: `test_team_invites_on_the_update`.

- **Looking for a match from new players** (live since 2026-12-21 15:57 UTC): the public list (crosscrease.com/looking/ and the Discord
  bot) now shows posts from players who have not linked the game yet, under their CrossCrease ID name, instead of leaving
  them out. Test: `test_public_list_shows_id_name_before_the_game_is_linked`.

- **Invite players who are not friends** (live since 2026-12-19 22:48 UTC): `challenge` and `challenge_teammate` work for any player who is
  not blocked and allows it. New per-ID setting `open_invites` (on by default, column added on start), changed with the
  player op `invite_settings` (`open`) and shown as `self.openInvites`; off: only friends. Players in `others`, `search`
  and the online list of `players` carry `canInvite`; challenges carry `peerFriend`. A player who is not a friend and
  declined cannot be asked again for 10 minutes, and one ID can invite at most 20 different non-friends an hour. Older
  panels can accept these invites. Tests: `Challenges`.

- Reserve two captain and two teammate slots for NHL 17 2v2 challenges. Check eligibility and close the group on decline, block, cancellation or expiry.

- Report which NHL 17 team mode a friend is playing.

- Allow direct NHL 17 team invites between compatible base-game panels. Public Looking for Match posts stay Online Versus only.

- **Last seen** (live since 2026-12-15 17:18 UTC): the service keeps when each ID was last online (in a game or the launcher; new column
  `ids.last_seen`, added on start) and sends it as `lastSeen` (Unix seconds) for offline players: friends and chats in
  `state`, `players` and `search`. `incoming`, `outgoing` and `search` entries now also carry `links` and the status
  fields. Test: `Directory.test_last_seen`.

## 0.2.0 (2026-12-14)

- **Chat with players who are not friends**: `send` works for any player who is not blocked and
  allows it; new per-ID setting `open_chat` (on by default, column added on start), changed with the player op
  `chat_settings` (`open`) and shown as `self.openChat`. Off: only friends and players this ID wrote to first. At most
  10 new chats with non-friends an hour. `state` lists chats with non-friends as `others` and, for an open chat,
  `peerFriend` and `peerCanSend`. Tests: `Friends.test_chat_with_players_who_are_not_friends`,
  `Friends.test_new_chats_with_strangers_are_limited`.
- Looking for a match: challenges that answer a post carry `post`, the own post carries `public`; versions "01.00" (game servers) and "1.00" (launcher) count as the same.
- **Looking for a match**: player ops `look`, `look_stop`, `answer`; `state` carries `looking`,
  `myPost` and `lookGames`; the launcher's `players` heartbeat may carry `games` (installed games and versions); public
  read-only `GET /v1/public/looking` for crosscrease.com. Answers are challenges (new column `post`) that the poster can
  accept without being friends; the accepted-challenge window grows to 15 minutes so a player can start the game from
  the launcher. Online Versus only (`ACTIVITIES`). New table `looking`, columns `launchers.games`, `challenges.post`
  (added on start). Tests: `Looking`.
- `players` (first page) carries `linked`: every game account linked to any ID (only that game's with `game`), the
  asker's own and blocked players included, so the launcher can leave everyone already on CrossCreaseNet out of a game
  server's player list without loading every page. Test: `Directory.test_linked_accounts`.
- Everyone on CrossCreaseNet, for the launcher's friends list: the player op `players` lists who is online now (in a game or
  in the launcher) and, a page at a time, every other registered player, each with the asker's request state. With
  `launcher: true` the launcher shows its player as "in the launcher" (`status: "launcher"`, 45 s; a game's report
  wins). New table `launchers`. Friends in `state` and players in `players` carry `links` (their name in each game). Challenging a friend who is only in the launcher says so. Tests: `Directory`.
- `players` with `game` (for example `nhl27`) lists only that game's players, each with the name used there, and counts
  that game's registered players, those online and those in the game now (`registered`, `onlineTotal`, `inGame`), so
  a game's friends panel can show every NHL 27 player. Tests: `Directory.test_one_game`.
- README: the test command sets `PYTHONPATH=tests` (`test_replay` imports `test_service`).

- Signed requests work once: the service remembers accepted signatures while their time window lasts
  and answers a repeat with 409 `repeat` (no sign-out). Clients add a random `rid` to every payload
  (security review 2026-12-11). `tests/test_replay.py`.
- Live at `https://net.crosscrease.com/v1` (2026-12-11): `deploy/` holds the systemd unit, the nginx site, `install.sh`
  and DEPLOY.md; Let's Encrypt certificate; Discord sign-in configured.
- The CrossCrease ID service address is now `https://net.crosscrease.com/v1` (was `id.crosscrease.com`, never live).
- Sign in with Discord (OAuth2, scope `identify`): `discord_start` / `discord_poll`, `GET /v1/discord/callback`,
  `discord_connect` / `discord_disconnect` for an existing ID; new players pick a name (Discord name suggested);
  `state` shows `self.discord`. Configured by `config/discord.json`; off without it.
- One-click join: `register` without a password. Other PCs sign in with a one-time sign-in code
  (`make_code` on a signed-in PC, `signin_code` on the new one; 10 minutes, once, limited guesses). A
  password can be added later (`password` with `old` empty; this signs no PC out); `state` reports `hasPassword`.
- Security review fixes:
  - Tickets name the game account they may link, work once and last 2 minutes: a ticket copied off an
    unencrypted game connection cannot link anyone else's account to the ID.
  - Request limits read the parsed request (other JSON spacing no longer skips them).
  - Password hashing runs outside the database write lock; a busy database answers 503.
  - Wrong passwords are limited per name and address (100 per name overall), so nobody can lock a
    player out; wrong current passwords in `password` are limited too.
  - `signout` revokes this PC's secret; the secret from `register` is a device like the others.
  - A wrong PC clock answers `clock` instead of looking like a sign-out (`signedOut`).
  - Key files are created readable by the service's user only; the address limiter forgets old
    addresses.
- `link` carries the player's friends on that game server; they become CrossCrease friends once both
  have joined.
- Passwords are hashed with bcrypt (cost 12) over a SHA-256 of the NFC-normalised password instead of scrypt;
  the service now needs the `bcrypt` package (`requirements.txt`).
- Name and password: `register` needs a password (scrypt hash), new `signin` gives each PC its own
  secret (10 per ID), `password` changes it and signs out every PC; wrong passwords are limited
  per name and sign-ins per address. An account with no ID gets 404 with `notLinked` from `act`,
  so the friends panel can offer "Join CrossCreaseNet".
- First version: CrossCrease IDs with one linked account (and its own name) per game, friends,
  requests and blocks, game status reported by the game servers (which game, version, name and
  activity), and Online Versus invites between friends in the same game and version.
- Game servers can pass on their players' friends-panel requests (`act`), so in-game panels
  need no ID secret.
- Speaks the friends panel's protocol (social v2 from NHL 27): private chat with unread counts,
  player search by CrossCrease name or game name, Online Versus challenges per game and mode;
  friends show their game, name there, version and where they are in the game (`where`).
