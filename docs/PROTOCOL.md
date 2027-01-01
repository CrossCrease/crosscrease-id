# Protocol

Every request is `POST /v1` with a JSON body of at most 64 KiB. Three addresses answer `GET`:

| Address | Answers |
| --- | --- |
| `/v1/health` | `{"ok": true}` |
| `/v1/public/looking` | the public match posts, without sign-in |
| `/v1/discord/callback` | the page a browser sees after Discord sign-in |

`tests/test_service.py` has a working example of nearly every request.

## Signed requests

```json
{"id": "<CrossCrease ID>", "time": 1800000000, "payload": "{\"op\":\"state\",\"rid\":\"...\"}", "signature": "<hex>"}
```

A game server sends `"server": "<game>"` instead of `"id"`. The signature is HMAC-SHA256 over
`<kind>\n<time>\n<payload>`, with the PC's secret or the server's key:

| Caller | `<kind>` |
| --- | --- |
| Player | `crosscrease-id-v1` |
| Game server | `crosscrease-id-server-v1` |

`payload` is JSON text with the operation (`op`), its fields and `rid`, a new random id for each request
(16 to 64 lowercase hex characters). `sign_envelope` in `crosscrease_id/service.py` is the reference.

## Errors

Errors have a status and `{"error": "<text for the player>"}`. Some carry one more field:

| Status | Field | Meaning |
| --- | --- | --- |
| 401 | `signedOut` | The signature does not match. The client should forget its sign-in. |
| 401 | `clock` | The PC's clock is more than 60 seconds off. Holds the service's time. Not a sign-out. |
| 404 | `notLinked`, `account` | The game account has no CrossCrease ID yet. |
| 409 | `repeat` | This exact request was already accepted. Not a sign-out. |

400 is a malformed request, 429 is a limit, and 503 means busy or not configured.

## Joining and signing in

These requests are unsigned: the body is the operation itself. Send them only over HTTPS and never through
a game server. `register`, `signin`, `signin_code` and a finished `discord_poll` answer
`{"id", "secret", "name"}`, with a new secret for that PC.

| Request | Does | Limits |
| --- | --- | --- |
| `register`: `name`, optional `password` | creates an ID | 5 per address per hour |
| `signin`: `name`, `password` | signs a PC in | 10 wrong per name and address, and 100 per name, per 15 minutes |
| `signin_code`: `code` | signs a PC in with a code from `make_code` | 10 wrong per address per 15 minutes |
| `discord_start`: `poll` | starts Discord sign-in | |
| `discord_poll`: `state`, `poll`, optional `name` | collects the result | |

`signin`, `signin_code` and `discord_start` share a limit of 30 per address per hour. An ID keeps its 10
newest PCs; older ones are signed out. A password has 8 to 128 characters.

**Discord.** The client makes a random secret and sends its SHA-256 (hex) as `poll` in `discord_start`. It opens
the returned `url` in a browser, then repeats `discord_poll` with the returned `state` and the secret itself:

- `{"pending": true}`: ask again in a few seconds.
- `{"needName": true, "suggested", "discordName"}`: a new player. Ask again with `name` to create the ID.
- `{"connected": "<Discord name>"}`: the result of `discord_connect`.

A sign-in works once and lasts 10 minutes. The service asks Discord only for the user's id and name.

## Player operations, from the PC only

A game server cannot pass these on.

| `op` | Fields | Does |
| --- | --- | --- |
| `ticket` | `game`, `account` | answers a ticket that links that game account, once, within 2 minutes |
| `make_code` | | answers `code` (like `ABCD-EFGH`), valid once for 10 minutes; replaces the last one |
| `password` | `old`, `new` | sets the first password (`old` is `""`), or changes it and signs out every other PC; answers this PC's `secret` |
| `signout` | | signs this PC out |
| `discord_connect` | `poll` | adds Discord to this ID; continue with `discord_poll` |
| `discord_disconnect` | | removes Discord |
| `hardware` | `game`, `cpu`, `gpu`, `ramMiB`, or only `clear: true` | voluntary PC details, see [Hardware reports](#hardware-reports) |

## Player operations

Sent by the launcher, or by a game's panel through its game server (`act`).

| `op` | Fields | Does |
| --- | --- | --- |
| `state` | optional `peer`, `after`, `where`, `room`, `customInvites` | answers everything the panel shows |
| `search` | `query` | finds players by CrossCrease name or a name in any game |
| `players` | optional `offset`, `game`, `launcher`, `games` | lists everyone, see [Everyone](#everyone) |
| `request`, `cancel_request` | `peer` | sends or takes back a friend request |
| `respond` | `peer`, `accept` | answers a friend request |
| `remove`, `block`, `unblock` | `peer` | |
| `send` | `peer`, `text`, `nonce` | sends a message of up to 240 characters; the same `nonce` is never stored twice |
| `chat_settings`, `invite_settings` | `open` | allows messages or invites from players who are not friends (on by default) |
| `challenge` | `peer`, `mode` | challenges a player; only from inside a game |
| `challenge_respond` | `id`, `accept` | |
| `challenge_cancel` | `id` | |
| `challenge_teammate` | `id`, `peer` | invites a teammate to an accepted 2v2 |
| `look`, `look_stop`, `answer` | | see [Looking for a match](#looking-for-a-match) |

### State

The answer has `self`, `friends`, `others` (chats with players who are not friends), `incoming` and `outgoing`
friend requests, `challenges`, `messages` and `cursor` for the open conversation, and the match posts below.

`peer` opens a conversation, and `after` is the id of the last message the client has. `where` is the
player's place in the game: `place`, and optionally `label`, `home`, `away`, `homeScore`, `awayScore`,
`period` and `clock`. It counts only when a game server passes the request on.

Each friend carries `status`, and while online `game`, `gameName` (their name in that game), `version` and
`where`. `links` lists their name in every game. An offline friend has `lastSeen` in Unix seconds, if known.

`self` includes the player's own settings: `hasPassword`, `discord`, `openChat` and `openInvites`.

Messages are deleted after 7 days. A player can start 10 new chats an hour with players who are not friends.

### Everyone

`players` answers `online` (players online now who are neither friends nor blocked) and a page of 50 other
players in `players`, starting at `offset`. The first page also has `linked`: the name of every linked game
account. The counts are `onlineCount` (in `online`), `total` (in all pages), `registered` (every ID) and
`onlineTotal` (everyone online, friends included).

- With `game`, everything covers only players linked to that game, and `inGame` counts those in it now.
- The launcher sends `launcher: true` every 15 seconds while open, so that friends see the player there, and
  `launcher: false` when it closes. `games` lists the installed games and their versions. Game servers cannot
  send either.

### Challenges

Both players must be in the same game and version, and the other player must not be in a match.

| Game | Modes |
| --- | --- |
| `nhl17` | `versus`, `custom`, `otp`, `dropin`, `otp2`, `dropin2` |
| `nhl19-overtime` | `versus` |
| `nhl20` | `competitive`, `casual`, `unranked` |
| `nhl24-icehouse` | `versus` |
| `nhl27` | `competitive`, `casual` |

A challenge waits 2 minutes for an answer. After it is accepted, the players have 15 minutes to start.

**Players who are not friends** can challenge each other unless one blocked the other or turned invites off.
`canInvite` on a listed player says whether an invite would be accepted. After a decline, the same player can
be asked again after 10 minutes. The limit is 20 different players an hour.

**NHL 17 Custom Match** (`custom`) needs `customInvites: true` in recent `state` requests from both players.

**NHL 17 team modes** need `teamInvites` in the game server's `status` report for both players. In the 2v2
modes (`otp2`, `dropin2`) the two captains agree first, then each sends `challenge_teammate`. Teammates answer
with `challenge_respond`. If anyone declines, cancels or lets it expire, the whole group closes.

### Looking for a match

- Posts work for NHL 17, NHL 20 and NHL 27. NHL 19 and NHL 24 follow once their servers pair
  accepted challenges.
- `look` starts or renews the player's one post: `game`, `modes` (empty means any), `note` (48 characters),
  `version`, `activity` (only `versus` for now) and `public` (show it on crosscrease.com, on by default).
- A post ends 30 minutes after its last renewal, when its player starts a match, after 2 minutes offline, or
  with `look_stop`. A player can make 6 new posts an hour; renewals are free.
- `answer` (`peer`, `mode`) challenges the poster, who does not have to be a friend. Accepting one answer ends
  the post and marks the others `taken`.
- `state` lists the open posts in `looking`, the player's own in `myPost`, and what they can look for in
  `lookGames`.

`/v1/public/looking` lists the public posts with the player's name in that game. A player who has not linked
the game yet is shown with their CrossCrease name. It never contains the CrossCrease ID.

## Game server operations

| `op` | Fields | Does |
| --- | --- | --- |
| `link` | `ticket`, `account`, `name`, optional `friends` | links the account to the ticket's owner; `friends` (accounts on this server) become CrossCrease friends once both are linked |
| `status` | `players`: `account`, and optionally `name`, `version`, `status`, `mode`, `teamInvites` | replaces this game's list of signed-in players; expires after 15 seconds |
| `act` | `account`, `request` | runs a player operation for the ID linked to that account |
| `challenges` | | lists accepted challenges to pair |
| `challenge_matched` | `id` | reports that the match was made |

`status` is one of `online`, `versus`, `searching`, `match` or `chel`.

`challenges` gives each challenge's `id`, `version`, `mode`, `sender` and `recipient` (game accounts). A Custom
Match has mode `versus` with `custom: true`. A 2v2 has `otp` or `dropin` with two `teams` instead, captain
first: reserve those accounts at once, and start only when both teams have two players.

### Outside game servers

A server that CrossCrease does not run has a limited key. `status`, `challenges` and `challenge_matched` work as
above, for its own game. The rest is limited:

| `op` | Limit |
| --- | --- |
| `link` | `friends` is refused with 403 |
| `act` with `state` | only the optional field `where`; answers `{"linked": true}`, or 404 `notLinked` |
| `act` with `challenge` | `peer` and `mode`; as always, both players must be in the game |
| `act` with any other operation | refused with 403 |

A ticket is `id.game.account.expires.nonce.signature`. A server that makes its account from the CrossCrease ID must
take the ID from the ticket, never from the launcher, send its own result as `account` in `link`, and trust it only
after `link` has answered 200.

For friends, chat, search, settings and answering invites, the game or its launcher sends the player operation
itself, signed with the PC's secret. The answers are the same as for the CrossCrease launcher. To send an invite,
get the friend's id from the direct `state` and pass it to the game server.

## Hardware reports

The launcher can send the processor model, graphics card model and installed memory, only if the player
agrees, to help find problems. Unknown models are empty and unknown memory is 0.

A report is kept only after the same PC's game signs in to a linked account, which must happen within 15
minutes. It is deleted after 30 days, or at once with `clear`. It is never shown to other players.
