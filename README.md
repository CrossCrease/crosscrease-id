# CrossCrease ID

The account and friends service behind **CrossCreaseNet**, the friends network of the
[CrossCrease](https://github.com/CrossCrease) games. It gives each player one CrossCrease ID that works
in every supported game: NHL 17, NHL 19, NHL 20, NHL 24 and NHL 27.

It is a small HTTP service written in Python, with an SQLite database and one third-party package
(`bcrypt`). It runs at `https://net.crosscrease.com/v1`.

## What it does

- **One ID per player.** Join with only a name. Other PCs sign in with a one-time code, a password or
  Discord. A player can use a different account name in each game under the same ID.
- **Friends.** Requests, blocks, player search and private chat, shared by all games.
- **Status.** Which game a friend is running, their name there, and where they are in it.
- **Online Versus challenges** between players in the same game and version. NHL 17 also has Custom
  Match, Online Team Play and Drop-In invites.
- **Looking for a match.** A post that other players of the game can answer.

It does not host matches. Each game's own server pairs the players once a challenge is accepted.

## How it fits together

| Caller | Signs with | Uses it to |
| --- | --- | --- |
| CrossCrease launcher | the PC's secret | join, sign in, show friends, chat, get tickets |
| In-game friends panel ([CrossCreaseNet](https://github.com/CrossCrease/CrossCreaseNet)) | the PC's secret | join, sign in, get tickets; everything else goes through the game server |
| Game servers | their server key | link game accounts, report who is playing, pass on panel requests, collect accepted challenges |

Requests are `POST /v1` with a JSON body, signed with HMAC-SHA256.

- [docs/PROTOCOL.md](docs/PROTOCOL.md): every request, its limits and its answers.
- [docs/DESIGN.md](docs/DESIGN.md): why it works this way, and the security model.

## Run it locally

You need Python 3.10 or newer.

```sh
python -m pip install -r requirements.txt
python -m crosscrease_id add-server nhl20     # creates the NHL 20 server's key and prints it
python -m crosscrease_id serve                # http://127.0.0.1:8718/v1
```

`http://127.0.0.1:8718/v1/health` answers `{"ok": true}`. Restart the service after `add-server`; it reads
the keys at start. `python -m crosscrease_id player <name>` shows one ID, its game accounts and its
number of friends.

The service creates two folders next to the code, or under `--root <folder>`:

| Folder | Holds |
| --- | --- |
| `config/` | `servers.json` (game server keys), `ticket-key`, and `discord.json` if you use Discord sign-in |
| `data/` | `crosscrease-id.sqlite3`, the database |

Both hold secrets or player data. Git ignores them; never commit or share them.

### Discord sign-in (optional)

1. Create an application in the [Discord developer portal](https://discord.com/developers/applications).
   Under **OAuth2**, add the redirect `http://127.0.0.1:8718/v1/discord/callback`, or your public address
   with the same path.
2. Write `config/discord.json` and restart the service:

   ```json
   {"client_id": "...", "client_secret": "...", "redirect_uri": "http://127.0.0.1:8718/v1/discord/callback"}
   ```

Without this file, Discord sign-in answers 503 and everything else works.

## Host it

Keep the service on loopback, behind a reverse proxy that provides HTTPS. The proxy must **replace** the
`X-Real-IP` header with the client's address, because the per-address limits depend on it.
[deploy/DEPLOY.md](deploy/DEPLOY.md) has the systemd unit, nginx site and install script used for
`net.crosscrease.com`.

## Test

```sh
PYTHONPATH=tests python -m unittest discover -s tests -t .
```

In PowerShell, run `$env:PYTHONPATH = "tests"` first, then the `python` part.

## Versions

Semantic versioning. The version is in `VERSION` and the changes are in [CHANGELOG.md](CHANGELOG.md).

## License and credit

Copyright (C) 2026 CrossCrease. Licensed under the [GNU Affero General Public License](LICENSE), version 3
or later, with the additional terms in [NOTICE](NOTICE).

In short (the license itself is what counts):

- You may use, change, share and host it, also commercially.
- You must keep the CrossCrease copyright and credit, and mark your changes.
- If you share it, or let people use a changed version over a network, you must offer them its source
  under the same license.
- The CrossCrease and CrossCreaseNet names and logos are not included. Give your own version its own name.

CrossCrease is a community project, not affiliated with or endorsed by Electronic Arts, the NHL, Sony or
Discord.
