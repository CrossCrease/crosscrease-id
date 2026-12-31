# Design

How the CrossCrease ID service works and why. The requests themselves are in [PROTOCOL.md](PROTOCOL.md).

## Identity

- **The ID belongs to the player, not to a game.** It is a random id with one unique CrossCrease name.
  Friends, blocks, chat and challenges belong to it, so one friends list covers every game.
- **Game accounts stay on their game servers.** An ID links to at most one account per game, and each
  account keeps its own name. Linking another account of the same game moves the link.
- **Linking needs both sides.** The player's PC gets a ticket from this service and hands it to the game
  server where the account is signed in. The server returns the ticket with its own key. A player cannot
  claim someone else's account, and a server cannot attach an account to an ID whose owner did not ask.
- **Each PC has its own secret**, kept in one file shared by the launcher and every game, so one sign-in
  covers the PC. `signout` revokes one PC.
- **There is no recovery by e-mail**, because no e-mail address is stored. A player who loses their only PC
  needs a password or Discord to get back in.

## Why requests pass through game servers

In NHL 17 and NHL 20 the friends panel talks to its game server over the connection the player is already
signed in on. NHL 27 does the same through its gateway. The game server forwards the request (`act`) for the
ID linked to that account. A new player operation therefore works in every game's panel without new network
code.

Joining, signing in, passwords, tickets and sign-out go from the PC straight to this service over HTTPS,
never through a game server.

## Status

Game servers report their signed-in players every few seconds, and each report replaces the last. A status
expires after 15 seconds, so a player whose game crashed soon shows as offline. Only the running game knows
where the player is in it, so the panel sends that (`where`) with its regular `state` request.

## Challenges and match posts

A challenge is an agreement between two players. This service checks that both may play each other and
records the answer. The game server collects accepted challenges, reserves the players for each other in its
matchmaking and reports the match.

A "looking for a match" post is an open invitation. Answering one creates an ordinary challenge, so the game
servers need nothing extra. Posts are limited to modes that the game's server can pair.

## Polling

Clients poll `state`. There is no push channel, because panels reach the service through request-and-answer
connections on the game servers. One protocol then serves every client.

## Security model

- **Signed requests.** The secret is never sent after sign-in. Every request is signed and timed, and is
  accepted once within a 60-second clock window. The list of accepted signatures is in memory, so a restart
  clears it.
- **Tickets** name the account they are for, work once and last 2 minutes. A ticket copied from a game
  connection is useless for any other account.
- **Passwords** are stored only as bcrypt hashes (cost 12) of a SHA-256 of the normalised password. Hashing
  runs outside the database write lock.
- **Guessing is limited** per address, and per name and address, so a stranger cannot easily lock a player
  out.
- **Game servers are trusted for their own game only.** A server key can act for IDs linked to that game's
  accounts. It cannot get tickets, change passwords or sign PCs out.
- **Outside game servers get less.** The key of a server that CrossCrease does not run (any game not in
  `OWN_SERVERS`) links accounts, reports status and handles match invites. Friends, chat, player lists and
  settings are refused, because they belong to the whole ID and not to one game. The player's PC asks for them
  directly.
- **PC secrets are stored as they are**, because checking an HMAC needs the key. Protect the database like a
  password file.
- **Request bodies are never logged**, because they hold signatures, names and messages.
- **Chat is not end-to-end encrypted.** Messages are deleted after 7 days.

## Limits of the current design

The service uses one thread per open request and one SQLite database. That suits the current number of
players. Before it grows a lot, the first steps would be a cheap "nothing changed" answer to `state`, then long
polling for the launcher.
