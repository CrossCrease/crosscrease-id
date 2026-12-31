# CrossCrease ID devlog

## 2026-12-31 UTC — Limited keys for outside game servers

The first server that CrossCrease does not run (NHL 24, ICEHOUSE) asked to join. A server key acts for
the whole ID of every linked player, friends and chat included. Games not in `OWN_SERVERS` now get only linking, status, place and match invites. `state` through
such a server answers `linked`, because their launcher uses it to see whether an account is linked. Friends and
chat go from the PC, which the service already allowed. All 82 tests passed; with the limit switched off, four of the
seven new ones fail.

A new game whose server CrossCrease runs must be added to `OWN_SERVERS`, or its F3 panel gets 403.

## 2026-12-26 UTC — Optional hardware diagnostics

The launcher signs in with a device session. Its game uses the same ID file to
request a ticket. Keep voluntary hardware in a pending row until a ticket for
that same session, game and ID is followed by a confirmed link. A second PC
must not claim the first one's pending report. Names, device secrets, logs and
addresses are unnecessary. Only the private Manager reads the latest confirmed
snapshot per ID and game. Existing game builds need no packet change.

Returning players reuse verified links. Confirmed all three production server
sources publish account status. The ID service can match a single pending
report to the existing link when that account comes online. Reject ambiguous
pending sessions and accounts already active when the report arrived. A regression test caught a second launch while the first
account was active. Drop that report before a later ticket can attach it to a
different account. All 75 tests passed, including returning players, clearing,
expiry and account changes.
