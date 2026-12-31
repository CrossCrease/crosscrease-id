# CrossCrease ID devlog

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
