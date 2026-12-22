# Changelog

Changes to this baseline, newest first. Each version is a tag (`vX.Y.Z`). TeamHardened pins one of them; its own [CHANGELOG 🡽](https://codefloe.com/TeamHardened/TeamHardened/src/branch/master/CHANGELOG.md) says when it moves to a newer one and what that changes on its hosts.

## v1.0.3 (2026-12-21)

- Security: syslog-ng 4.13.1. Since 4.13.0 it limits the field names a sender can make it register, which any client that reaches port 6514 could use to exhaust its memory (the collector accepts clients without a certificate unless you set `peer-verify(required-trusted)`). It also fixes a crash with a large `log-msg-size()` and a certificate name check that an embedded NUL byte could fool ([syslog-ng 4.13.0 🡽](https://github.com/syslog-ng/syslog-ng/releases/tag/syslog-ng-4.13.0)). `syslog-ng.conf` now declares `@version: 4.13`; nothing else in it changes.

## v1.0.2 (2026-12-16)

- Fixed: v1.0.1's `.gitignore` held the three names on one line, so it ignored none of them. Each is now a line of its own.

## v1.0.1 (2026-12-16)

- `.gitignore` now lists `.env`, `alert-mail.conf`, `tls/`, which the README has you create and which hold the SMTP login and the CA's and server's private keys. Before, a clone could commit them by accident.

## v1.0.0 (2026-12-16)

- First version as a repository of its own, with its history from TeamHardened's `samples/syslog-collector/` (and `docs/syslog-collector/` before it, where it lived there). The files are those of TeamHardened at that date; links into TeamHardened are now absolute.
