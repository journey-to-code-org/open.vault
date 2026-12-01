# Security

open.vault has **not been independently audited**. It uses only standard
primitives from Web Crypto, but how they are put together is this project's
own work, and that is where libraries like this go wrong. Read
[docs/DESIGN.md](docs/DESIGN.md), including what it does not protect
against, before relying on it.

## Reporting a problem

Please don't open a public issue for a security problem. Use GitHub's
**Report a vulnerability** button on this repository's Security tab, which
opens a private report to the maintainers. Say what you found, how to
reproduce it, and which version or commit you looked at.

## What counts

Anything that lets someone without a member's passphrase, recovery code or
unlocked device read a sealed value, plant one, pass off a key as someone
else's, or make the library accept an envelope it should refuse. So does a
mistake in docs/DESIGN.md that claims more than the code does.
