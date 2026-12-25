# libmailauth

Pure-Rust client-side email authentication (`mail-auth`, `#![forbid(unsafe_code)]`, zero network/filesystem I/O): produces one verdict per message (`verified`, `verified_forwarded`, `unaligned`, `failed`, or `none`, with `temporary` and `pending_open` flags) from DKIM, ARC, DMARC, trusted `Authentication-Results`, and receiving-server spam verdict headers.

## Modules

- `ar` — RFC 8601 `Authentication-Results` parser.
- `arc` — RFC 8617 ARC chain validation (`ARC-Seal`, `ARC-Message-Signature`, `ARC-Authentication-Results`).
- `dkim` — RFC 6376 / RFC 8463 DKIM verification (RSA-SHA256 >= 1,024 bits and Ed25519-SHA256), canonicalization, delivery-time `x=` expiry, strict `l=` body coverage, and header-only `b=` verification.
- `dmarc` — RFC 7489 DMARC record parsing, organizational-domain fallback, and identifier alignment (`adkim=r|s`).
- `dns` — `TxtTransport` trait and `BrokeredDnsResolver` (bounded replies, key validation, persisted cache).
- `evaluator` — `AuthEvaluator` combining provider-sealed ARC, trusted `Authentication-Results`, and local DKIM/DMARC/forwarder rules into `AuthOutcome`.
- `policy` — `AuthPolicy` and `SealerSigners` (curated sealer-to-signer mapping in `data/sealer-signers.json`).
- `tags` — RFC 6376 tag=value list parser.
- `verdicts` — strict, bounded binding of SpamAssassin, amavis, rspamd, and Exchange Online verdict headers to the receiving server's `Authentication-Results` / `Received` queue ID.

## Scope

In scope:
- receiving-client verdict evaluation (full message and header-only);
- provider verdict header binding and bounded grammars;
- brokered TXT resolution with key validation and cache rules.

Not in scope:
- SPF (clients see messages after the SMTP transaction);
- signing, sealing, or server-side mail processing;
- network I/O, DNS transport, cache persistence, or UI presentation.

## Gates

```sh
tools/container.sh tools/gate.sh            # fmt, clippy, test, audit
```

| Job | What |
|---|---|
| `fmt` | `cargo fmt --check` |
| `clippy` | `cargo clippy --locked --all-targets -- -D warnings` |
| `test` | `cargo test --locked` |
| `audit` | `cargo deny --locked check` |

## Security and licence

Report security issues privately as described in [`SECURITY.md`](SECURITY.md). This repository is not accepting pull requests or issues at this time.

MIT ([`LICENSE`](LICENSE)).
