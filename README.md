# libmailauth

Pure-Rust (`#![forbid(unsafe_code)]`) client-side email authentication library (`mail-auth`). Produces a single authentication verdict per message (`verified`, `verified_forwarded`, `unaligned`, `failed`, or `none`) from DKIM, ARC, DMARC, trusted `Authentication-Results` headers, and receiving-server spam verdict headers.

## What it does

- **Trust-boundary enforcement:** trusts only the topmost `Authentication-Results` header matching the account's `authserv-id`, or the highest valid provider-sealed `ARC-Authentication-Results`.
- **Stricter local rules:** rejects `l=` signatures shorter than the body, weak RSA keys (< 1,024 bits), `rsa-sha1`, and duplicate `From` headers; evaluates DKIM `x=` expiry at delivery time.
- **Header-only DKIM:** verifies `b=` signatures before downloading full message bodies.
- **Provider verdict binding:** binds SpamAssassin, amavis, rspamd, and Exchange Online headers strictly to the receiving server's stamp or queue ID.
- **No network or filesystem I/O:** all DNS TXT lookups go through a caller-supplied `TxtTransport` with bounded replies, key validation, and caching.

## Usage

```rust
use mail_auth::{
    AuthEvaluator, AuthPolicy, BrokeredDnsResolver, MessageView, SealerSigners, VerdictConfig,
};

let mut dns = BrokeredDnsResolver::new(persisted_rows, &transport, |row| persist(row));
let mut evaluator = AuthEvaluator::new(&mut dns, registrable_domain, now_unix);
let policy = AuthPolicy {
    authserv_id: Some("mx.example.net".into()),
    sealer_signers: SealerSigners::shipped().clone(),
    verdicts: Some(VerdictConfig::for_stamping_server("mx.example.net")),
    ..AuthPolicy::default()
};

let full = evaluator.evaluate(MessageView { from_domain: Some("sender.example"), multiple_from_domains: false }, raw_message, &policy, Some(delivered_at));
let header_only = evaluator.evaluate_header_only(MessageView { from_domain: Some("sender.example"), multiple_from_domains: false }, header_block, rfc822_size, &policy, Some(delivered_at));
```

## Testing

```sh
tools/container.sh tools/gate.sh            # fmt, clippy, test, audit
```

## Reference

See [`docs/reference.md`](docs/reference.md) for policy semantics, delivery-time expiry, header-only DKIM, provider verdict binding, and parser bounds.

## Security and licence

Report security issues privately as described in [`SECURITY.md`](SECURITY.md). This repository is not accepting pull requests or issues at this time.

MIT ([`LICENSE`](LICENSE)). See [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
