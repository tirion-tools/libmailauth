# libmailauth

Client-side email authentication for .NET 10 (NativeAOT-compatible), built on [MimeKit](https://github.com/jstedfast/MimeKit) 5. Produces a single authentication verdict per message (`verified`, `verified_forwarded`, `unaligned`, `failed`, or `none`) from DKIM, ARC, DMARC, trusted `Authentication-Results` headers, and receiving-server spam verdict headers.

## What it does

- **Trust-boundary enforcement:** trusts only the topmost `Authentication-Results` header matching the account's `authserv-id`, or the highest valid provider-sealed `ARC-Authentication-Results`.
- **Stricter local rules:** rejects `l=` signatures shorter than the body, weak RSA keys (< 1,024 bits), `rsa-sha1`, and duplicate `From` headers; evaluates DKIM `x=` expiry at delivery time.
- **Header-only DKIM:** verifies `b=` signatures before downloading full message bodies.
- **Provider verdict binding:** binds SpamAssassin, amavis, rspamd, and Exchange Online headers strictly to the receiving server's stamp or queue ID.
- **No direct I/O or reflection:** all DNS TXT lookups go through a caller-supplied `ITxtTransport` with bounded replies and caching.

## Usage

```csharp
using MailAuth;

var dns = new BrokeredDnsResolver(persistedRows, transport, row => Persist(row));
var evaluator = new AuthEvaluator(dns, registrableDomain);
var policy = new AuthPolicy(
    AuthservId: "mx.example.net",
    ProviderSealers: [],
    ForwarderSealers: [],
    SealerSigners: SealerSigners.Shipped,
    Verdicts: VerdictConfig.ForStampingServer("mx.example.net"));

AuthOutcome full = evaluator.Evaluate(message, rawMessage, policy, deliveredAt);
AuthOutcome headerOnly = evaluator.EvaluateHeaderOnly(message, headerBlock, rfc822Size, policy, deliveredAt);
```

## Testing

```sh
tools/container.sh tools/gate.sh            # format, build, test, fuzz, audit
tools/container.sh tools/gate.sh test       # xunit v3 tests only
```

## Reference

See [`docs/reference.md`](docs/reference.md) for MimeKit workaround tracking, delivery-time and history-rule semantics, parser bounds, test fixtures, and SharpFuzz targets.

## Security and licence

Report security issues privately as described in [`SECURITY.md`](SECURITY.md). This repository is not accepting pull requests or issues at this time.

MIT ([`LICENSE`](LICENSE)). See [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
