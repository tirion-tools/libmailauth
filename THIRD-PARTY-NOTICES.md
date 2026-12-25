# Third-party notices

The code in this repository is MIT-licensed (`LICENSE`, Copyright (c) 2026 Tirion) unless this file says otherwise.

## Bundled third-party code and data

None.

## Dependencies (not bundled)

Dependencies are not vendored: they are fetched at build time (Rust crates from crates.io, pinned in `Cargo.lock`) under their own licences, and the gate checks their licences (`cargo deny`, `deny.toml`). Nothing from them is redistributed in this repository:

- `base64` (MIT OR Apache-2.0)
- `ed25519-dalek` (BSD-3-Clause)
- `pkcs1`, `pkcs8`, `rsa`, `sha2`, `signature` (MIT OR Apache-2.0)
- `regex` (MIT OR Apache-2.0)
- `serde`, `serde_json` (MIT OR Apache-2.0)
