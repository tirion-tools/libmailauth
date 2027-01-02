//! RFC 6376 / RFC 8463 DKIM verification, canonicalization, delivery-time expiry, and header-only verification.

use std::collections::HashSet;

use base64::Engine as _;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256};
use signature::Verifier;

use crate::dns::{BrokeredDnsResolver, DnsQueryStatus, parse_rsa_public_key};
use crate::tags::Tags;

/// One raw header field: lower-cased name and Latin-1 raw text with CRLF terminator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderField {
    pub name: String,
    pub raw: String,
}

impl HeaderField {
    /// Returns the raw header value after the first `:` (without the trailing CRLF).
    #[must_use]
    pub fn value(&self) -> &str {
        let after = self.raw.find(':').map_or("", |c| &self.raw[c + 1..]);
        after.strip_suffix("\r\n").unwrap_or(after)
    }
}

/// DKIM verification status for a single `DKIM-Signature` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimStatus {
    Pass,
    Fail,
    TempError,
    PermError,
}

impl DkimStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

/// Outcome of verifying one `DKIM-Signature` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimVerification {
    pub status: DkimStatus,
    pub domain: String,
    pub selector: String,
    pub tags: Tags,
}

/// Returns true when a raw header line (bytes before `\n`) consists solely of ASCII
/// whitespace (`' '`, `'\t'`, `'\r'`, `'\x0C'`).
#[inline]
fn is_ascii_ws_line(raw_line: &[u8]) -> bool {
    raw_line
        .iter()
        .all(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\x0C'))
}

/// Returns true when a raw header line (bytes before `\n`) contains at least one
/// non-ASCII-whitespace byte before a `:` delimiter, matching `mail-parser 0.11.9`'s
/// `parse_header_name()`.
#[inline]
fn line_has_header_name(raw_line: &[u8]) -> bool {
    let mut saw_non_ws = false;
    for &b in raw_line {
        if b == b':' {
            if saw_non_ws {
                return true;
            }
        } else if !b.is_ascii_whitespace() {
            saw_non_ws = true;
        }
    }
    false
}

/// Updates `in_header_field` after consuming a non-EOH header line (bytes before `\n`),
/// matching `mail-parser 0.11.9`'s exact `parse_headers` / `parse_header_name` semantics:
/// - While inside an open header field (`in_header_field`), a line starting with SP/HT is
///   an FWS continuation (`in_header_field` stays `true`).
/// - Any non-FWS line opens a header field (`true`) only when it has a non-whitespace byte
///   before `:`; any non-FWS colonless line resets `in_header_field = false`.
/// - When `!in_header_field`, a non-EOH SP/HT-prefixed line enters `mail-parser`'s outer
///   loop (which skips leading whitespace and calls `parse_header_name`), so it opens a
///   header field iff `line_has_header_name(raw_line)` (and is flagged by
///   [`has_colonless_followed_by_fws`]).
#[inline]
fn next_in_header_field(raw_line: &[u8], in_header_field: bool) -> bool {
    if in_header_field && matches!(raw_line.first(), Some(b' ' | b'\t')) {
        true
    } else {
        line_has_header_name(raw_line)
    }
}

/// Returns true when a raw header line (bytes before `\n`) terminates the header block,
/// matching `mail-parser 0.11.9`'s exact FWS/EOH semantics:
/// - When not inside an open header field (`!in_header_field`), any line containing solely
///   ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\x0C'`) is EOH.
/// - While inside an open header field (`in_header_field`), a line starting with `' '`
///   or `'\t'` is a folded continuation (FWS, matching `mail-parser`'s `try_next_is_space()`),
///   NOT EOH; lines containing only `'\r'` / `'\x0C'` (or starting with `'\r'` / `'\x0C'`
///   followed by ASCII whitespace) ARE EOH.
#[inline]
fn is_eoh_line(raw_line: &[u8], in_header_field: bool) -> bool {
    if !is_ascii_ws_line(raw_line) {
        return false;
    }
    if in_header_field && matches!(raw_line.first(), Some(b' ' | b'\t')) {
        return false;
    }
    true
}

/// Byte offset of the end of the header block (including the separating blank line).
///
/// Matches `mail-parser`'s exact FWS/EOH boundary so bare-CR (`\r\r\n`), form-feed blank
/// lines, or whitespace-only lines after colonless lines cannot split DKIM body hashing from
/// rendered body content, while folded continuation lines starting with SP/HTAB remain inside
/// an open header field.
#[must_use]
pub fn header_length(raw: &[u8]) -> usize {
    let mut pos = 0usize;
    let mut in_header_field = false;
    while pos < raw.len() {
        if let Some(off) = raw[pos..].iter().position(|&b| b == b'\n') {
            let line_end = pos + off;
            let line = &raw[pos..line_end];
            if is_eoh_line(line, in_header_field) {
                return line_end + 1;
            }
            in_header_field = next_in_header_field(line, in_header_field);
            pos = line_end + 1;
        } else {
            return raw.len();
        }
    }
    raw.len()
}

/// Returns true when `header` contains a folded whitespace-only line (`\n[ \t]+\r?\n` or
/// any `[ \t]`-leading ASCII-whitespace-only line inside an open header field before EOH).
/// Such lines are treated as FWS continuations by `mail-parser` but as EOH by strict RFC 5322
/// parsers, enabling header/body smuggling differentials.
#[must_use]
pub fn has_whitespace_only_header_line(header: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut in_header_field = false;
    while pos < header.len() {
        let nl = header[pos..].iter().position(|&b| b == b'\n').map(|o| pos + o);
        let line = match nl {
            Some(end) => &header[pos..end],
            None => &header[pos..],
        };
        if is_eoh_line(line, in_header_field) {
            return false;
        }
        if in_header_field && is_ascii_ws_line(line) {
            return true;
        }
        in_header_field = next_in_header_field(line, in_header_field);
        pos = match nl {
            Some(end) => end + 1,
            None => break,
        };
    }
    false
}

/// Returns true when `header` contains a non-EOH SP/HT-prefixed line when no header field is
/// currently open (e.g. a colonless line followed by a SP/HT-prefixed line like
/// `NoColon\r\n Subject: FAKE\r\n`, or a leading SP/HT header line).
///
/// `mail-parser` skips leading ASCII whitespace outside an open header field and parses
/// `Subject: FAKE` as a real header, whereas RFC 5322/DKIM verifiers treat it as either a
/// continuation or invalid field name — enabling DKIM header injection differentials.
#[must_use]
pub fn has_colonless_followed_by_fws(header: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut in_header_field = false;
    while pos < header.len() {
        let nl = header[pos..].iter().position(|&b| b == b'\n').map(|o| pos + o);
        let line = match nl {
            Some(end) => &header[pos..end],
            None => &header[pos..],
        };
        if is_eoh_line(line, in_header_field) {
            return false;
        }
        if !in_header_field && matches!(line.first(), Some(b' ' | b'\t')) {
            return true;
        }
        in_header_field = next_in_header_field(line, in_header_field);
        pos = match nl {
            Some(end) => end + 1,
            None => break,
        };
    }
    false
}

/// Parses a raw header block into unfolded-boundary [`HeaderField`] entries (CRLF line endings).
#[must_use]
pub fn parse_header_fields(header: &[u8]) -> Vec<HeaderField> {
    // Latin-1 decode (byte -> char) and normalize line endings to CRLF.
    let mut text = String::with_capacity(header.len() + header.len() / 16);
    let mut i = 0;
    while i < header.len() {
        let b = header[i];
        if b == b'\r' && i + 1 < header.len() && header[i + 1] == b'\n' {
            text.push_str("\r\n");
            i += 2;
        } else if b == b'\n' {
            text.push_str("\r\n");
            i += 1;
        } else {
            text.push(char::from(b));
            i += 1;
        }
    }

    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_header_field = false;
    for line in text.split("\r\n") {
        if is_eoh_line(line.as_bytes(), in_header_field) {
            break;
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && in_header_field {
            cur.push_str(line);
            cur.push_str("\r\n");
            continue;
        }
        if !cur.is_empty() {
            fields.push(make_field(std::mem::take(&mut cur)));
        }
        in_header_field = next_in_header_field(line.as_bytes(), false);
        cur.push_str(line);
        cur.push_str("\r\n");
    }
    if !cur.is_empty() {
        fields.push(make_field(cur));
    }
    fields
}

fn make_field(raw: String) -> HeaderField {
    // RFC 5322 obs-optional-field: `:` must appear on the first line; only trailing SP/HT before
    // `:` is allowed, and all field-name bytes must be valid ftext (33..=126, excluding ':').
    let first_line = raw.split("\r\n").next().unwrap_or("");
    let name = match first_line.find(':') {
        Some(c) if c > 0 => {
            let field = first_line[..c].trim_end_matches([' ', '\t']);
            if !field.is_empty() && field.bytes().all(|b| (33..=126).contains(&b) && b != b':') {
                field.to_ascii_lowercase()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    };
    HeaderField { name, raw }
}

/// RFC 6376 §3.4.1 simple / §3.4.2 relaxed header canonicalization of one field.
#[must_use]
pub fn canonicalize_header(raw: &str, relaxed: bool) -> String {
    if !relaxed {
        return raw.to_string();
    }
    let Some(c) = raw.find(':') else {
        return raw.to_string();
    };
    let name = raw[..c].trim().to_ascii_lowercase();
    let mut v = String::with_capacity(raw.len());
    let mut ws = false;
    let rest = raw[c + 1..].replace("\r\n", "");
    for ch in rest.chars() {
        if ch == ' ' || ch == '\t' {
            ws = true;
            continue;
        }
        if ws && !v.is_empty() {
            v.push(' ');
        }
        ws = false;
        v.push(ch);
    }
    format!("{name}:{v}\r\n")
}

/// Removes the value of the `b=` tag from a `DKIM-Signature`, `ARC-Message-Signature`, or `ARC-Seal` field.
#[must_use]
pub fn without_b_tag(raw: &str) -> String {
    let Some(colon) = raw.find(':') else {
        return raw.to_string();
    };
    let mut pos = colon + 1;
    while pos < raw.len() {
        let semi = raw[pos..].find(';').map(|off| pos + off);
        let end = semi.unwrap_or(raw.len());
        if let Some(eq_off) = raw[pos..end].find('=') {
            let eq = pos + eq_off;
            let k = raw[pos..eq].trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
            if k == "b" {
                let mut keep = end;
                if semi.is_none() {
                    while keep > eq + 1 && matches!(raw.as_bytes()[keep - 1], b'\r' | b'\n') {
                        keep -= 1;
                    }
                }
                let mut out = String::with_capacity(raw.len());
                out.push_str(&raw[..=eq]);
                out.push_str(&raw[keep..]);
                return out;
            }
        }
        pos = end + 1;
    }
    raw.to_string()
}

/// Computes `(sha256_digest, full_canonical_body_len)` over `body` using RFC 6376 §3.4.3/§3.4.4.
/// When `max_len` is `Some(l)`, hashes at most `l` canonical bytes while still returning the
/// full canonical body length so the caller can enforce strict `l=` rejection.
#[must_use]
pub fn canonicalize_body_sha256(
    body: &[u8],
    relaxed: bool,
    max_len: Option<u64>,
) -> ([u8; 32], u64) {
    let mut hasher = Sha256::new();
    let mut hashed: u64 = 0;
    let mut feed = |bytes: &[u8]| {
        if let Some(lim) = max_len {
            let rem = lim.saturating_sub(hashed) as usize;
            if rem == 0 {
                return;
            }
            let take = rem.min(bytes.len());
            hasher.update(&bytes[..take]);
            hashed += take as u64;
        } else {
            hasher.update(bytes);
            hashed += bytes.len() as u64;
        }
    };

    let mut total: u64 = 0;
    let mut pending_empty: u64 = 0;
    let mut pos = 0usize;
    let mut line_buf = Vec::new();
    while pos < body.len() {
        let nl = body[pos..].iter().position(|&b| b == b'\n');
        let stop = nl.map_or(body.len(), |off| pos + off);
        let line_end = if stop > pos && body[stop - 1] == b'\r' {
            stop - 1
        } else {
            stop
        };
        line_buf.clear();
        if !relaxed {
            line_buf.extend_from_slice(&body[pos..line_end]);
        } else {
            let mut ws = false;
            for &c in &body[pos..line_end] {
                if c == b' ' || c == b'\t' {
                    ws = true;
                    continue;
                }
                if ws {
                    line_buf.push(b' ');
                    ws = false;
                }
                line_buf.push(c);
            }
        }
        if line_buf.is_empty() {
            pending_empty += 1;
        } else {
            for _ in 0..pending_empty {
                feed(b"\r\n");
            }
            feed(&line_buf);
            feed(b"\r\n");
            total += pending_empty * 2 + (line_buf.len() as u64) + 2;
            pending_empty = 0;
        }
        pos = nl.map_or(body.len(), |_| stop + 1);
    }
    if total == 0 && !relaxed {
        feed(b"\r\n");
        total = 2;
    }
    (hasher.finalize().into(), total)
}

/// Builds the RFC 6376 §5.4.2 signed-header byte sequence for a `DKIM-Signature` or
/// `ARC-Message-Signature` field at `sig_index`.
#[must_use]
pub fn build_signed_headers(
    sig_index: usize,
    fields: &[HeaderField],
    h_tag: &str,
    relaxed_header: bool,
) -> Vec<u8> {
    let mut used = HashSet::new();
    let mut data = String::new();
    for name in h_tag
        .split(':')
        .map(|x| x.trim().to_ascii_lowercase())
        .filter(|x| !x.is_empty())
    {
        for i in (0..fields.len()).rev() {
            if i == sig_index || used.contains(&i) || fields[i].name != name {
                continue;
            }
            used.insert(i);
            data.push_str(&canonicalize_header(&fields[i].raw, relaxed_header));
            break;
        }
    }
    let self_hdr = canonicalize_header(&without_b_tag(&fields[sig_index].raw), relaxed_header);
    let trimmed = self_hdr.strip_suffix("\r\n").unwrap_or(&self_hdr);
    data.push_str(trimmed);
    // Encode Latin-1 characters back to raw bytes.
    data.chars().map(|c| c as u8).collect()
}

/// Verifies a DKIM/ARC cryptographic signature (`b=`) against a DNS key TXT record.
#[must_use]
pub fn verify_crypto_signature(alg: &str, record: &str, input: &[u8], sig_b64: &str) -> bool {
    let kt = Tags::parse(record);
    let p = kt.get("p").unwrap_or("");
    if p.is_empty() {
        return false; // revoked
    }
    let kk = kt.get("k").unwrap_or("rsa").to_ascii_lowercase();
    if (alg == "rsa-sha256") != (kk == "rsa") {
        return false;
    }
    if let Some(kh) = kt.get("h")
        && !kh
            .split(':')
            .any(|x| x.trim().eq_ignore_ascii_case("sha256"))
    {
        return false;
    }
    let Ok(sig) = base64::engine::general_purpose::STANDARD.decode(sig_b64) else {
        return false;
    };
    let Ok(key_bytes) = base64::engine::general_purpose::STANDARD.decode(p) else {
        return false;
    };

    if kk == "rsa" {
        let Some(rsa_key) = parse_rsa_public_key(&key_bytes) else {
            return false;
        };
        if rsa_key.n().bits() < 1024 {
            return false;
        }
        let Ok(rsa_sig) = RsaSignature::try_from(sig.as_slice()) else {
            return false;
        };
        let vk = RsaVerifyingKey::<Sha256>::new(rsa_key);
        return vk.verify(input, &rsa_sig).is_ok();
    }
    if kk == "ed25519" {
        let Ok(pk_arr): Result<[u8; 32], _> = key_bytes.try_into() else {
            return false;
        };
        let Ok(vk) = EdVerifyingKey::from_bytes(&pk_arr) else {
            return false;
        };
        let Ok(ed_sig) = EdSignature::from_slice(&sig) else {
            return false;
        };
        // RFC 8463 §3.3: Ed25519-SHA256 signs the SHA-256 digest of the canonicalized headers.
        let hash = Sha256::digest(input);
        return vk.verify(&hash, &ed_sig).is_ok();
    }
    false
}

/// Parses `x=` expiry timestamp in Unix seconds (plain decimal digits only).
#[must_use]
pub fn parse_expiry(tags: &Tags) -> Option<i64> {
    let xs = tags.get("x")?;
    if !xs.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    xs.parse::<i64>().ok()
}

/// Verifies a single `DKIM-Signature` header against the full message (`raw`).
///
/// Enforces strict client-side rules:
/// - Rejects `rsa-sha1` (only `rsa-sha256` and `ed25519-sha256` count).
/// - Requires `v=1`, `d=`, `s=`, `bh=`, `b=`, `h=` containing `from`.
/// - Checks `x=` against `delivered_at` when supplied (else against `now`).
/// - Checks `t=s` key flag strict `i=` alignment.
/// - Rejects `l=` when canonicalized body length exceeds `l=`.
pub fn verify_dkim(
    dns: &mut BrokeredDnsResolver<'_>,
    fields: &[HeaderField],
    sig_index: usize,
    body: &[u8],
    delivered_at: Option<i64>,
    now: i64,
) -> DkimVerification {
    let raw = &fields[sig_index].raw;
    let val = raw.find(':').map_or("", |c| &raw[c + 1..]);
    let tags = Tags::parse(val);
    let d = tags.get("d").unwrap_or("").to_ascii_lowercase();
    let s = tags.get("s").unwrap_or("").to_string();
    let a = tags.get("a").unwrap_or("").to_ascii_lowercase();

    let make = |status| DkimVerification {
        status,
        domain: d.clone(),
        selector: s.clone(),
        tags: tags.clone(),
    };

    let (Some(v), Some(bh), Some(b), Some(h)) =
        (tags.get("v"), tags.get("bh"), tags.get("b"), tags.get("h"))
    else {
        return make(DkimStatus::PermError);
    };
    if v != "1" || d.is_empty() || s.is_empty() {
        return make(DkimStatus::PermError);
    }
    let signs_from = h.split(':').any(|x| x.trim().eq_ignore_ascii_case("from"));
    if !signs_from {
        return make(DkimStatus::PermError);
    }
    let check_time = delivered_at.unwrap_or(now);
    if let Some(x) = parse_expiry(&tags)
        && x < check_time
    {
        return make(DkimStatus::PermError);
    }
    if a != "rsa-sha256" && a != "ed25519-sha256" {
        return make(DkimStatus::Fail);
    }

    let c_val = tags
        .get("c")
        .unwrap_or("simple/simple")
        .to_ascii_lowercase();
    let mut c_parts = c_val.split('/');
    let relaxed_hdr = c_parts.next() == Some("relaxed");
    let relaxed_body = c_parts.next() == Some("relaxed");

    let l_limit = match tags.get("l") {
        None => None,
        Some(ls) => {
            if !ls.bytes().all(|ch| ch.is_ascii_digit()) {
                return make(DkimStatus::PermError);
            }
            match ls.parse::<u64>() {
                Ok(n) => Some(n),
                Err(_) => return make(DkimStatus::PermError),
            }
        }
    };

    // Query DNS key record.
    let qname = format!("{s}._domainkey.{d}");
    let answer = dns.query_txt(&qname);
    if answer.status == DnsQueryStatus::TemporaryFailure {
        return make(DkimStatus::TempError);
    }
    if answer.status != DnsQueryStatus::Success || answer.records.is_empty() {
        return make(DkimStatus::PermError);
    }
    let record = &answer.records[0];
    let kt = Tags::parse(record);
    if kt.get("p").unwrap_or("").is_empty() {
        return make(DkimStatus::PermError); // revoked
    }
    // RFC 6376 §3.6.1 key flag t=s: i= domain must equal d=
    if let Some(flags) = kt.get("t")
        && flags.split(':').any(|f| f.trim() == "s")
        && let Some(i_tag) = tags.get("i")
    {
        let i_dom = i_tag
            .rsplit_once('@')
            .map_or(i_tag, |(_, dom)| dom)
            .trim_end_matches('.');
        if !i_dom.eq_ignore_ascii_case(d.trim_end_matches('.')) {
            return make(DkimStatus::PermError);
        }
    }

    // Verify body hash & reject partial-body l=.
    let (digest, full_body_len) = canonicalize_body_sha256(body, relaxed_body, l_limit);
    let expected_bh = match base64::engine::general_purpose::STANDARD.decode(bh) {
        Ok(bytes) => bytes,
        Err(_) => return make(DkimStatus::Fail),
    };
    if digest.as_slice() != expected_bh.as_slice() {
        return make(DkimStatus::Fail);
    }
    if let Some(l) = l_limit
        && full_body_len > l
    {
        return make(DkimStatus::Fail);
    }

    // Verify header signature b=.
    let input = build_signed_headers(sig_index, fields, h, relaxed_hdr);
    if verify_crypto_signature(&a, record, &input, b) {
        make(DkimStatus::Pass)
    } else {
        make(DkimStatus::Fail)
    }
}

/// Header-only DKIM check: checks `b=` without the body.
pub fn verify_dkim_header_only(
    dns: &mut BrokeredDnsResolver<'_>,
    fields: &[HeaderField],
    sig_index: usize,
    raw_body_len: u64,
    delivered_at: Option<i64>,
) -> DkimVerification {
    let raw = &fields[sig_index].raw;
    let val = raw.find(':').map_or("", |c| &raw[c + 1..]);
    let tags = Tags::parse(val);
    let d = tags.get("d").unwrap_or("").to_ascii_lowercase();
    let s = tags.get("s").unwrap_or("").to_string();
    let a = tags.get("a").unwrap_or("").to_ascii_lowercase();

    let make = |status| DkimVerification {
        status,
        domain: d.clone(),
        selector: s.clone(),
        tags: tags.clone(),
    };

    let (Some(v), Some(_bh), Some(b), Some(h)) =
        (tags.get("v"), tags.get("bh"), tags.get("b"), tags.get("h"))
    else {
        return make(DkimStatus::PermError);
    };
    if v != "1" || d.is_empty() || s.is_empty() {
        return make(DkimStatus::PermError);
    }
    if !h.split(':').any(|x| x.trim().eq_ignore_ascii_case("from")) {
        return make(DkimStatus::PermError);
    }
    let check_time = delivered_at.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |dur| i64::try_from(dur.as_secs()).unwrap_or(i64::MAX))
    });
    if let Some(x) = parse_expiry(&tags)
        && x < check_time
    {
        return make(DkimStatus::PermError);
    }
    if a != "rsa-sha256" && a != "ed25519-sha256" {
        return make(DkimStatus::Fail);
    }
    if let Some(ls) = tags.get("l") {
        if !ls.bytes().all(|ch| ch.is_ascii_digit()) {
            return make(DkimStatus::PermError);
        }
        let Ok(l) = ls.parse::<u64>() else {
            return make(DkimStatus::PermError);
        };
        if l < raw_body_len {
            return make(DkimStatus::Fail);
        }
    }

    let qname = format!("{s}._domainkey.{d}");
    let answer = dns.query_txt(&qname);
    if answer.status == DnsQueryStatus::TemporaryFailure {
        return make(DkimStatus::TempError);
    }
    if answer.status != DnsQueryStatus::Success || answer.records.is_empty() {
        return make(DkimStatus::Fail);
    }
    let record = &answer.records[0];
    let kt = Tags::parse(record);
    if kt.get("p").unwrap_or("").is_empty() {
        return make(DkimStatus::PermError); // revoked
    }
    // RFC 6376 §3.6.1 key flag t=s: i= domain must equal d=
    if let Some(flags) = kt.get("t")
        && flags.split(':').any(|f| f.trim() == "s")
        && let Some(i_tag) = tags.get("i")
    {
        let i_dom = i_tag
            .rsplit_once('@')
            .map_or(i_tag, |(_, dom)| dom)
            .trim_end_matches('.');
        if !i_dom.eq_ignore_ascii_case(d.trim_end_matches('.')) {
            return make(DkimStatus::PermError);
        }
    }
    let c_val = tags
        .get("c")
        .unwrap_or("simple/simple")
        .to_ascii_lowercase();
    let relaxed_hdr = c_val.split('/').next() == Some("relaxed");
    let input = build_signed_headers(sig_index, fields, h, relaxed_hdr);
    if verify_crypto_signature(&a, record, &input, b) {
        make(DkimStatus::Pass)
    } else {
        make(DkimStatus::Fail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_headers_and_strips_b_tag() {
        let raw =
            "DKIM-Signature: v=1; a=rsa-sha256;\r\n\td=example.com; b=AAAA\r\n\tBBBB; bh=CCCC\r\n";
        let stripped = without_b_tag(raw);
        assert_eq!(
            stripped,
            "DKIM-Signature: v=1; a=rsa-sha256;\r\n\td=example.com; b=; bh=CCCC\r\n"
        );
        let canon = canonicalize_header(&stripped, true);
        assert_eq!(
            canon,
            "dkim-signature:v=1; a=rsa-sha256; d=example.com; b=; bh=CCCC\r\n"
        );
    }

    #[test]
    fn canonicalizes_body_simple_and_relaxed() {
        let body = b"Hello   world  \r\n\r\n\r\n";
        let (_, len_relaxed) = canonicalize_body_sha256(body, true, None);
        // "Hello world\r\n" = 13 bytes
        assert_eq!(len_relaxed, 13);

        let (_, len_simple_empty) = canonicalize_body_sha256(b"", false, None);
        assert_eq!(len_simple_empty, 2);
        let (_, len_relaxed_empty) = canonicalize_body_sha256(b"", true, None);
        assert_eq!(len_relaxed_empty, 0);
    }

    #[test]
    fn header_field_names_match_rfc5322_ftext() {
        let raw = b"From : <a@x.test>\r\nFrom\t: <b@x.test>\r\nFrom\r\n : <c@x.test>\r\n\x0bFrom: <d@x.test>\r\nFrom: <e@x.test>\r\n\r\n";
        let fields = parse_header_fields(raw);
        let froms: Vec<&HeaderField> = fields.iter().filter(|f| f.name == "from").collect();
        // `From :`, `From\t:`, and `From:` are valid From fields; folded `From\r\n :` and `\x0bFrom:` are not.
        assert_eq!(froms.len(), 3);
    }

    #[test]
    fn verify_dkim_header_only_enforces_strict_ts_alignment_revoked_key_and_expiry() {
        use crate::dns::{TxtReply, TxtStatus, TxtTransport};
        use ed25519_dalek::{Signer, SigningKey};

        struct MapTxt(Vec<(String, String)>);
        impl TxtTransport for MapTxt {
            fn ask(&self, name: &str) -> Option<TxtReply> {
                let low = name.to_ascii_lowercase();
                let recs: Vec<String> = self
                    .0
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(&low))
                    .map(|(_, v)| v.clone())
                    .collect();
                Some(TxtReply {
                    status: if recs.is_empty() {
                        TxtStatus::NxDomain
                    } else {
                        TxtStatus::Ok
                    },
                    records: recs,
                    ttl: 300,
                })
            }
        }

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_b64 = base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());
        let strict_rec = format!("v=DKIM1; k=ed25519; t=s; p={pk_b64}");
        let revoked_rec = "v=DKIM1; k=ed25519; p=".to_string();

        let sign_fields = |sig_hdr_no_b: &str| -> Vec<HeaderField> {
            let mut fields = vec![
                HeaderField {
                    name: "dkim-signature".into(),
                    raw: format!("DKIM-Signature: {sig_hdr_no_b}b=\r\n"),
                },
                HeaderField {
                    name: "from".into(),
                    raw: "From: alice@sub.example.com\r\n".into(),
                },
            ];
            let input = build_signed_headers(0, &fields, "from", true);
            let sig = sk.sign(&Sha256::digest(&input));
            let b_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
            fields[0].raw = format!("DKIM-Signature: {sig_hdr_no_b}b={b_b64}\r\n");
            fields
        };

        let transport = MapTxt(vec![
            ("s1._domainkey.example.com".into(), strict_rec),
            ("rev._domainkey.example.com".into(), revoked_rec),
        ]);
        let mut dns = BrokeredDnsResolver::new(Vec::new(), &transport, |_| {}, || 1_750_000_000);

        // 1. t=s with i=@sub.example.com != d=example.com -> PermError
        let sub_fields = sign_fields(
            "v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.com; s=s1; i=@sub.example.com; h=from; bh=AAAA; ",
        );
        let r_sub = verify_dkim_header_only(&mut dns, &sub_fields, 0, 0, Some(1_750_000_000));
        assert_eq!(r_sub.status, DkimStatus::PermError);

        // 2. t=s with exact i=@example.com == d=example.com -> Pass
        let exact_fields = sign_fields(
            "v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.com; s=s1; i=@example.com; h=from; bh=AAAA; ",
        );
        let r_exact = verify_dkim_header_only(&mut dns, &exact_fields, 0, 0, Some(1_750_000_000));
        assert_eq!(r_exact.status, DkimStatus::Pass);

        // 3. Revoked key (p=) -> PermError
        let rev_fields = sign_fields(
            "v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.com; s=rev; h=from; bh=AAAA; ",
        );
        let r_rev = verify_dkim_header_only(&mut dns, &rev_fields, 0, 0, Some(1_750_000_000));
        assert_eq!(r_rev.status, DkimStatus::PermError);

        // 4. Expired x= checked even when delivered_at is None -> PermError
        let exp_fields = sign_fields(
            "v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.com; s=s1; h=from; x=1000; bh=AAAA; ",
        );
        let r_exp = verify_dkim_header_only(&mut dns, &exp_fields, 0, 0, None);
        assert_eq!(r_exp.status, DkimStatus::PermError);
    }

    #[test]
    fn eoh_and_fws_match_mail_parser_and_detect_whitespace_only_header_lines() {
        // 1. At offset 0 (before any header), any ASCII-whitespace-only line is EOH.
        for leading in [
            &b" \r\nFrom: a@b\r\n\r\n"[..],
            b"\t\r\nFrom: a@b\r\n\r\n",
            b"\r\r\nFrom: a@b\r\n\r\n",
            b"\x0C \r\nFrom: a@b\r\n\r\n",
            b"\nFrom: a@b\r\n\r\n",
        ] {
            let nl = leading.iter().position(|&b| b == b'\n').unwrap();
            assert_eq!(header_length(leading), nl + 1);
            assert!(parse_header_fields(leading).is_empty());
            assert!(!has_whitespace_only_header_line(leading));
        }

        // 2. After a header line, `\r\n \r\n` and `\r\n\t\r\n` are FWS continuations (NOT EOH),
        //    matching mail-parser's `try_next_is_space()`, AND flagged by
        //    `has_whitespace_only_header_line`.
        let folded_sp = b"X-Fold: 1\r\n \r\nFrom: a@example.com\r\n\r\nBody";
        let expected_hdr_len = b"X-Fold: 1\r\n \r\nFrom: a@example.com\r\n\r\n".len();
        assert_eq!(header_length(folded_sp), expected_hdr_len);
        let fields = parse_header_fields(&folded_sp[..expected_hdr_len]);
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "x-fold");
        assert_eq!(fields[1].name, "from");
        assert!(has_whitespace_only_header_line(
            &folded_sp[..expected_hdr_len]
        ));

        let folded_tab = b"X-Fold: 1\n\t\nFrom: a@example.com\n\nBody";
        assert_eq!(
            header_length(folded_tab),
            b"X-Fold: 1\n\t\nFrom: a@example.com\n\n".len()
        );
        assert!(has_whitespace_only_header_line(folded_tab));

        // 3. After a header line, `\r\r\n`, `\r\r\r\n`, `\x0C\r\n`, `\x0C \r\n` ARE EOH.
        for sep in [&b"\r\r\n"[..], b"\r\r\r\n", b"\x0C\r\n", b"\x0C \r\n"] {
            let mut raw = b"From: a@example.com\r\n".to_vec();
            raw.extend_from_slice(sep);
            let eoh = raw.len();
            raw.extend_from_slice(b"Body line\r\n\r\n");
            assert_eq!(header_length(&raw), eoh, "sep={sep:?}");
            let parsed = parse_header_fields(&raw[..eoh]);
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].name, "from");
            assert!(!has_whitespace_only_header_line(&raw[..eoh]));
        }

        // 4. Legitimate folded continuation and whitespace-only lines in the BODY do not trigger.
        let clean = b"Subject: hello\r\n world\r\nFrom: a@example.com\r\n\r\n \r\n\t\r\nBody";
        let clean_hdr = header_length(clean);
        assert!(!has_whitespace_only_header_line(&clean[..clean_hdr]));
        assert!(!has_whitespace_only_header_line(clean));
        assert!(!has_colonless_followed_by_fws(&clean[..clean_hdr]));

        // 5. Colonless line resets `in_header_field = false`, so a following ` \r\n` IS EOH
        //    (matching `mail-parser`), and a colonless line followed by a SP/HT-prefixed line
        //    (`NoColon\r\n Subject: FAKE\r\n`) is detected by `has_colonless_followed_by_fws`.
        let colonless_eoh = b"From: a@b\r\nNoColon\r\n \r\nBody";
        assert_eq!(header_length(colonless_eoh), b"From: a@b\r\nNoColon\r\n \r\n".len());
        let cf = parse_header_fields(colonless_eoh);
        assert_eq!(cf.len(), 2);
        assert_eq!(cf[0].name, "from");
        assert_eq!(cf[1].name, "");
        assert!(!has_whitespace_only_header_line(colonless_eoh));
        assert!(!has_colonless_followed_by_fws(colonless_eoh));

        let injected = b"From: a@b\r\nNoColon\r\n Subject: FAKE\r\n\r\nBody";
        assert!(has_colonless_followed_by_fws(injected));
        let injected_top = b"NoColon\r\n Subject: FAKE\r\nFrom: a@b\r\n\r\nBody";
        assert!(has_colonless_followed_by_fws(injected_top));
        let colon_only_ws = b"From: a@b\r\n: no_name\r\n \r\nBody";
        assert_eq!(
            header_length(colon_only_ws),
            b"From: a@b\r\n: no_name\r\n \r\n".len()
        );
    }
}
