//! RFC 8617 Authenticated Received Chain (ARC) verification.

use std::collections::HashMap;

use base64::Engine as _;

use crate::ar::AuthenticationResults;
use crate::dkim::{
    HeaderField, build_signed_headers, canonicalize_body_sha256, canonicalize_header,
    verify_crypto_signature, without_b_tag,
};
use crate::dns::{BrokeredDnsResolver, DnsQueryStatus};
use crate::tags::Tags;

/// Maximum ARC chain depth per RFC 8617 §5.1.
pub const MAX_ARC_INSTANCES: u32 = 50;

/// One ARC instance (seal domain + parsed `ARC-Authentication-Results`).
#[derive(Debug, Clone)]
pub struct ArcInstance {
    pub instance: u32,
    pub domain: String,
    pub aar: Option<AuthenticationResults>,
}

/// Overall ARC verification result.
#[derive(Debug, Clone, Default)]
pub struct ArcResult {
    pub pass: bool,
    pub instances: Vec<ArcInstance>,
}

/// Verifies the ARC chain on a message (`fields` + `body`) per RFC 8617 §5.
pub fn verify_arc(
    dns: &mut BrokeredDnsResolver<'_>,
    fields: &[HeaderField],
    body: &[u8],
) -> ArcResult {
    let mut aars: HashMap<u32, usize> = HashMap::new();
    let mut amss: HashMap<u32, usize> = HashMap::new();
    let mut seals: HashMap<u32, usize> = HashMap::new();
    let mut dup_or_bad = false;
    let mut max_i: u32 = 0;

    for (idx, f) in fields.iter().enumerate() {
        let target = match f.name.as_str() {
            "arc-authentication-results" => &mut aars,
            "arc-message-signature" => &mut amss,
            "arc-seal" => &mut seals,
            _ => continue,
        };
        let i_val = if f.name == "arc-authentication-results" {
            AuthenticationResults::parse(f.value()).and_then(|a| a.instance)
        } else {
            Tags::parse(f.value())
                .get("i")
                .and_then(|s| s.parse::<u32>().ok())
        };
        let Some(n) = i_val else {
            dup_or_bad = true;
            continue;
        };
        if n == 0 || n > MAX_ARC_INSTANCES || target.insert(n, idx).is_some() {
            dup_or_bad = true;
            continue;
        }
        max_i = max_i.max(n);
    }

    // Collect parsed instances for reporting even if verification fails.
    let mut instances = Vec::new();
    for (&i, &seal_idx) in &seals {
        let t = Tags::parse(fields[seal_idx].value());
        let d = t.get("d").unwrap_or("").to_ascii_lowercase();
        let aar = aars
            .get(&i)
            .and_then(|&ai| AuthenticationResults::parse(fields[ai].value()));
        instances.push(ArcInstance {
            instance: i,
            domain: d,
            aar,
        });
    }

    if max_i == 0 || dup_or_bad {
        return ArcResult {
            pass: false,
            instances,
        };
    }

    // Every instance 1..=max_i must have all 3 headers.
    for i in 1..=max_i {
        if !aars.contains_key(&i) || !amss.contains_key(&i) || !seals.contains_key(&i) {
            return ArcResult {
                pass: false,
                instances,
            };
        }
    }

    // Verify cv= values: i=1 must be "none", i>1 must be "pass".
    for i in 1..=max_i {
        let seal_tags = Tags::parse(fields[seals[&i]].value());
        let cv = seal_tags.get("cv").unwrap_or("").to_ascii_lowercase();
        if (i == 1 && cv != "none") || (i > 1 && cv != "pass") {
            return ArcResult {
                pass: false,
                instances,
            };
        }
    }

    // Verify the highest instance's ARC-Message-Signature (RFC 8617 §5.2).
    if !verify_ams(dns, fields, amss[&max_i], body) {
        return ArcResult {
            pass: false,
            instances,
        };
    }

    // Verify every ARC-Seal from i=max_i down to 1 (RFC 8617 §5.1).
    for k in (1..=max_i).rev() {
        if !verify_seal(dns, fields, k, &aars, &amss, &seals) {
            return ArcResult {
                pass: false,
                instances,
            };
        }
    }

    ArcResult {
        pass: true,
        instances,
    }
}

fn verify_ams(
    dns: &mut BrokeredDnsResolver<'_>,
    fields: &[HeaderField],
    ams_idx: usize,
    body: &[u8],
) -> bool {
    let tags = Tags::parse(fields[ams_idx].value());
    let (Some(d), Some(s), Some(a), Some(bh), Some(b), Some(h)) = (
        tags.get("d"),
        tags.get("s"),
        tags.get("a"),
        tags.get("bh"),
        tags.get("b"),
        tags.get("h"),
    ) else {
        return false;
    };
    let a_low = a.to_ascii_lowercase();
    if a_low != "rsa-sha256" && a_low != "ed25519-sha256" {
        return false;
    }
    // RFC 8617 §4.1.2: ARC-Seal MUST NOT be listed in AMS h=
    if h.split(':')
        .any(|x| x.trim().eq_ignore_ascii_case("arc-seal"))
    {
        return false;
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
        Some(ls) => match ls.parse::<u64>() {
            Ok(n) => Some(n),
            Err(_) => return false,
        },
    };
    let (digest, _) = canonicalize_body_sha256(body, relaxed_body, l_limit);
    let Ok(expected_bh) = base64::engine::general_purpose::STANDARD.decode(bh) else {
        return false;
    };
    if digest.as_slice() != expected_bh.as_slice() {
        return false;
    }

    let qname = format!("{s}._domainkey.{}", d.to_ascii_lowercase());
    let answer = dns.query_txt(&qname);
    if answer.status != DnsQueryStatus::Success || answer.records.is_empty() {
        return false;
    }
    let input = build_signed_headers(ams_idx, fields, h, relaxed_hdr);
    verify_crypto_signature(&a_low, &answer.records[0], &input, b)
}

fn verify_seal(
    dns: &mut BrokeredDnsResolver<'_>,
    fields: &[HeaderField],
    k: u32,
    aars: &HashMap<u32, usize>,
    amss: &HashMap<u32, usize>,
    seals: &HashMap<u32, usize>,
) -> bool {
    let seal_idx = seals[&k];
    let tags = Tags::parse(fields[seal_idx].value());
    let (Some(d), Some(s), Some(a), Some(b)) =
        (tags.get("d"), tags.get("s"), tags.get("a"), tags.get("b"))
    else {
        return false;
    };
    let a_low = a.to_ascii_lowercase();
    if a_low != "rsa-sha256" && a_low != "ed25519-sha256" {
        return false;
    }
    // RFC 8617 §5.1.1: ARC-Seal always uses relaxed header canonicalization over
    // AAR(1), AMS(1), AS(1), ..., AAR(k), AMS(k), AS(k without b=, no trailing CRLF).
    let mut data = String::new();
    for j in 1..=k {
        data.push_str(&canonicalize_header(&fields[aars[&j]].raw, true));
        data.push_str(&canonicalize_header(&fields[amss[&j]].raw, true));
        if j < k {
            data.push_str(&canonicalize_header(&fields[seals[&j]].raw, true));
        } else {
            let stripped = canonicalize_header(&without_b_tag(&fields[seal_idx].raw), true);
            data.push_str(stripped.strip_suffix("\r\n").unwrap_or(&stripped));
        }
    }
    let input: Vec<u8> = data.chars().map(|c| c as u8).collect();
    let qname = format!("{s}._domainkey.{}", d.to_ascii_lowercase());
    let answer = dns.query_txt(&qname);
    if answer.status != DnsQueryStatus::Success || answer.records.is_empty() {
        return false;
    }
    verify_crypto_signature(&a_low, &answer.records[0], &input, b)
}
