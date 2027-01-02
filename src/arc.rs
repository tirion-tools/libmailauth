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
    // RFC 8617 §4.1.2: AMS MUST NOT use the l= body-length tag, and MUST sign From.
    if tags.get("l").is_some() {
        return false;
    }
    if !h.split(':').any(|x| x.trim().eq_ignore_ascii_case("from")) {
        return false;
    }
    let c_val = tags
        .get("c")
        .unwrap_or("simple/simple")
        .to_ascii_lowercase();
    let mut c_parts = c_val.split('/');
    let relaxed_hdr = c_parts.next() == Some("relaxed");
    let relaxed_body = c_parts.next() == Some("relaxed");

    let (digest, _) = canonicalize_body_sha256(body, relaxed_body, None);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkim::parse_header_fields;
    use crate::dns::{TxtReply, TxtStatus, TxtTransport};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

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

    fn build_arc_message(
        sk: &SigningKey,
        ams_h: &str,
        ams_l: Option<u64>,
        body: &[u8],
    ) -> Vec<HeaderField> {
        let (digest, _) = canonicalize_body_sha256(body, true, ams_l);
        let bh = base64::engine::general_purpose::STANDARD.encode(digest);
        let l_part = ams_l.map_or(String::new(), |n| format!(" l={n};"));
        let aar_raw = "ARC-Authentication-Results: i=1; mx.sealer.test; dmarc=pass header.from=example.com\r\n";
        let ams_no_b = format!(
            "ARC-Message-Signature: i=1; a=ed25519-sha256; c=relaxed/relaxed; d=sealer.test; s=arc1; h={ams_h};{l_part} bh={bh}; b=\r\n"
        );
        let mut fields = parse_header_fields(
            format!(
                "{aar_raw}{ams_no_b}From: Alice <alice@example.com>\r\nSubject: Hi\r\n\r\n"
            )
            .as_bytes(),
        );
        let ams_input = build_signed_headers(1, &fields, ams_h, true);
        let ams_sig = sk.sign(&Sha256::digest(&ams_input));
        let ams_b64 = base64::engine::general_purpose::STANDARD.encode(ams_sig.to_bytes());
        let ams_raw = format!(
            "ARC-Message-Signature: i=1; a=ed25519-sha256; c=relaxed/relaxed; d=sealer.test; s=arc1; h={ams_h};{l_part} bh={bh}; b={ams_b64}\r\n"
        );

        let seal_no_b =
            "ARC-Seal: i=1; a=ed25519-sha256; cv=none; d=sealer.test; s=arc1; b=\r\n";
        let mut seal_data = String::new();
        seal_data.push_str(&canonicalize_header(aar_raw, true));
        seal_data.push_str(&canonicalize_header(&ams_raw, true));
        let stripped = canonicalize_header(&without_b_tag(seal_no_b), true);
        seal_data.push_str(stripped.strip_suffix("\r\n").unwrap_or(&stripped));
        let seal_sig = sk.sign(&Sha256::digest(seal_data.as_bytes()));
        let seal_b64 = base64::engine::general_purpose::STANDARD.encode(seal_sig.to_bytes());
        let seal_raw = format!(
            "ARC-Seal: i=1; a=ed25519-sha256; cv=none; d=sealer.test; s=arc1; b={seal_b64}\r\n"
        );

        fields = parse_header_fields(
            format!(
                "{seal_raw}{ams_raw}{aar_raw}From: Alice <alice@example.com>\r\nSubject: Hi\r\n\r\n"
            )
            .as_bytes(),
        );
        fields
    }

    #[test]
    fn verify_ams_rejects_l_tag_and_requires_from_in_h() {
        let sk = SigningKey::from_bytes(&[19u8; 32]);
        let pk_b64 = base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());
        let transport = MapTxt(vec![(
            "arc1._domainkey.sealer.test".into(),
            format!("v=DKIM1; k=ed25519; p={pk_b64}"),
        )]);
        let mut dns = BrokeredDnsResolver::new(Vec::new(), &transport, |_| {}, || 1_750_000_000);
        let body = b"Signed ARC body\r\n";

        // 1. Valid ARC chain with h=from:subject and no l= passes.
        let valid_fields = build_arc_message(&sk, "from:subject", None, body);
        assert!(verify_arc(&mut dns, &valid_fields, body).pass);

        // 2. AMS with l= tag (even matching body length) MUST fail per RFC 8617 §4.1.2.
        let with_l_exact = build_arc_message(&sk, "from:subject", Some(body.len() as u64), body);
        assert!(!verify_arc(&mut dns, &with_l_exact, body).pass);

        let with_l_trunc = build_arc_message(&sk, "from:subject", Some(6), body);
        assert!(!verify_arc(&mut dns, &with_l_trunc, body).pass);

        // 3. AMS omitting `from` in h= MUST fail.
        let no_from = build_arc_message(&sk, "subject", None, body);
        assert!(!verify_arc(&mut dns, &no_from, body).pass);

        // 4. Case-insensitive / padded `From` in h= passes.
        let upper_from = build_arc_message(&sk, "Subject : FROM", None, body);
        assert!(verify_arc(&mut dns, &upper_from, body).pass);
    }
}
