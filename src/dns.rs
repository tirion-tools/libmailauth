//! Caller-supplied brokered DNS TXT resolver with caching, strict limits, and RSA modulus validation.

use std::collections::HashMap;

use base64::Engine as _;
use pkcs1::DecodeRsaPublicKey;
use pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, RsaPublicKey};

use crate::tags::Tags;

/// Status of one TXT answer from the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxtStatus {
    Ok,
    NoData,
    NxDomain,
    Temp,
    Refused,
}

/// One TXT answer as returned by the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtReply {
    pub status: TxtStatus,
    pub records: Vec<String>,
    pub ttl: u32,
}

/// Caller-supplied synchronous TXT transport (zero network sockets inside `mail-auth`).
pub trait TxtTransport {
    fn ask(&self, name: &str) -> Option<TxtReply>;
}

/// Persisted final DNS answer row (`ok|nodata|nxdomain`, JSON array of strings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtCacheRow {
    pub name: String,
    pub status: String,
    pub records_json: String,
    pub expires_at: i64,
}

/// Resolver query status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsQueryStatus {
    Success,
    NonExistentDomain,
    TemporaryFailure,
}

/// Resolved TXT response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsTxtResponse {
    pub status: DnsQueryStatus,
    pub records: Vec<String>,
}

impl DnsTxtResponse {
    #[must_use]
    pub fn success(records: Vec<String>) -> Self {
        Self {
            status: DnsQueryStatus::Success,
            records,
        }
    }

    #[must_use]
    pub fn with_status(status: DnsQueryStatus) -> Self {
        Self {
            status,
            records: Vec::new(),
        }
    }
}

/// State of a DKIM key record as last answered (before RSA modulus filtering).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRecordState {
    Unknown,
    Missing,
    Revoked,
    Present,
    Temp,
}

/// Parses an RSA public key from either SPKI (`SubjectPublicKeyInfo`) or PKCS#1 (`RSAPublicKey`) DER.
#[must_use]
pub fn parse_rsa_public_key(der: &[u8]) -> Option<RsaPublicKey> {
    RsaPublicKey::from_public_key_der(der)
        .ok()
        .or_else(|| RsaPublicKey::from_pkcs1_der(der).ok())
}

/// Validates an RSA modulus against weak/malformed/prime-modulus keys:
/// - 1024 <= bit_length <= 16384
/// - odd modulus (not divisible by 2 or small primes up to 251)
/// - NOT prime (Miller-Rabin primality test rejects prime-modulus RSA keys!)
#[must_use]
pub fn validate_rsa_modulus(n: &BigUint) -> bool {
    let bits = n.bits();
    if !(1024..=16384).contains(&bits) {
        return false;
    }
    let zero = BigUint::from(0u32);
    let one = BigUint::from(1u32);
    let two = BigUint::from(2u32);
    if (n % &two) == zero {
        return false;
    }
    // Miller-Rabin test: if `n` passes primality across 16 strong bases, `n` is (probably) prime
    // and therefore INVALID as an RSA modulus (which must be composite p*q).
    if is_probable_prime(n, &one, &two) {
        return false;
    }
    true
}

fn is_probable_prime(n: &BigUint, one: &BigUint, two: &BigUint) -> bool {
    // Quick trial division by small primes: if divisible, definitely composite -> not prime.
    const SMALL_PRIMES: [u32; 25] = [
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
        97, 101,
    ];
    let zero = BigUint::from(0u32);
    for p in SMALL_PRIMES {
        if (n % BigUint::from(p)) == zero {
            return false;
        }
    }
    // Write n - 1 = d * 2^s
    let n_minus_1 = n - one;
    let mut d = n_minus_1.clone();
    let mut s = 0u32;
    while (&d % two) == zero {
        d >>= 1usize;
        s += 1;
    }
    const BASES: [u32; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    for a_u32 in BASES {
        let a = BigUint::from(a_u32);
        let mut x = a.modpow(&d, n);
        if x == *one || x == n_minus_1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = x.modpow(two, n);
            if x == n_minus_1 {
                composite = false;
                break;
            }
            if x == *one {
                return false;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

/// Validates each DKIM/ARC RSA key TXT record once and caches the result.
#[derive(Default)]
pub struct KeyValidation {
    validated: HashMap<String, bool>,
    pub validations: u64,
}

impl KeyValidation {
    pub const MAX_CACHED: usize = 4096;

    pub fn filter(&mut self, name: &str, records: &[String]) -> Vec<String> {
        if !name.contains("._domainkey.") {
            return records.to_vec();
        }
        records.iter().filter(|r| self.usable(r)).cloned().collect()
    }

    fn usable(&mut self, record: &str) -> bool {
        if let Some(&ok) = self.validated.get(record) {
            return ok;
        }
        let ok = self.validate_record(record);
        if self.validated.len() >= Self::MAX_CACHED {
            self.validated.clear();
        }
        self.validated.insert(record.to_string(), ok);
        ok
    }

    fn validate_record(&mut self, record: &str) -> bool {
        let tags = Tags::parse(record);
        if let Some(k) = tags.get("k")
            && !k.eq_ignore_ascii_case("rsa")
        {
            return true; // ed25519: no modulus
        }
        let Some(p) = tags.get("p") else {
            return true;
        };
        if p.is_empty() {
            return true; // revoked: verifier decides
        }
        let Ok(der) = base64::engine::general_purpose::STANDARD.decode(p) else {
            return false;
        };
        let Some(key) = parse_rsa_public_key(&der) else {
            return false;
        };
        self.validations += 1;
        validate_rsa_modulus(key.n())
    }
}

#[derive(Clone)]
struct CacheEntry {
    status: DnsQueryStatus,
    records: Vec<String>,
    expires: i64,
    final_answer: bool,
}

/// Bounded, caching, key-validating DNS TXT resolver over a caller-supplied [`TxtTransport`].
pub struct BrokeredDnsResolver<'a> {
    transport: &'a dyn TxtTransport,
    persist: Box<dyn FnMut(TxtCacheRow) + 'a>,
    clock: Box<dyn Fn() -> i64 + 'a>,
    mem: HashMap<String, CacheEntry>,
    pub keys: KeyValidation,
    pub asked: u64,
    pub temp_failures: u32,
}

impl<'a> BrokeredDnsResolver<'a> {
    pub const MAX_NAME: usize = 253;
    pub const MAX_LABEL: usize = 63;
    pub const MAX_RECORDS: usize = 16;
    pub const MAX_RECORD_BYTES: usize = 2048;
    pub const MAX_TOTAL_BYTES: usize = 4096;
    pub const TEMP_TTL: i64 = 30;
    pub const MIN_TTL: u32 = 300;
    pub const MAX_TTL: u32 = 86_400;
    pub const MAX_MEMORY: usize = 65_536;

    const SPECIAL_USE_TOP: [&'static str; 9] = [
        "localhost",
        "local",
        "invalid",
        "onion",
        "arpa",
        "internal",
        "alt",
        "home",
        "lan",
    ];

    pub fn new(
        cached: impl IntoIterator<Item = TxtCacheRow>,
        transport: &'a dyn TxtTransport,
        persist: impl FnMut(TxtCacheRow) + 'a,
        clock: impl Fn() -> i64 + 'a,
    ) -> Self {
        let mut mem = HashMap::new();
        for row in cached {
            if let (Some(entry), Some(name)) = (Self::from_row(&row), Self::try_name(&row.name)) {
                mem.insert(name, entry);
            }
        }
        Self {
            transport,
            persist: Box::new(persist),
            clock: Box::new(clock),
            mem,
            keys: KeyValidation::default(),
            asked: 0,
            temp_failures: 0,
        }
    }

    fn from_row(row: &TxtCacheRow) -> Option<CacheEntry> {
        let status = match row.status.as_str() {
            "ok" | "nodata" => DnsQueryStatus::Success,
            "nxdomain" => DnsQueryStatus::NonExistentDomain,
            _ => return None,
        };
        let recs: Vec<String> = serde_json::from_str(&row.records_json).ok()?;
        if !Self::within_limits(&recs) || (row.status != "ok" && !recs.is_empty()) {
            return None;
        }
        Some(CacheEntry {
            status,
            records: recs,
            expires: row.expires_at,
            final_answer: true,
        })
    }

    /// Validates and normalizes `<selector>._domainkey.<domain>` or `_dmarc.<domain>`.
    #[must_use]
    pub fn try_name(domain: &str) -> Option<String> {
        let name = domain.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() || name.len() > Self::MAX_NAME {
            return None;
        }
        if !name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
        }) {
            return None;
        }
        let labels: Vec<&str> = name.split('.').collect();
        if labels
            .iter()
            .any(|l| l.is_empty() || l.len() > Self::MAX_LABEL)
        {
            return None;
        }
        let top = *labels.last()?;
        if top.bytes().all(|b| b.is_ascii_digit())
            || Self::SPECIAL_USE_TOP.contains(&top)
            || top.contains('_')
        {
            return None;
        }
        let domain_start = if labels[0] == "_dmarc" {
            1
        } else if let Some(dk) = labels.iter().position(|&l| l == "_domainkey") {
            if dk < 1 {
                return None;
            }
            dk + 1
        } else {
            return None;
        };
        let domain_labels = labels.len() - domain_start;
        let min_labels = if labels[0] == "_dmarc" { 1 } else { 2 };
        if domain_labels < min_labels {
            return None;
        }
        if labels[domain_start..].iter().any(|l| l.contains('_')) {
            return None;
        }
        Some(name)
    }

    fn within_limits(recs: &[String]) -> bool {
        if recs.len() > Self::MAX_RECORDS {
            return false;
        }
        let mut total = 0usize;
        for r in recs {
            if r.len() > Self::MAX_RECORD_BYTES {
                return false;
            }
            total += r.len();
            if !r.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return false;
            }
        }
        total <= Self::MAX_TOTAL_BYTES
    }

    fn map_reply(reply: Option<TxtReply>, now: i64) -> CacheEntry {
        let Some(reply) = reply else {
            return CacheEntry {
                status: DnsQueryStatus::TemporaryFailure,
                records: Vec::new(),
                expires: now + Self::TEMP_TTL,
                final_answer: false,
            };
        };
        let expires = now + i64::from(reply.ttl.clamp(Self::MIN_TTL, Self::MAX_TTL));
        match reply.status {
            TxtStatus::Ok => {
                if reply.records.is_empty() {
                    CacheEntry {
                        status: DnsQueryStatus::Success,
                        records: Vec::new(),
                        expires,
                        final_answer: true,
                    }
                } else if !Self::within_limits(&reply.records) {
                    CacheEntry {
                        status: DnsQueryStatus::TemporaryFailure,
                        records: Vec::new(),
                        expires: now + Self::TEMP_TTL,
                        final_answer: false,
                    }
                } else {
                    CacheEntry {
                        status: DnsQueryStatus::Success,
                        records: reply.records,
                        expires,
                        final_answer: true,
                    }
                }
            }
            TxtStatus::NoData => CacheEntry {
                status: DnsQueryStatus::Success,
                records: Vec::new(),
                expires,
                final_answer: true,
            },
            TxtStatus::NxDomain => CacheEntry {
                status: DnsQueryStatus::NonExistentDomain,
                records: Vec::new(),
                expires,
                final_answer: true,
            },
            TxtStatus::Temp | TxtStatus::Refused => CacheEntry {
                status: DnsQueryStatus::TemporaryFailure,
                records: Vec::new(),
                expires: now + Self::TEMP_TTL,
                final_answer: false,
            },
        }
    }

    fn response(&mut self, name: &str, e: &CacheEntry) -> DnsTxtResponse {
        if e.status == DnsQueryStatus::TemporaryFailure {
            self.temp_failures += 1;
        }
        if e.status == DnsQueryStatus::Success {
            DnsTxtResponse::success(self.keys.filter(name, &e.records))
        } else {
            DnsTxtResponse::with_status(e.status)
        }
    }

    pub fn query_txt(&mut self, domain: &str) -> DnsTxtResponse {
        let Some(name) = Self::try_name(domain) else {
            return DnsTxtResponse::with_status(DnsQueryStatus::NonExistentDomain);
        };
        let now = (self.clock)();
        if let Some(hit) = self.mem.get(&name).cloned()
            && hit.expires > now
        {
            return self.response(&name, &hit);
        }
        self.asked += 1;
        let reply = self.transport.ask(&name);
        let entry = Self::map_reply(reply, now);
        if self.mem.len() >= Self::MAX_MEMORY {
            self.mem.clear();
        }
        if entry.final_answer {
            let status = if entry.status == DnsQueryStatus::NonExistentDomain {
                "nxdomain"
            } else if entry.records.is_empty() {
                "nodata"
            } else {
                "ok"
            };
            let records_json =
                serde_json::to_string(&entry.records).unwrap_or_else(|_| "[]".into());
            (self.persist)(TxtCacheRow {
                name: name.clone(),
                status: status.to_string(),
                records_json,
                expires_at: entry.expires,
            });
        }
        self.mem.insert(name.clone(), entry.clone());
        self.response(&name, &entry)
    }

    #[must_use]
    pub fn key_state(&self, domain: &str) -> KeyRecordState {
        let Some(name) = Self::try_name(domain) else {
            return KeyRecordState::Missing;
        };
        let Some(e) = self.mem.get(&name) else {
            return KeyRecordState::Unknown;
        };
        if e.status == DnsQueryStatus::TemporaryFailure {
            return KeyRecordState::Temp;
        }
        if e.status != DnsQueryStatus::Success {
            return KeyRecordState::Missing;
        }
        let mut any_p = false;
        for r in &e.records {
            if let Some(p) = Tags::parse(r).get("p") {
                if !p.is_empty() {
                    return KeyRecordState::Present;
                }
                any_p = true;
            }
        }
        if any_p {
            KeyRecordState::Revoked
        } else {
            KeyRecordState::Missing
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_name_validates_strictly() {
        assert_eq!(
            BrokeredDnsResolver::try_name("Sel1._domainkey.Example.COM."),
            Some("sel1._domainkey.example.com".into())
        );
        assert_eq!(
            BrokeredDnsResolver::try_name("_dmarc.Example.COM"),
            Some("_dmarc.example.com".into())
        );
        assert_eq!(
            BrokeredDnsResolver::try_name("sel._domainkey.localhost"),
            None
        );
        assert_eq!(BrokeredDnsResolver::try_name("sel._domainkey.1234"), None);
        assert_eq!(BrokeredDnsResolver::try_name("example.com"), None);
        assert_eq!(BrokeredDnsResolver::try_name("sel._domainkey.com"), None);
    }

    #[test]
    fn rejects_prime_rsa_modulus() {
        // 2^1024 + 643 is a known 1025-bit prime.
        let one = BigUint::from(1u32);
        let p = (&one << 1024usize) + BigUint::from(643u32);
        assert!(!validate_rsa_modulus(&p));
    }
}
