//! RFC 7489 DMARC policy discovery and DKIM alignment evaluation.

use crate::dkim::{DkimStatus, DkimVerification};
use crate::dns::{BrokeredDnsResolver, DnsQueryStatus};
use crate::tags::Tags;

/// DMARC evaluation status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcStatus {
    Pass,
    Fail,
    None,
    TempError,
    PermError,
}

/// DMARC policy (`p=` / `sp=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcPolicy {
    None,
    Quarantine,
    Reject,
}

impl DmarcPolicy {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "quarantine" => Some(Self::Quarantine),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

/// DMARC identifier alignment mode (`adkim=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcAlignment {
    Relaxed,
    Strict,
}

/// DMARC evaluation output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcResult {
    pub status: DmarcStatus,
    pub policy: Option<DmarcPolicy>,
    pub organizational_domain: Option<String>,
    pub aligned_dkim_domain: Option<String>,
}

/// Evaluates DMARC over DKIM verification results (no SPF — client sees messages post-delivery).
pub fn verify_dmarc(
    dns: &mut BrokeredDnsResolver<'_>,
    author_domain: Option<&str>,
    dkim_results: &[DkimVerification],
    registrable_domain: &dyn Fn(&str) -> Option<String>,
) -> DmarcResult {
    let Some(author_raw) = author_domain else {
        return DmarcResult {
            status: DmarcStatus::None,
            policy: None,
            organizational_domain: None,
            aligned_dkim_domain: None,
        };
    };
    let author = author_raw.trim_end_matches('.').to_ascii_lowercase();
    let org = registrable_domain(&author).unwrap_or_else(|| author.clone());

    // Step 1: Look up `_dmarc.<author>` first; if absent, fall back to `_dmarc.<org>`.
    let (record, from_org_fallback) = match lookup_dmarc_record(dns, &author) {
        Lookup::Found(rec) => (rec, false),
        Lookup::TempError => {
            return DmarcResult {
                status: DmarcStatus::TempError,
                policy: None,
                organizational_domain: Some(org),
                aligned_dkim_domain: None,
            };
        }
        Lookup::PermError => {
            return DmarcResult {
                status: DmarcStatus::PermError,
                policy: None,
                organizational_domain: Some(org),
                aligned_dkim_domain: None,
            };
        }
        Lookup::Absent => {
            if org == author {
                return DmarcResult {
                    status: DmarcStatus::None,
                    policy: None,
                    organizational_domain: Some(org),
                    aligned_dkim_domain: None,
                };
            }
            match lookup_dmarc_record(dns, &org) {
                Lookup::Found(rec) => (rec, true),
                Lookup::TempError => {
                    return DmarcResult {
                        status: DmarcStatus::TempError,
                        policy: None,
                        organizational_domain: Some(org),
                        aligned_dkim_domain: None,
                    };
                }
                Lookup::PermError => {
                    return DmarcResult {
                        status: DmarcStatus::PermError,
                        policy: None,
                        organizational_domain: Some(org),
                        aligned_dkim_domain: None,
                    };
                }
                Lookup::Absent => {
                    return DmarcResult {
                        status: DmarcStatus::None,
                        policy: None,
                        organizational_domain: Some(org),
                        aligned_dkim_domain: None,
                    };
                }
            }
        }
    };

    let tags = Tags::parse(&record);
    let Some(p_policy) = tags.get("p").and_then(DmarcPolicy::parse) else {
        return DmarcResult {
            status: DmarcStatus::PermError,
            policy: None,
            organizational_domain: Some(org),
            aligned_dkim_domain: None,
        };
    };
    let effective_policy = if from_org_fallback {
        tags.get("sp")
            .and_then(DmarcPolicy::parse)
            .unwrap_or(p_policy)
    } else {
        p_policy
    };
    let adkim = match tags.get("adkim").map(str::to_ascii_lowercase).as_deref() {
        Some("s") => DmarcAlignment::Strict,
        _ => DmarcAlignment::Relaxed,
    };

    // Check if any passing DKIM signature aligns with `author`.
    let mut had_aligned_temperror = false;
    for r in dkim_results {
        let d = r.domain.trim_end_matches('.').to_ascii_lowercase();
        let aligned = match adkim {
            DmarcAlignment::Strict => d == author,
            DmarcAlignment::Relaxed => {
                d == author || registrable_domain(&d).as_deref() == Some(org.as_str())
            }
        };
        if !aligned {
            continue;
        }
        if r.status == DkimStatus::Pass {
            return DmarcResult {
                status: DmarcStatus::Pass,
                policy: Some(effective_policy),
                organizational_domain: Some(org),
                aligned_dkim_domain: Some(d),
            };
        }
        if r.status == DkimStatus::TempError {
            had_aligned_temperror = true;
        }
    }

    if had_aligned_temperror {
        return DmarcResult {
            status: DmarcStatus::TempError,
            policy: Some(effective_policy),
            organizational_domain: Some(org),
            aligned_dkim_domain: None,
        };
    }

    DmarcResult {
        status: DmarcStatus::Fail,
        policy: Some(effective_policy),
        organizational_domain: Some(org),
        aligned_dkim_domain: None,
    }
}

enum Lookup {
    Found(String),
    Absent,
    TempError,
    PermError,
}

fn is_dmarc_record(r: &str) -> bool {
    let trimmed = r.trim_start();
    trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"v=DMARC1"))
        && (trimmed.len() == 8 || matches!(trimmed.as_bytes()[8], b';' | b' ' | b'\t'))
}

fn lookup_dmarc_record(dns: &mut BrokeredDnsResolver<'_>, domain: &str) -> Lookup {
    let qname = format!("_dmarc.{domain}");
    let resp = dns.query_txt(&qname);
    if resp.status == DnsQueryStatus::TemporaryFailure {
        return Lookup::TempError;
    }
    if resp.status != DnsQueryStatus::Success || resp.records.is_empty() {
        return Lookup::Absent;
    }
    let dmarc_recs: Vec<&String> = resp
        .records
        .iter()
        .filter(|r| is_dmarc_record(r))
        .collect();
    match dmarc_recs.len() {
        0 => Lookup::Absent,
        1 => Lookup::Found(dmarc_recs[0].clone()),
        // RFC 7489 §6.6.3: multiple DMARC records at the same name -> discard / treat as absent or permerror.
        _ => Lookup::PermError,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{TxtReply, TxtStatus, TxtTransport};

    struct StaticTxt(Vec<String>);

    impl TxtTransport for StaticTxt {
        fn ask(&self, _name: &str) -> Option<TxtReply> {
            Some(TxtReply {
                status: TxtStatus::Ok,
                records: self.0.clone(),
                ttl: 300,
            })
        }
    }

    #[test]
    fn lookup_dmarc_record_handles_multibyte_utf8_without_panicking() {
        // C8 regression: multi-byte UTF-8 straddling byte offset 8 ("v=DMARC1") in DNS TXT.
        assert!(!is_dmarc_record("€€€€"));
        assert!(!is_dmarc_record("v=DMAR€€"));
        assert!(is_dmarc_record("v=DMARC1; p=reject"));
        assert!(is_dmarc_record("  V=dmarc1"));
        let transport = StaticTxt(vec!["€€€€".into(), "v=DMAR€€".into()]);
        let mut dns = BrokeredDnsResolver::new(Vec::new(), &transport, |_| {}, || 1_750_000_000);
        let res = verify_dmarc(&mut dns, Some("example.com"), &[], &|d| Some(d.to_string()));
        assert!(matches!(res.status, DmarcStatus::None | DmarcStatus::TempError));
    }
}
