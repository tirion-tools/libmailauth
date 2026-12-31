//! Strict, bounded binding of provider spam/phishing verdict headers.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::{Regex, RegexBuilder};

use crate::dkim::HeaderField;
use crate::policy::AuthPolicy;

/// Bitflags for how a verdict header field is bound to the account's receiving server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerdictForm(u8);

impl VerdictForm {
    pub const NONE: Self = Self(0);
    pub const PREPENDED: Self = Self(1);
    pub const APPENDED_BOUND: Self = Self(2);
    pub const FIREWALLED: Self = Self(4);

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn has(self, flag: Self) -> bool {
        (self.0 & flag.0) != 0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// What bound the verdict fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerdictAnchor {
    #[default]
    None,
    Arh,
    Received,
}

/// Counts of verdict field instances that were not trusted, by reason.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IgnoredCounts {
    pub below_anchor: u32,
    pub no_anchor: u32,
    pub unbound: u32,
    pub duplicate: u32,
    pub unparsable: u32,
    pub untrusted_copy: u32,
}

/// Per-account provider-verdict binding configuration.
#[derive(Debug, Clone)]
pub struct VerdictConfig {
    pub authserv: Vec<String>,
    pub server_hosts: Vec<String>,
    pub fields: HashMap<String, VerdictForm>,
    pub bind_field: String,
    pub aar_methods: bool,
    pub arh_methods: bool,
}

impl VerdictConfig {
    pub const KNOWN_FIELDS: [&'static str; 9] = [
        "x-spam-status",
        "x-spam-flag",
        "x-spam-score",
        "x-spamd-result",
        "x-spam",
        "x-rspamd-action",
        "x-ms-exchange-organization-scl",
        "x-forefront-antispam-report",
        "x-microsoft-antispam",
    ];

    #[must_use]
    pub fn for_stamping_server(authserv_id: &str) -> Self {
        let mut fields = HashMap::new();
        fields.insert(
            "x-spam-status".to_string(),
            VerdictForm::PREPENDED.union(VerdictForm::APPENDED_BOUND),
        );
        fields.insert("x-spam-flag".to_string(), VerdictForm::PREPENDED);
        fields.insert("x-spam-score".to_string(), VerdictForm::PREPENDED);
        fields.insert("x-spamd-result".to_string(), VerdictForm::APPENDED_BOUND);
        fields.insert("x-spam".to_string(), VerdictForm::APPENDED_BOUND);
        fields.insert("x-rspamd-action".to_string(), VerdictForm::APPENDED_BOUND);
        Self {
            authserv: vec![authserv_id.to_string()],
            server_hosts: vec![authserv_id.to_string()],
            fields,
            bind_field: "x-rspamd-queue-id".to_string(),
            aar_methods: false,
            arh_methods: true,
        }
    }

    #[must_use]
    pub fn matches_any(patterns: &[String], host: Option<&str>) -> bool {
        patterns
            .iter()
            .any(|p| AuthPolicy::matches(Some(p.as_str()), host))
    }
}

/// One unfolded header field for verdict binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictHeader {
    pub index: usize,
    pub name: String,
    pub value: String,
}

/// One bound verdict header and the form that bound it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundVerdictField {
    pub field: VerdictHeader,
    pub form: VerdictForm,
}

/// Bound verdict fields, anchor type, and ignored counts.
#[derive(Debug, Clone, Default)]
pub struct BoundVerdicts {
    pub fields: HashMap<String, BoundVerdictField>,
    pub ignored: IgnoredCounts,
    pub anchor: VerdictAnchor,
}

/// Parsed spam status (`X-Spam-Status` or `X-Spamd-Result`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictStatus {
    pub spam: bool,
    pub score: Option<i32>,
    pub required: Option<i32>,
    pub tests: Vec<String>,
}

/// Provider verdict header binder & parser.
pub struct ProviderVerdicts;

impl ProviderVerdicts {
    pub const MAX_HEADER_FIELDS: usize = 1000;
    pub const MAX_FIELD_BYTES: usize = 8192;
    pub const MAX_TESTS: usize = 256;
    pub const MAX_PAIRS: usize = 64;

    const BLOCK_PREFIXES: [&'static str; 5] = [
        "x-rspamd-",
        "x-spam",
        "x-stat-signature",
        "x-rspam",
        "x-he-",
    ];

    /// Converts parsed header fields into unfolded [`VerdictHeader`]s; `None` over [`Self::MAX_HEADER_FIELDS`].
    #[must_use]
    pub fn from_headers(headers: &[HeaderField]) -> Option<Vec<VerdictHeader>> {
        if headers.len() > Self::MAX_HEADER_FIELDS {
            return None;
        }
        let unfold = unfold_rx();
        let mut out = Vec::with_capacity(headers.len());
        for (idx, h) in headers.iter().enumerate() {
            let val = h.value();
            let v = if val.len() > Self::MAX_FIELD_BYTES * 2 {
                "x".repeat(Self::MAX_FIELD_BYTES + 1)
            } else {
                unfold.replace_all(val, " ").trim().to_string()
            };
            out.push(VerdictHeader {
                index: idx,
                name: h.name.clone(),
                value: v,
            });
        }
        Some(out)
    }

    #[must_use]
    pub fn authserv_id(v: &str) -> Option<String> {
        let caps = authserv_rx().captures(v)?;
        Some(
            caps.get(1)?
                .as_str()
                .to_ascii_lowercase()
                .trim_end_matches('.')
                .to_string(),
        )
    }

    #[must_use]
    pub fn anchor_arh(f: &[VerdictHeader], cfg: &VerdictConfig) -> Option<usize> {
        for x in f {
            if x.name == "authentication-results"
                && VerdictConfig::matches_any(&cfg.authserv, Self::authserv_id(&x.value).as_deref())
            {
                return Some(x.index);
            }
        }
        None
    }

    #[must_use]
    pub fn anchor_received(
        f: &[VerdictHeader],
        cfg: &VerdictConfig,
    ) -> (Option<usize>, Option<String>) {
        for x in f {
            if x.name != "received" || x.value.len() > Self::MAX_FIELD_BYTES {
                continue;
            }
            let Some(b) = by_rx().captures(&x.value) else {
                continue;
            };
            let host = b.get(1).map(|m| m.as_str());
            if !VerdictConfig::matches_any(&cfg.server_hosts, host) {
                continue;
            }
            let start = b.get(0).map_or(0, |m| m.start());
            let qid = qid_rx()
                .captures(&x.value[start..])
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string());
            return (Some(x.index), qid);
        }
        (None, None)
    }

    #[must_use]
    pub fn bind(f: &[VerdictHeader], cfg: &VerdictConfig) -> BoundVerdicts {
        let mut b = BoundVerdicts::default();
        let arh = Self::anchor_arh(f, cfg);
        let (rcv, qid) = Self::anchor_received(f, cfg);
        if arh.is_some() {
            b.anchor = VerdictAnchor::Arh;
        } else if rcv.is_some() {
            b.anchor = VerdictAnchor::Received;
        }
        let bind = f.iter().rev().find(|x| x.name == cfg.bind_field);

        for name in VerdictConfig::KNOWN_FIELDS {
            let inst: Vec<&VerdictHeader> = f.iter().filter(|x| x.name == name).collect();
            if (name.starts_with("x-forefront") || name.starts_with("x-microsoft"))
                && f.iter().any(|x| x.name == format!("{name}-untrusted"))
            {
                b.ignored.untrusted_copy += 1;
            }
            if inst.is_empty() {
                continue;
            }
            let forms = cfg.fields.get(name).copied().unwrap_or(VerdictForm::NONE);
            if forms.is_empty() {
                let all_below = arh.is_some_and(|a| inst.iter().all(|x| x.index > a));
                if all_below {
                    b.ignored.below_anchor += inst.len() as u32;
                } else {
                    b.ignored.unbound += inst.len() as u32;
                }
                continue;
            }
            if forms.has(VerdictForm::PREPENDED)
                && let Some(a) = arh
                && let Some(above) = inst.iter().find(|x| x.index < a)
            {
                b.ignored.below_anchor += inst.iter().filter(|x| x.index > a).count() as u32;
                b.fields.insert(
                    name.to_string(),
                    BoundVerdictField {
                        field: (*above).clone(),
                        form: VerdictForm::PREPENDED,
                    },
                );
                continue;
            }
            let last = *inst.last().unwrap();
            if forms.has(VerdictForm::APPENDED_BOUND)
                && let (Some(q), Some(bf)) = (qid.as_deref(), bind)
                && bf.value.trim() == q
                && Self::same_block(f, last.index, bf.index, cfg)
            {
                b.ignored.unbound += (inst.len() - 1) as u32;
                b.fields.insert(
                    name.to_string(),
                    BoundVerdictField {
                        field: last.clone(),
                        form: VerdictForm::APPENDED_BOUND,
                    },
                );
                continue;
            }
            if forms.has(VerdictForm::FIREWALLED) {
                if inst.len() == 1 {
                    b.fields.insert(
                        name.to_string(),
                        BoundVerdictField {
                            field: inst[0].clone(),
                            form: VerdictForm::FIREWALLED,
                        },
                    );
                } else {
                    b.ignored.duplicate += inst.len() as u32;
                }
                continue;
            }
            if forms.has(VerdictForm::PREPENDED) {
                if let Some(a) = arh {
                    b.ignored.below_anchor += inst.iter().filter(|x| x.index > a).count() as u32;
                } else {
                    b.ignored.no_anchor += 1;
                }
            } else {
                b.ignored.unbound += inst.len() as u32;
            }
        }
        b
    }

    #[must_use]
    pub fn same_block(f: &[VerdictHeader], a: usize, b: usize, cfg: &VerdictConfig) -> bool {
        if a >= f.len() || b >= f.len() {
            return false;
        }
        let (lo, hi) = if a < b { (a, b) } else { (b, a) };
        if lo == hi {
            return true;
        }
        let Some(between) = f.get(lo + 1..hi) else {
            return false;
        };
        for item in between {
            if Self::BLOCK_PREFIXES
                .iter()
                .any(|p| item.name.starts_with(p))
            {
                continue;
            }
            if item.name == "authentication-results"
                && VerdictConfig::matches_any(
                    &cfg.authserv,
                    Self::authserv_id(&item.value).as_deref(),
                )
            {
                continue;
            }
            return false;
        }
        true
    }

    /// Parses a score like `-1.5` or `11.70` into hundredths, or `None` outside the grammar.
    #[must_use]
    pub fn centi(s: &str) -> Option<i32> {
        if !num_rx().is_match(s) {
            return None;
        }
        let f: f64 = s.parse().ok()?;
        Some((f * 100.0).round() as i32)
    }

    /// Parses `X-Spam-Status` (SpamAssassin, amavisd-new, or rspamd form).
    #[must_use]
    pub fn parse_spam_status(v: &str) -> Option<VerdictStatus> {
        if v.len() > Self::MAX_FIELD_BYTES {
            return None;
        }
        let m = spam_status_rx().captures(v)?;
        let spam = m.get(1)?.as_str().eq_ignore_ascii_case("yes");
        let rest = m.get(2).map_or("", |x| x.as_str());
        let bytes = rest.as_bytes();
        let mut score = None;
        let mut required = None;
        let mut tests = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let eq = rest[i..].find('=')? + i;
            let key = rest[i..eq].trim().to_ascii_lowercase();
            if !key_rx().is_match(&key) {
                return None;
            }
            i = eq + 1;
            let mut val: String;
            if i < bytes.len() && bytes[i] == b'[' {
                let close = rest[i..].find(']')? + i;
                val = rest[i + 1..close].to_string();
                i = close + 1;
            } else {
                let mut sp = i;
                while sp < bytes.len() && !bytes[sp].is_ascii_whitespace() {
                    sp += 1;
                }
                val = rest[i..sp].to_string();
                if key == "tests" {
                    while sp < bytes.len() && val.ends_with(',') {
                        let mut s2 = sp;
                        while s2 < bytes.len() && bytes[s2].is_ascii_whitespace() {
                            s2 += 1;
                        }
                        let mut e2 = s2;
                        while e2 < bytes.len() && !bytes[e2].is_ascii_whitespace() {
                            e2 += 1;
                        }
                        if s2 == e2 {
                            break;
                        }
                        let tok = &rest[s2..e2];
                        if let Some((lhs, _)) = tok.split_once('=') {
                            let is_header_key = matches!(
                                lhs.to_ascii_lowercase().as_str(),
                                "score"
                                    | "required"
                                    | "tests"
                                    | "autolearn"
                                    | "autolearn_force"
                                    | "version"
                                    | "shortcircuit"
                            );
                            if is_header_key {
                                break;
                            }
                        }
                        val.push_str(tok);
                        sp = e2;
                    }
                }
                i = sp;
            }
            match key.as_str() {
                "score" => {
                    score = Some(Self::centi(&val)?);
                }
                "required" => {
                    required = Some(Self::centi(&val)?);
                }
                "tests" => {
                    for t0 in val.split(',') {
                        let t0 = t0.trim();
                        if t0.is_empty() {
                            continue;
                        }
                        let t = t0.split('=').next().unwrap_or("").trim();
                        if t.is_empty() || t == "none" {
                            continue;
                        }
                        if !test_name_rx().is_match(t) || tests.len() >= Self::MAX_TESTS {
                            return None;
                        }
                        tests.push(t.to_ascii_uppercase());
                    }
                }
                _ => {}
            }
        }
        Some(VerdictStatus {
            spam,
            score,
            required,
            tests,
        })
    }

    /// Parses `X-Spamd-Result`.
    #[must_use]
    pub fn parse_spamd_result(v: &str) -> Option<VerdictStatus> {
        if v.len() > Self::MAX_FIELD_BYTES {
            return None;
        }
        let m = spamd_rx().captures(v)?;
        let spam = m.get(1)?.as_str().eq_ignore_ascii_case("true");
        let score = Self::centi(m.get(2)?.as_str());
        let required = Self::centi(m.get(3)?.as_str());
        let mut tests = Vec::new();
        for part in m.get(4)?.as_str().split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let s = symbol_rx().captures(part)?;
            if let Some(meta) = s.get(2)
                && meta.as_str().chars().count() > 1024
            {
                return None;
            }
            if tests.len() >= Self::MAX_TESTS {
                return None;
            }
            tests.push(s.get(1)?.as_str().to_ascii_uppercase());
        }
        Some(VerdictStatus {
            spam,
            score,
            required,
            tests,
        })
    }

    /// Parses `"KEY:VALUE;KEY:VALUE;"` (`X-Forefront-Antispam-Report`, `X-Microsoft-Antispam`).
    #[must_use]
    pub fn parse_pairs(v: &str) -> Option<HashMap<String, String>> {
        if v.len() > Self::MAX_FIELD_BYTES {
            return None;
        }
        let mut out = HashMap::new();
        for part in v.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let c = part.find(':')?;
            if c == 0 {
                return None;
            }
            let k = part[..c].trim();
            if !pair_key_rx().is_match(k) || out.len() >= Self::MAX_PAIRS {
                return None;
            }
            let key = k.to_ascii_uppercase();
            if out.contains_key(&key) {
                return None;
            }
            out.insert(key, part[c + 1..].trim().to_string());
        }
        Some(out)
    }
}

fn small_rx(pat: &str) -> Regex {
    RegexBuilder::new(pat)
        .dfa_size_limit(8 * 1024)
        .build()
        .unwrap()
}

fn unfold_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| small_rx(r"\r?\n[ \t]+"))
}

fn authserv_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| small_rx(r"^\s*(?:\([^()]*\)\s*)?([A-Za-z0-9._-]+)"))
}

fn by_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| small_rx(r"(?i)\bby\s+([A-Za-z0-9._-]+)"))
}

fn qid_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| small_rx(r"\bid\s+([A-Za-z0-9]{4,32})\b"))
}

fn num_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| small_rx(r"^-?\d{1,4}(?:\.\d{1,3})?$"))
}

fn test_name_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| small_rx(r"^[A-Za-z0-9_]{1,64}$"))
}

fn spam_status_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| small_rx(r"(?is)^(Yes|No)\b\s*(?:,\s*(.*))?$"))
}

fn key_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| small_rx(r"^[a-z_]{1,16}$"))
}

fn spamd_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| {
        small_rx(r"(?is)^default:\s*(True|False)\s*\[\s*(-?\d{1,4}\.\d{1,3})\s*/\s*(-?\d{1,4}\.\d{1,3})\s*\]\s*(.*)$")
    })
}

fn symbol_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| {
        small_rx(r"(?s)^([A-Za-z0-9_]{1,64})\(-?\d{1,4}(?:\.\d{1,3})?\)(?:\[(.*)\])?$")
    })
}

fn pair_key_rx() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| small_rx(r"^[A-Za-z]{1,12}$"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spam_status_spamd_and_pairs() {
        let st = ProviderVerdicts::parse_spam_status(
            "Yes, score=8.5 required=5.0 tests=BAYES_99=3.5,SPF_FAIL=2.0, URIBL_BLACK=3.0",
        )
        .unwrap();
        assert!(st.spam);
        assert_eq!(st.score, Some(850));
        assert_eq!(st.required, Some(500));
        assert_eq!(st.tests, vec!["BAYES_99", "SPF_FAIL", "URIBL_BLACK"]);

        let sp = ProviderVerdicts::parse_spamd_result(
            "default: False [11.70 / 9.00]; SYM(5.00)[opts]; SYM2(0.00)[]",
        )
        .unwrap();
        assert!(!sp.spam);
        assert_eq!(sp.score, Some(1170));
        assert_eq!(sp.required, Some(900));
        assert_eq!(sp.tests, vec!["SYM", "SYM2"]);

        let pairs = ProviderVerdicts::parse_pairs("CIP:1.2.3.4;CTRY:US;SCL:5;").unwrap();
        assert_eq!(pairs.get("SCL").map(String::as_str), Some("5"));
        assert!(ProviderVerdicts::parse_pairs("SCL:5;SCL:1;").is_none());
    }

    #[test]
    fn same_block_handles_equal_and_out_of_bounds_indices() {
        // M9 regression: a == b or hi >= f.len() must not panic.
        let cfg = VerdictConfig::for_stamping_server("mx.example.com");
        let hdrs = vec![VerdictHeader {
            index: 0,
            name: "x-spam-status".into(),
            value: "No".into(),
        }];
        assert!(ProviderVerdicts::same_block(&hdrs, 0, 0, &cfg));
        assert!(!ProviderVerdicts::same_block(&hdrs, 0, 5, &cfg));
        assert!(!ProviderVerdicts::same_block(&hdrs, 5, 0, &cfg));
        assert!(!ProviderVerdicts::same_block(&[], 0, 0, &cfg));
    }
}
