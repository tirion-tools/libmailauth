//! Receiving-client authentication evaluator (DKIM, ARC, DMARC, header-only DKIM, provider verdict binding).

use std::collections::{HashMap, HashSet};

use crate::ar::AuthenticationResults;
use crate::arc::{ArcResult, verify_arc};
use crate::dkim::{
    DkimStatus, DkimVerification, HeaderField, has_colonless_followed_by_fws,
    has_whitespace_only_header_line, header_length, parse_header_fields, verify_dkim,
    verify_dkim_header_only,
};
use crate::dmarc::{DmarcPolicy, DmarcResult, DmarcStatus, verify_dmarc};
use crate::dns::{BrokeredDnsResolver, KeyRecordState};
use crate::policy::AuthPolicy;
use crate::tags::Tags;

/// Maximum DKIM signatures verified per message.
pub const MAX_DKIM_SIGNATURES: usize = 5;
/// Maximum ARC DNS TXT key lookups pre-warmed during header-only evaluation.
pub const MAX_ARC_PREWARM_LOOKUPS: usize = 8;
/// Maximum cached organizational-domain lookups.
pub const MAX_ORG_CACHE: usize = 4096;

/// One DKIM signature entry reported in [`AuthOutcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimInfo {
    pub d: String,
    pub result: String,
    pub signs_from: bool,
    pub signs_list_fields: bool,
}

/// Complete authentication verdict of one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthOutcome {
    /// `"provider_sealed"`, `"trusted_arh"`, `"local"`, or `"none"`.
    pub source: String,
    /// `"verified"`, `"verified_forwarded"`, `"unaligned"`, `"failed"`, or `"none"`.
    pub verdict: String,
    pub temporary: bool,
    pub pending_open: bool,
    pub verified_domain: Option<String>,
    pub via_domain: Option<String>,
    /// `"none"`, `"quarantine"`, `"reject"`, `"absent"`, or `None`.
    pub policy: Option<String>,
    pub ignored: u32,
    pub reason: String,
    pub dkim: Vec<DkimInfo>,
    pub unsigned_dmarc_fail: bool,
    pub key_gone: bool,
    pub signing_evidence: bool,
    pub dmarc_failed: bool,
    pub relay_seal_without_dkim: bool,
    pub sealed_aar: Option<AuthenticationResults>,
}

impl Default for AuthOutcome {
    fn default() -> Self {
        Self {
            source: "none".to_string(),
            verdict: "none".to_string(),
            temporary: false,
            pending_open: false,
            verified_domain: None,
            via_domain: None,
            policy: None,
            ignored: 0,
            reason: String::new(),
            dkim: Vec::new(),
            unsigned_dmarc_fail: false,
            key_gone: false,
            signing_evidence: false,
            dmarc_failed: false,
            relay_seal_without_dkim: false,
            sealed_aar: None,
        }
    }
}

/// Parser-agnostic view of a message's `From` domain for [`AuthEvaluator`].
#[derive(Debug, Clone, Copy, Default)]
pub struct MessageView<'a> {
    /// Lower-cased domain of the first `From` mailbox (when parseable).
    pub from_domain: Option<&'a str>,
    /// True when the `From` header(s) contain mailboxes with more than one distinct domain
    /// (RFC 7489 §6.6.1: DMARC returns `PermError`).
    pub multiple_from_domains: bool,
}

/// Receiving-client authentication evaluator (DKIM, ARC, DMARC, header-only, forwarder binding).
pub struct AuthEvaluator<'a, 'b, F: Fn(&str) -> Option<String>> {
    dns: &'a mut BrokeredDnsResolver<'b>,
    registrable: F,
    org_domains: HashMap<String, String>,
    now: i64,
}

impl<'a, 'b, F: Fn(&str) -> Option<String>> AuthEvaluator<'a, 'b, F> {
    pub fn new(dns: &'a mut BrokeredDnsResolver<'b>, registrable: F, now: i64) -> Self {
        Self {
            dns,
            registrable,
            org_domains: HashMap::new(),
            now,
        }
    }

    /// Alignment used only when no DMARC record applies: equal or one a subdomain of the other.
    #[must_use]
    pub fn related(a: &str, b: &str) -> bool {
        let a = a.to_ascii_lowercase();
        let a = a.trim_end_matches('.');
        let b = b.to_ascii_lowercase();
        let b = b.trim_end_matches('.');
        a == b
            || (a.len() > b.len() && a.ends_with(b) && a.as_bytes()[a.len() - b.len() - 1] == b'.')
            || (b.len() > a.len() && b.ends_with(a) && b.as_bytes()[b.len() - a.len() - 1] == b'.')
    }

    /// Identical domains (case and trailing dot aside): aligned under both `adkim=s` and `adkim=r`.
    #[must_use]
    pub fn identical(d: Option<&str>, author: Option<&str>) -> bool {
        let (Some(d), Some(a)) = (d, author) else {
            return false;
        };
        d.trim_end_matches('.')
            .eq_ignore_ascii_case(a.trim_end_matches('.'))
    }

    /// Validates an LDH (+ `_`) domain name, returning normalized lower-case form.
    #[must_use]
    pub fn try_ldh(s: Option<&str>) -> Option<String> {
        let norm = s?.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() || norm.len() > 253 {
            return None;
        }
        for label in norm.split('.') {
            if label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            {
                return None;
            }
        }
        Some(norm)
    }

    fn same_org_strict(&self, d: &str, author: Option<&str>) -> bool {
        let Some(author) = author else {
            return false;
        };
        if d.eq_ignore_ascii_case(author) {
            return true;
        }
        let d_norm = d.to_ascii_lowercase();
        let d_norm = d_norm.trim_end_matches('.');
        matches!(
            ((self.registrable)(d_norm), (self.registrable)(author)),
            (Some(a), Some(b)) if a == b
        )
    }

    fn same_organization(&self, d: &str, author: Option<&str>) -> bool {
        let Some(author) = author else {
            return false;
        };
        Self::related(d, author) || self.same_org_strict(d, Some(author))
    }

    fn org_domain(&mut self, domain: &str) -> String {
        let dom = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some(hit) = self.org_domains.get(&dom) {
            return hit.clone();
        }
        let org = (self.registrable)(&dom).unwrap_or_else(|| dom.clone());
        if self.org_domains.len() >= MAX_ORG_CACHE {
            self.org_domains.clear();
        }
        self.org_domains.insert(dom, org.clone());
        org
    }

    fn is_author_exact_or_parent(d: &str, author: &str) -> bool {
        let d = d.trim_end_matches('.').to_ascii_lowercase();
        let a = author.trim_end_matches('.').to_ascii_lowercase();
        d == a
            || (a.len() > d.len() && a.ends_with(&d) && a.as_bytes()[a.len() - d.len() - 1] == b'.')
    }

    fn matches_forwarder_sealer(&self, d: &str, policy: &AuthPolicy) -> bool {
        if policy.forwarder_sealers.is_empty() {
            return false;
        }
        let d_norm = d.trim_end_matches('.').to_ascii_lowercase();
        let d_org = (self.registrable)(&d_norm).unwrap_or_else(|| d_norm.clone());
        for sealer in &policy.forwarder_sealers {
            let s_norm = sealer.trim_end_matches('.').to_ascii_lowercase();
            let s_org = (self.registrable)(&s_norm).unwrap_or(s_norm);
            if d_org == s_org {
                return true;
            }
            if let Some(pairs) = policy.sealer_signers.get(&s_org)
                && pairs.iter().any(|p| {
                    if !p.tenant {
                        d_org == p.signer
                    } else {
                        d_norm.ends_with(&format!(".{}", p.signer))
                    }
                })
            {
                return true;
            }
        }
        false
    }

    /// Selects up to [`MAX_DKIM_SIGNATURES`] `DKIM-Signature` header indices by priority so
    /// prepended bogus or intermediate relay signatures cannot starve author or sealer signatures:
    /// 0. `d=` exact match or parent domain of `author`
    /// 1. `d=` same organizational domain as `author` (or subdomain of `author`)
    /// 2. `d=` matching configured `forwarder_sealers` / `sealer_signers`
    /// 3. remaining signatures in original header order.
    fn select_dkim_signature_indices(
        &self,
        fields: &[HeaderField],
        author: Option<&str>,
        policy: &AuthPolicy,
    ) -> Vec<usize> {
        let mut ranked: Vec<(u8, usize)> = fields
            .iter()
            .enumerate()
            .filter(|(_, f)| f.name == "dkim-signature")
            .map(|(idx, f)| {
                let tags = Tags::parse(f.value());
                let tier = match Self::try_ldh(tags.get("d")) {
                    Some(d) => {
                        if author.is_some_and(|a| Self::is_author_exact_or_parent(&d, a)) {
                            0
                        } else if self.same_organization(&d, author) {
                            1
                        } else if self.matches_forwarder_sealer(&d, policy) {
                            2
                        } else {
                            3
                        }
                    }
                    None => 3,
                };
                (tier, idx)
            })
            .collect();
        ranked.sort_by_key(|&(tier, idx)| (tier, idx));
        ranked
            .into_iter()
            .take(MAX_DKIM_SIGNATURES)
            .map(|(_, idx)| idx)
            .collect()
    }

    /// Full verification over the complete raw message bytes.
    pub fn evaluate(
        &mut self,
        msg: MessageView<'_>,
        raw: &[u8],
        policy: &AuthPolicy,
        delivered_at: Option<i64>,
    ) -> AuthOutcome {
        let hdr_len = header_length(raw);
        if has_whitespace_only_header_line(&raw[..hdr_len]) {
            return AuthOutcome {
                source: "local".to_string(),
                verdict: "failed".to_string(),
                pending_open: false,
                reason: "ambiguous whitespace-only folded header line".to_string(),
                ..AuthOutcome::default()
            };
        }
        if has_colonless_followed_by_fws(&raw[..hdr_len]) {
            return AuthOutcome {
                source: "local".to_string(),
                verdict: "failed".to_string(),
                pending_open: false,
                reason: "ambiguous colonless header line followed by FWS".to_string(),
                ..AuthOutcome::default()
            };
        }
        let fields = parse_header_fields(&raw[..hdr_len]);
        let body = &raw[hdr_len..];
        let mut o = self.evaluate_core(msg, &fields, body, policy, delivered_at);
        self.apply_history(&fields, msg, policy, &mut o);
        o
    }

    /// Header-only verification (body not downloaded yet; `size` is total RFC 822 size).
    pub fn evaluate_header_only(
        &mut self,
        msg: MessageView<'_>,
        header: &[u8],
        size: u64,
        policy: &AuthPolicy,
        delivered_at: Option<i64>,
    ) -> AuthOutcome {
        if has_whitespace_only_header_line(header) {
            return AuthOutcome {
                source: "local".to_string(),
                verdict: "failed".to_string(),
                pending_open: false,
                reason: "ambiguous whitespace-only folded header line".to_string(),
                ..AuthOutcome::default()
            };
        }
        if has_colonless_followed_by_fws(header) {
            return AuthOutcome {
                source: "local".to_string(),
                verdict: "failed".to_string(),
                pending_open: false,
                reason: "ambiguous colonless header line followed by FWS".to_string(),
                ..AuthOutcome::default()
            };
        }
        let fields = parse_header_fields(header);
        let mut o = self.evaluate_header_only_core(
            msg,
            &fields,
            header.len() as u64,
            size,
            policy,
            delivered_at,
        );
        self.apply_history(&fields, msg, policy, &mut o);
        o
    }

    fn apply_history(
        &self,
        fields: &[HeaderField],
        msg: MessageView<'_>,
        policy: &AuthPolicy,
        o: &mut AuthOutcome,
    ) {
        let from_count = fields.iter().filter(|f| f.name == "from").count();
        let author = if from_count == 1 {
            msg.from_domain
                .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
        } else {
            None
        };
        o.signing_evidence = author.as_deref().is_some_and(|a| {
            o.dkim
                .iter()
                .any(|k| k.result == "pass" && self.same_org_strict(&k.d, Some(a)))
        });
        if o.source != "local" || o.verdict != "failed" || author.is_none() || !o.dmarc_failed {
            return;
        }
        let author = author.as_deref().unwrap();
        let selected = self.select_dkim_signature_indices(fields, Some(author), policy);
        if selected.is_empty() {
            o.unsigned_dmarc_fail = true;
            return;
        }
        let counted: Vec<Tags> = selected
            .into_iter()
            .map(|idx| Tags::parse(fields[idx].value()))
            .collect();
        let own: Vec<&Tags> = counted
            .iter()
            .filter(|t| {
                Self::try_ldh(t.get("d")).is_some_and(|d| self.same_org_strict(&d, Some(author)))
            })
            .collect();
        let target: Vec<&Tags> = if !own.is_empty() {
            own
        } else {
            counted.iter().collect()
        };
        o.key_gone = target.iter().all(|t| {
            let (Some(d), Some(sel)) = (Self::try_ldh(t.get("d")), Self::try_ldh(t.get("s")))
            else {
                return false;
            };
            matches!(
                self.dns.key_state(&format!("{sel}._domainkey.{d}")),
                KeyRecordState::Missing | KeyRecordState::Revoked
            )
        });
    }

    fn evaluate_core(
        &mut self,
        msg: MessageView<'_>,
        fields: &[HeaderField],
        body: &[u8],
        policy: &AuthPolicy,
        delivered_at: Option<i64>,
    ) -> AuthOutcome {
        let mut o = AuthOutcome::default();
        let from_count = fields.iter().filter(|f| f.name == "from").count();
        let author = if from_count == 1 {
            msg.from_domain
                .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
        } else {
            None
        };
        let (design_arh, ignored) = Self::trusted_arh(fields, policy);
        o.ignored = ignored;

        let arc = if !policy.provider_sealers.is_empty() || !policy.forwarder_sealers.is_empty() {
            Some(verify_arc(self.dns, fields, body))
        } else {
            None
        };

        if policy.authserv_id.is_some() && !policy.provider_sealers.is_empty() {
            if let Some((inst, sealer_d, aar)) =
                Self::sealed_by(arc.as_ref(), &policy.provider_sealers)
                && AuthPolicy::matches(policy.authserv_id.as_deref(), Some(&aar.authserv_id))
            {
                o.source = "provider_sealed".to_string();
                let (verdict, reason, pol) =
                    Self::from_results(&aar, author.as_deref(), from_count, true);
                Self::fill_from_results(&mut o, &aar, verdict, reason, pol, author.as_deref());
                o.reason = format!(
                    "ARC-Authentication-Results i={inst} sealed by {sealer_d}: {}",
                    o.reason
                );
                o.sealed_aar = Some(aar);
                o.relay_seal_without_dkim =
                    self.detect_relay_seal_without_dkim(fields, author.as_deref(), &o, policy);
                return o;
            }
            if design_arh.is_some() {
                o.ignored += 1;
            }
        } else if policy.authserv_id.is_some()
            && let Some(arh) = design_arh
        {
            o.source = "trusted_arh".to_string();
            let (verdict, reason, pol) =
                Self::from_results(&arh, author.as_deref(), from_count, false);
            Self::fill_from_results(&mut o, &arh, verdict, reason, pol, author.as_deref());
            o.relay_seal_without_dkim =
                self.detect_relay_seal_without_dkim(fields, author.as_deref(), &o, policy);
            return o;
        }

        self.local_verify(
            &mut o,
            fields,
            body,
            author.as_deref(),
            msg.multiple_from_domains,
            from_count,
            policy,
            arc.as_ref(),
            delivered_at,
        );
        o
    }

    fn evaluate_header_only_core(
        &mut self,
        msg: MessageView<'_>,
        fields: &[HeaderField],
        header_len: u64,
        size: u64,
        policy: &AuthPolicy,
        delivered_at: Option<i64>,
    ) -> AuthOutcome {
        let mut o = AuthOutcome::default();
        let from_count = fields.iter().filter(|f| f.name == "from").count();
        let author = if from_count == 1 {
            msg.from_domain
                .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
        } else {
            None
        };
        let (design_arh, ignored) = Self::trusted_arh(fields, policy);
        o.ignored = ignored;

        if policy.authserv_id.is_some()
            && policy.provider_sealers.is_empty()
            && let Some(arh) = design_arh
        {
            o.source = "trusted_arh".to_string();
            let (verdict, reason, pol) =
                Self::from_results(&arh, author.as_deref(), from_count, false);
            Self::fill_from_results(&mut o, &arh, verdict, reason, pol, author.as_deref());
            o.relay_seal_without_dkim =
                self.detect_relay_seal_without_dkim(fields, author.as_deref(), &o, policy);
            return o;
        }
        if !policy.provider_sealers.is_empty() && design_arh.is_some() {
            o.ignored += 1;
        }

        o.source = "local".to_string();
        if from_count != 1 {
            o.verdict = if from_count == 0 { "none" } else { "failed" }.to_string();
            o.reason = format!("{from_count} From headers");
            return o;
        }

        let raw_body_len = size.saturating_sub(header_len);
        let list_fields = Self::list_fields(fields);
        let mut results = Vec::new();
        for idx in self.select_dkim_signature_indices(fields, author.as_deref(), policy) {
            let r = verify_dkim_header_only(self.dns, fields, idx, raw_body_len, delivered_at);
            if let Some(dn) = Self::try_ldh(Some(&r.domain)) {
                o.dkim.push(DkimInfo {
                    d: dn,
                    result: r.status.as_str().to_string(),
                    signs_from: Self::signs_all(&r.tags, &["from"]),
                    signs_list_fields: !list_fields.is_empty()
                        && Self::signs_all(&r.tags, &list_fields),
                });
            }
            let adjusted_status = match r.status {
                DkimStatus::Pass => DkimStatus::Pass,
                DkimStatus::TempError if self.same_organization(&r.domain, author.as_deref()) => {
                    DkimStatus::TempError
                }
                _ => DkimStatus::Fail,
            };
            results.push(DkimVerification {
                status: adjusted_status,
                ..r
            });
        }

        let dm = if author.is_some() && msg.multiple_from_domains {
            DmarcResult {
                status: DmarcStatus::PermError,
                policy: None,
                organizational_domain: None,
                aligned_dkim_domain: None,
            }
        } else {
            verify_dmarc(self.dns, author.as_deref(), &results, &self.registrable)
        };
        o.policy = if dm.status == DmarcStatus::None {
            Some("absent".to_string())
        } else {
            dm.policy.map(|p| p.as_str().to_string())
        };
        let any_pass = results.iter().any(|r| r.status == DkimStatus::Pass);

        match dm.status {
            DmarcStatus::Pass => {
                o.pending_open = true;
                o.reason = format!(
                    "aligned signature d={} with valid b=; body hash checked at open",
                    dm.aligned_dkim_domain.as_deref().unwrap_or("")
                );
            }
            DmarcStatus::Fail => {
                o.verdict = "failed".to_string();
                o.dmarc_failed = true;
                o.reason = format!(
                    "no aligned signature with a valid b= (p={}); decided without the body",
                    o.policy.as_deref().unwrap_or("")
                );
            }
            DmarcStatus::TempError
                if results.iter().any(|r| {
                    r.status == DkimStatus::Pass
                        && Self::identical(Some(&r.domain), author.as_deref())
                }) =>
            {
                o.pending_open = true;
                o.reason = "signature for the From domain itself with valid b=; DMARC record not available; body hash checked at open".to_string();
            }
            DmarcStatus::TempError => {
                o.temporary = true;
                o.reason = "temporary DNS failure; retried at next sync".to_string();
            }
            DmarcStatus::PermError => {
                o.reason = "DMARC permerror".to_string();
            }
            DmarcStatus::None if any_pass => {
                o.pending_open = true;
                o.reason = "valid b= without a DMARC record; body hash checked at open".to_string();
            }
            DmarcStatus::None if results.iter().any(|r| r.status == DkimStatus::TempError) => {
                o.temporary = true;
                o.reason = "temporary DNS failure; retried at next sync".to_string();
            }
            DmarcStatus::None => {
                o.reason = if results.is_empty() {
                    "unsigned, no DMARC record"
                } else {
                    "no valid signature, no DMARC record"
                }
                .to_string();
            }
        }

        // Pre-warm ARC sealer keys and mark pending_open ONLY when an ARC-Seal from a
        // configured provider/forwarder sealer is present, deduplicating (s, d) pairs and
        // capping total DNS TXT lookups per message.
        let mut sealers: Vec<&str> = policy.provider_sealers.iter().map(String::as_str).collect();
        sealers.extend(policy.forwarder_sealers.iter().map(String::as_str));
        if !sealers.is_empty() {
            let mut candidates: Vec<(bool, bool, String, String)> = Vec::new();
            let mut listed_seal = false;
            for f in fields {
                if f.name != "arc-seal" && f.name != "arc-message-signature" {
                    continue;
                }
                let t = Tags::parse(f.value());
                let (Some(d), Some(sel)) = (Self::try_ldh(t.get("d")), Self::try_ldh(t.get("s")))
                else {
                    continue;
                };
                let is_seal = f.name == "arc-seal";
                let is_listed = is_seal && sealers.iter().any(|s| s.eq_ignore_ascii_case(&d));
                if is_listed {
                    listed_seal = true;
                }
                candidates.push((is_listed, is_seal, sel, d));
            }
            if listed_seal {
                // Prioritize listed-sealer keys first so prepended bogus ARC headers cannot
                // evict them from the bounded pre-warm budget.
                candidates.sort_by_key(|(is_listed, _, _, _)| !*is_listed);
                let mut warmed: HashSet<(String, String)> = HashSet::new();
                for (_, is_seal, sel, d) in candidates {
                    if warmed.len() >= MAX_ARC_PREWARM_LOOKUPS {
                        break;
                    }
                    if warmed.insert((sel.clone(), d.clone())) {
                        self.dns.query_txt(&format!("{sel}._domainkey.{d}"));
                        if is_seal {
                            let _ = self.org_domain(&d);
                        }
                    }
                }
                if o.verdict != "verified" {
                    o.verdict = "none".to_string();
                    o.pending_open = true;
                    o.temporary = false;
                    o.reason
                        .push_str("; sealed results of a trusted sealer are checked at open");
                }
            }
        }

        o
    }

    #[allow(clippy::too_many_arguments)]
    fn local_verify(
        &mut self,
        o: &mut AuthOutcome,
        fields: &[HeaderField],
        body: &[u8],
        author: Option<&str>,
        multiple_from_domains: bool,
        from_count: usize,
        policy: &AuthPolicy,
        arc: Option<&ArcResult>,
        delivered_at: Option<i64>,
    ) {
        o.source = "local".to_string();
        let list_fields = Self::list_fields(fields);
        let mut results = Vec::new();
        for idx in self.select_dkim_signature_indices(fields, author, policy) {
            let r = verify_dkim(self.dns, fields, idx, body, delivered_at, self.now);
            if let Some(dn) = Self::try_ldh(Some(&r.domain)) {
                o.dkim.push(DkimInfo {
                    d: dn,
                    result: r.status.as_str().to_string(),
                    signs_from: Self::signs_all(&r.tags, &["from"]),
                    signs_list_fields: !list_fields.is_empty()
                        && Self::signs_all(&r.tags, &list_fields),
                });
            }
            results.push(r);
        }

        // Only TempError on From's organization counts as TempError for DMARC.
        let for_dmarc: Vec<DkimVerification> = results
            .iter()
            .map(|r| {
                if r.status == DkimStatus::TempError && !self.same_organization(&r.domain, author) {
                    DkimVerification {
                        status: DkimStatus::Fail,
                        ..r.clone()
                    }
                } else {
                    r.clone()
                }
            })
            .collect();

        let dm = if author.is_some() && multiple_from_domains {
            DmarcResult {
                status: DmarcStatus::PermError,
                policy: None,
                organizational_domain: None,
                aligned_dkim_domain: None,
            }
        } else {
            verify_dmarc(self.dns, author, &for_dmarc, &self.registrable)
        };
        o.policy = if dm.status == DmarcStatus::None {
            Some("absent".to_string())
        } else {
            dm.policy.map(|p| p.as_str().to_string())
        };

        if from_count != 1 {
            o.verdict = if from_count == 0 { "none" } else { "failed" }.to_string();
            o.reason = format!("{from_count} From headers");
        } else {
            match dm.status {
                DmarcStatus::Pass => {
                    o.verdict = "verified".to_string();
                    o.reason = format!(
                        "DMARC pass, aligned d={}",
                        dm.aligned_dkim_domain.as_deref().unwrap_or("")
                    );
                }
                DmarcStatus::Fail => {
                    o.verdict = "failed".to_string();
                    o.dmarc_failed = true;
                    o.reason = format!("DMARC fail (p={})", o.policy.as_deref().unwrap_or(""));
                }
                DmarcStatus::TempError
                    if for_dmarc.iter().any(|r| {
                        r.status == DkimStatus::Pass && Self::identical(Some(&r.domain), author)
                    }) =>
                {
                    o.verdict = "verified".to_string();
                    o.reason = "DKIM pass for the From domain itself; DMARC record not available"
                        .to_string();
                }
                DmarcStatus::TempError => {
                    o.temporary = true;
                    o.reason = "temporary DNS failure; retried at next sync".to_string();
                }
                DmarcStatus::PermError => {
                    o.reason = "DMARC permerror".to_string();
                }
                DmarcStatus::None => {
                    let passes: Vec<&DkimVerification> = for_dmarc
                        .iter()
                        .filter(|r| r.status == DkimStatus::Pass && !r.domain.is_empty())
                        .collect();
                    if let Some(a) = author
                        && passes.iter().any(|r| Self::related(&r.domain, a))
                    {
                        o.verdict = "verified".to_string();
                        o.reason = "DKIM pass aligned, no DMARC record".to_string();
                    } else if let Some(first) = passes.first() {
                        o.verdict = "unaligned".to_string();
                        o.via_domain = Self::try_ldh(Some(&first.domain));
                        o.reason = "DKIM pass for another domain, no DMARC record".to_string();
                    } else if for_dmarc.iter().any(|r| r.status == DkimStatus::TempError) {
                        o.temporary = true;
                        o.reason = "temporary DNS failure; retried at next sync".to_string();
                    } else {
                        o.reason = if results.is_empty() {
                            "unsigned, no DMARC record"
                        } else {
                            "no valid signature, no DMARC record"
                        }
                        .to_string();
                    }
                }
            }
        }

        if o.verdict == "verified" {
            o.verified_domain = author.map(ToString::to_string);
        }
        if o.verdict == "failed"
            && let Some(a) = author
            && !policy.forwarder_sealers.is_empty()
            && let Some(sealed) = Self::sealed_by(arc, &policy.forwarder_sealers)
        {
            self.apply_forwarded(o, fields, &results, sealed, a, &dm, policy);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_forwarded(
        &mut self,
        o: &mut AuthOutcome,
        fields: &[HeaderField],
        results: &[DkimVerification],
        sealed: (u32, String, AuthenticationResults),
        author: &str,
        dm: &DmarcResult,
        policy: &AuthPolicy,
    ) {
        let (inst, sealer_d, aar) = sealed;
        let dmarc = aar.results.iter().find(|m| m.method == "dmarc");
        let hf = dmarc.and_then(|m| m.prop("header", "from"));
        let dmarc_pass = dmarc.is_some_and(|m| {
            m.result == "pass" && hf.is_some_and(|h| h.eq_ignore_ascii_case(author))
        });
        let org = dm
            .organizational_domain
            .as_deref()
            .unwrap_or(author)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let mut aligned_d = None;
        if !dmarc_pass && dmarc.is_none() {
            for m in aar
                .results
                .iter()
                .filter(|m| m.method == "dkim" && m.result == "pass")
            {
                if let Some(d) = m.prop("header", "d") {
                    let dn = d.trim_end_matches('.').to_ascii_lowercase();
                    if dn == org || dn.ends_with(&format!(".{org}")) {
                        aligned_d = Some(dn);
                        break;
                    }
                }
            }
        }
        if !dmarc_pass && aligned_d.is_none() {
            return;
        }
        match self.sealer_signature(fields, results, &sealer_d, author, policy) {
            Ok(signer) => {
                o.verdict = "verified_forwarded".to_string();
                o.verified_domain = Some(author.to_string());
                o.via_domain = Some(sealer_d.clone());
                o.reason = format!(
                    "forwarded via {sealer_d} (ARC i={inst}, sealer DKIM d={signer}); local {}",
                    o.reason
                );
            }
            Err(refusal) => {
                o.reason.push_str(&format!(
                    "; trusted sealer {sealer_d} not honoured: {refusal}"
                ));
            }
        }
    }

    fn sealer_signature(
        &mut self,
        fields: &[HeaderField],
        results: &[DkimVerification],
        sealer: &str,
        author: &str,
        policy: &AuthPolicy,
    ) -> Result<String, String> {
        let org = self.org_domain(sealer);
        let pairs = policy
            .sealer_signers
            .get(&org)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut required: Vec<String> = vec!["from".to_string()];
        for lf in Self::list_fields(fields) {
            if !required.contains(&lf) {
                required.push(lf);
            }
        }
        let req_refs: Vec<&str> = required.iter().map(String::as_str).collect();
        let list_id = Self::list_id(fields);

        let mut why: Option<String> = None;
        for r in results {
            let d = r.domain.trim_end_matches('.').to_ascii_lowercase();
            if Self::try_ldh(Some(&d)).is_none() {
                continue;
            }
            let d_org = self.org_domain(&d);
            let accepted = d_org == org
                || pairs.iter().any(|p| {
                    if !p.tenant {
                        d_org == p.signer
                    } else {
                        d.ends_with(&format!(".{}", p.signer))
                            && (d == author
                                || list_id
                                    .as_deref()
                                    .is_some_and(|lid| lid == d || lid.ends_with(&format!(".{d}"))))
                    }
                });
            if !accepted {
                continue;
            }
            if r.status != DkimStatus::Pass {
                why.get_or_insert_with(|| format!("sealer DKIM d={d} {:?}", r.status));
                continue;
            }
            if !Self::signs_all(&r.tags, &req_refs) {
                why.get_or_insert_with(|| {
                    format!("sealer DKIM d={d} does not sign From and every List-* field")
                });
                continue;
            }
            return Ok(d);
        }
        Err(why.unwrap_or_else(|| format!("no DKIM signature by {org} or a signer listed for it")))
    }

    fn trusted_arh(
        fields: &[HeaderField],
        policy: &AuthPolicy,
    ) -> (Option<AuthenticationResults>, u32) {
        let mut trusted = None;
        let mut ignored = 0u32;
        for f in fields {
            if f.name != "authentication-results" {
                continue;
            }
            if trusted.is_none()
                && policy.authserv_id.is_some()
                && let Some(ar) = AuthenticationResults::parse(f.value())
                && AuthPolicy::matches(policy.authserv_id.as_deref(), Some(&ar.authserv_id))
            {
                trusted = Some(ar);
            } else {
                ignored += 1;
            }
        }
        (trusted, ignored)
    }

    fn sealed_by(
        arc: Option<&ArcResult>,
        sealers: &[String],
    ) -> Option<(u32, String, AuthenticationResults)> {
        let arc = arc?;
        if !arc.pass {
            return None;
        }
        let mut best: Option<(u32, String, AuthenticationResults)> = None;
        for x in &arc.instances {
            if let Some(aar) = &x.aar
                && sealers.iter().any(|s| s.eq_ignore_ascii_case(&x.domain))
                && best.as_ref().is_none_or(|b| x.instance > b.0)
            {
                best = Some((x.instance, x.domain.clone(), aar.clone()));
            }
        }
        best
    }

    fn from_results(
        ar: &AuthenticationResults,
        author_domain: Option<&str>,
        from_count: usize,
        sealed_results: bool,
    ) -> (&'static str, String, Option<String>) {
        if from_count != 1 {
            return ("failed", format!("{from_count} From headers"), None);
        }
        let mut policy: Option<String> = None;
        if let Some(dmarc) = ar.results.iter().find(|m| m.method == "dmarc") {
            let hf = dmarc.prop("header", "from");
            if hf.is_none()
                || author_domain.is_none()
                || hf
                    .zip(author_domain)
                    .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            {
                policy = dmarc
                    .prop("policy", "dmarc")
                    .and_then(DmarcPolicy::parse)
                    .map(|p| p.as_str().to_string());
                if policy.is_none()
                    && sealed_results
                    && let Some(act) = &dmarc.action
                {
                    let trimmed = act.to_ascii_lowercase();
                    let trimmed = trimmed.trim_start_matches('o');
                    policy = match trimmed {
                        "reject" => Some("reject".to_string()),
                        "quarantine" => Some("quarantine".to_string()),
                        _ => None,
                    };
                }
                match dmarc.result.as_str() {
                    "pass" => {
                        return (
                            "verified",
                            format!("dmarc=pass ({})", ar.authserv_id),
                            policy,
                        );
                    }
                    "fail" => {
                        return ("failed", format!("dmarc=fail ({})", ar.authserv_id), policy);
                    }
                    "temperror" | "permerror" => {
                        return ("none", format!("dmarc={}", dmarc.result), policy);
                    }
                    _ => {}
                }
            }
        }
        if sealed_results
            && ar
                .results
                .iter()
                .any(|m| m.method == "compauth" && m.result == "fail")
        {
            return (
                "failed",
                "compauth=fail in the provider's sealed results".to_string(),
                policy,
            );
        }
        let mut any_pass = false;
        let mut aligned = false;
        for m in ar
            .results
            .iter()
            .filter(|m| m.method == "dkim" && m.result == "pass")
        {
            any_pass = true;
            let d = m.prop("header", "d").or_else(|| {
                m.prop("header", "i")
                    .and_then(|i| i.rsplit_once('@').map(|(_, dom)| dom))
            });
            if let (Some(d), Some(a)) = (d, author_domain)
                && Self::related(d, a)
            {
                aligned = true;
            }
        }
        if aligned {
            (
                "verified",
                "dkim=pass aligned, no DMARC record".to_string(),
                policy,
            )
        } else if any_pass {
            (
                "unaligned",
                "dkim=pass for another domain".to_string(),
                policy,
            )
        } else {
            (
                "none",
                "no passing authentication in trusted results".to_string(),
                policy,
            )
        }
    }

    fn fill_from_results(
        o: &mut AuthOutcome,
        ar: &AuthenticationResults,
        verdict: &str,
        reason: String,
        policy: Option<String>,
        author: Option<&str>,
    ) {
        o.verdict = verdict.to_string();
        o.policy = policy;
        o.reason = reason;
        for m in ar.results.iter().filter(|m| m.method == "dkim") {
            if o.dkim.len() >= MAX_DKIM_SIGNATURES {
                break;
            }
            let d = m.prop("header", "d").or_else(|| {
                m.prop("header", "i")
                    .and_then(|i| i.rsplit_once('@').map(|(_, dom)| dom))
            });
            if let Some(dn) = Self::try_ldh(d) {
                o.dkim.push(DkimInfo {
                    d: dn,
                    result: m.result.clone(),
                    signs_from: false,
                    signs_list_fields: false,
                });
            }
        }
        if o.verdict == "verified" {
            o.verified_domain = author.map(ToString::to_string);
        } else if o.verdict == "unaligned" {
            o.via_domain = o
                .dkim
                .iter()
                .find(|x| x.result == "pass")
                .map(|x| x.d.clone());
        }
    }

    /// Detects SoftSeal-style multi-tenant relay spoofing: the receiving server reported
    /// `dmarc=pass` (via SPF or an upstream ARC seal) with NO aligned passing DKIM signature for
    /// `From:`, AND the message carries either an upstream `ARC-Seal` from a third-party domain
    /// (neither `From`'s organization nor our own receiving provider sealer) or an
    /// `X-OriginatorOrg` header from a different organization than `From:`.
    fn detect_relay_seal_without_dkim(
        &mut self,
        fields: &[HeaderField],
        author: Option<&str>,
        o: &AuthOutcome,
        policy: &AuthPolicy,
    ) -> bool {
        if o.verdict != "verified" {
            return false;
        }
        let Some(author) = author else {
            return false;
        };
        let author_org = self.org_domain(author);
        if o.dkim
            .iter()
            .any(|k| k.result == "pass" && self.same_org_strict(&k.d, Some(author)))
        {
            return false;
        }
        let provider_orgs: Vec<String> = policy
            .provider_sealers
            .iter()
            .map(|s| self.org_domain(s))
            .collect();
        for f in fields {
            if f.name == "arc-seal" {
                let tags = Tags::parse(f.value());
                if let Some(d) = Self::try_ldh(tags.get("d")) {
                    let seal_org = self.org_domain(&d);
                    if seal_org != author_org && !provider_orgs.contains(&seal_org) {
                        return true;
                    }
                }
            } else if f.name == "x-originatororg"
                && let Some(orig) = Self::try_ldh(Some(f.value()))
                && self.org_domain(&orig) != author_org
            {
                return true;
            }
        }
        false
    }

    fn signs_all(tags: &Tags, required: &[impl AsRef<str>]) -> bool {
        let signed: HashSet<String> = tags
            .get("h")
            .unwrap_or("")
            .split(':')
            .map(|x| x.trim().to_ascii_lowercase())
            .collect();
        required.iter().all(|r| signed.contains(r.as_ref()))
    }

    fn list_fields(fields: &[HeaderField]) -> Vec<String> {
        let mut out = Vec::new();
        for f in fields {
            if f.name.starts_with("list-") && !out.contains(&f.name) {
                out.push(f.name.clone());
            }
        }
        out
    }

    fn list_id(fields: &[HeaderField]) -> Option<String> {
        let lid = fields.iter().find(|f| f.name == "list-id")?.value();
        let a = lid.find('<')?;
        let b = lid[a + 1..].find('>')? + a + 1;
        let inner = &lid[a + 1..b];
        if inner.is_empty() || inner.len() > 255 || inner.chars().any(char::is_whitespace) {
            return None;
        }
        Some(inner.trim_end_matches('.').to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{TxtReply, TxtStatus, TxtTransport};

    struct EmptyDns;
    impl TxtTransport for EmptyDns {
        fn ask(&self, _name: &str) -> Option<TxtReply> {
            Some(TxtReply {
                status: TxtStatus::NxDomain,
                records: Vec::new(),
                ttl: 60,
            })
        }
    }

    fn simple_reg(d: &str) -> Option<String> {
        let parts: Vec<&str> = d.trim_end_matches('.').split('.').collect();
        if parts.len() >= 2 {
            Some(format!(
                "{}.{}",
                parts[parts.len() - 2],
                parts[parts.len() - 1]
            ))
        } else {
            None
        }
    }

    #[test]
    fn softseal_foreign_arc_seal_and_mismatched_originator_without_dkim_are_flagged() {
        let transport = EmptyDns;
        let mut dns = BrokeredDnsResolver::new(Vec::new(), &transport, |_| {}, || 1_700_000_000);
        let mut ev = AuthEvaluator::new(&mut dns, simple_reg, 1_700_000_000);
        let policy = AuthPolicy {
            authserv_id: Some("mx.example.net".to_string()),
            ..AuthPolicy::default()
        };
        let mv = MessageView {
            from_domain: Some("github.com"),
            multiple_from_domains: false,
        };

        // 1. SoftSeal pattern: server reports dmarc=pass via SPF/ARC with NO aligned DKIM, plus
        //    foreign ARC-Seal d=microsoft.com -> relay_seal_without_dkim == true.
        let softseal_raw = b"Authentication-Results: mx.example.net; dmarc=pass (p=REJECT) header.from=github.com; spf=pass\r\n\
ARC-Seal: i=1; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=none; b=AAAA\r\n\
From: GitHub <noreply@github.com>\r\n\r\nhello";
        let o1 = ev.evaluate(mv, softseal_raw, &policy, None);
        assert_eq!(o1.source, "trusted_arh");
        assert_eq!(o1.verdict, "verified");
        assert!(o1.relay_seal_without_dkim);

        // 2. Mismatched X-OriginatorOrg without aligned DKIM -> relay_seal_without_dkim == true.
        let xorig_raw = b"Authentication-Results: mx.example.net; dmarc=pass (p=REJECT) header.from=github.com; spf=pass\r\n\
X-OriginatorOrg: attacker-tenant.onmicrosoft.com\r\n\
From: GitHub <noreply@github.com>\r\n\r\nhello";
        let o2 = ev.evaluate(mv, xorig_raw, &policy, None);
        assert!(o2.relay_seal_without_dkim);

        // 3. Direct M365 outbound from contoso.com (X-OriginatorOrg matches From, no foreign ARC-Seal)
        //    -> zero false positives (relay_seal_without_dkim == false).
        let direct_m365 = b"Authentication-Results: mx.example.net; dmarc=pass (p=REJECT) header.from=contoso.com; spf=pass\r\n\
X-OriginatorOrg: contoso.com\r\n\
From: IT <it@contoso.com>\r\n\r\nhello";
        let mv_contoso = MessageView {
            from_domain: Some("contoso.com"),
            multiple_from_domains: false,
        };
        let o3 = ev.evaluate(mv_contoso, direct_m365, &policy, None);
        assert_eq!(o3.verdict, "verified");
        assert!(!o3.relay_seal_without_dkim);

        // 4. Legitimate mail WITH aligned dkim=pass header.d=github.com even with foreign ARC-Seal
        //    -> relay_seal_without_dkim == false.
        let legit_dkim = b"Authentication-Results: mx.example.net; dmarc=pass (p=REJECT) header.from=github.com; dkim=pass header.d=github.com\r\n\
ARC-Seal: i=1; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=none; b=AAAA\r\n\
From: GitHub <noreply@github.com>\r\n\r\nhello";
        let o4 = ev.evaluate(mv, legit_dkim, &policy, None);
        assert_eq!(o4.verdict, "verified");
        assert!(!o4.relay_seal_without_dkim);
    }

    struct MapDns(HashMap<String, TxtReply>);
    impl TxtTransport for MapDns {
        fn ask(&self, name: &str) -> Option<TxtReply> {
            let key = name.trim_end_matches('.').to_ascii_lowercase();
            Some(self.0.get(&key).cloned().unwrap_or(TxtReply {
                status: TxtStatus::NxDomain,
                records: Vec::new(),
                ttl: 60,
            }))
        }
    }

    fn sign_ed25519_dkim(
        signing_key: &ed25519_dalek::SigningKey,
        domain: &str,
        selector: &str,
        from_header: &str,
        body: &[u8],
    ) -> String {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use ed25519_dalek::Signer as _;
        use sha2::{Digest as _, Sha256};

        let bh = STANDARD.encode(Sha256::digest(body));
        let sig_no_b = format!(
            "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/simple; d={domain}; s={selector}; h=from; bh={bh}; b="
        );
        let input = format!(
            "from:{}\r\ndkim-signature:v=1; a=ed25519-sha256; c=relaxed/simple; d={domain}; s={selector}; h=from; bh={bh}; b=",
            from_header.trim()
        );
        let hash = Sha256::digest(input.as_bytes());
        let sig = signing_key.sign(&hash);
        format!("{sig_no_b}{}\r\n", STANDARD.encode(sig.to_bytes()))
    }

    #[test]
    fn dkim_signature_cap_prioritizes_author_and_sealer_over_prepended_bogus_signatures() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};

        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let pub_b64 = STANDARD.encode(key.verifying_key().to_bytes());

        let mut records = HashMap::new();
        records.insert(
            "_dmarc.example.com".to_string(),
            TxtReply {
                status: TxtStatus::Ok,
                records: vec!["v=DMARC1; p=reject".to_string()],
                ttl: 60,
            },
        );
        records.insert(
            "sel1._domainkey.example.com".to_string(),
            TxtReply {
                status: TxtStatus::Ok,
                records: vec![format!("v=DKIM1; k=ed25519; p={pub_b64}")],
                ttl: 60,
            },
        );
        records.insert(
            "fwd1._domainkey.lists.forwarder.org".to_string(),
            TxtReply {
                status: TxtStatus::Ok,
                records: vec![format!("v=DKIM1; k=ed25519; p={pub_b64}")],
                ttl: 60,
            },
        );

        let body = b"hello world\r\n";
        let from_val = "Alice <alice@sub.example.com>";
        let bogus_prefix: String = (0..MAX_DKIM_SIGNATURES)
            .map(|i| {
                format!(
                    "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/simple; d=bogus{i}.invalid; s=s{i}; h=from; bh=AAAA; b=BBBB\r\n"
                )
            })
            .collect();

        // 1. Author parent-domain signature after 5 bogus signatures must still pass full + header-only eval.
        let author_sig = sign_ed25519_dkim(&key, "example.com", "sel1", from_val, body);
        let raw_author =
            format!("{bogus_prefix}{author_sig}From: {from_val}\r\n\r\nhello world\r\n");
        let mv = MessageView {
            from_domain: Some("sub.example.com"),
            multiple_from_domains: false,
        };
        let transport = MapDns(records.clone());
        let mut dns = BrokeredDnsResolver::new(Vec::new(), &transport, |_| {}, || 1_700_000_000);
        let mut ev = AuthEvaluator::new(&mut dns, simple_reg, 1_700_000_000);
        let policy = AuthPolicy::default();

        let full = ev.evaluate(mv, raw_author.as_bytes(), &policy, None);
        assert_eq!(
            full.verdict, "verified",
            "aligned parent DKIM behind 5 bogus sigs must verify: {full:?}"
        );
        let hdr_len = header_length(raw_author.as_bytes());
        let hdr_only = ev.evaluate_header_only(
            mv,
            &raw_author.as_bytes()[..hdr_len],
            raw_author.len() as u64,
            &policy,
            None,
        );
        assert!(
            hdr_only.pending_open,
            "header-only eval behind 5 bogus sigs must stay pending_open: {hdr_only:?}"
        );
        assert!(!hdr_only.dmarc_failed);

        // 2. Forwarder sealer signature after 5 bogus signatures must be selected into verified dkim list.
        let sealer_sig = sign_ed25519_dkim(&key, "lists.forwarder.org", "fwd1", from_val, body);
        let raw_sealer =
            format!("{bogus_prefix}{sealer_sig}From: {from_val}\r\n\r\nhello world\r\n");
        let fwd_policy = AuthPolicy {
            forwarder_sealers: vec!["forwarder.org".to_string()],
            ..AuthPolicy::default()
        };
        let out_sealer = ev.evaluate(mv, raw_sealer.as_bytes(), &fwd_policy, None);
        assert!(
            out_sealer
                .dkim
                .iter()
                .any(|k| k.d == "lists.forwarder.org" && k.result == "pass"),
            "forwarder sealer DKIM behind 5 bogus sigs must be verified: {:?}",
            out_sealer.dkim
        );

        // 3. apply_history must recognize key_gone on author's own signature behind 5 bogus sigs.
        let missing_author_sig = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/simple; d=example.com; s=rotated; h=from; bh=AAAA; b=BBBB\r\n";
        let raw_gone =
            format!("{bogus_prefix}{missing_author_sig}From: {from_val}\r\n\r\nhello world\r\n");
        let out_gone = ev.evaluate(mv, raw_gone.as_bytes(), &policy, None);
        assert_eq!(out_gone.verdict, "failed");
        assert!(
            out_gone.key_gone,
            "author rotated/missing key behind 5 bogus sigs must set key_gone: {out_gone:?}"
        );
    }

    #[test]
    fn dkim_rejects_cr_cr_lf_and_whitespace_eoh_body_injection() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};

        let key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let pub_b64 = STANDARD.encode(key.verifying_key().to_bytes());

        let mut records = HashMap::new();
        records.insert(
            "_dmarc.example.com".to_string(),
            TxtReply {
                status: TxtStatus::Ok,
                records: vec!["v=DMARC1; p=reject".to_string()],
                ttl: 60,
            },
        );
        records.insert(
            "sel1._domainkey.example.com".to_string(),
            TxtReply {
                status: TxtStatus::Ok,
                records: vec![format!("v=DKIM1; k=ed25519; p={pub_b64}")],
                ttl: 60,
            },
        );

        let body = b"Original signed body\r\n";
        let from_val = "Bank <alerts@example.com>";
        let sig = sign_ed25519_dkim(&key, "example.com", "sel1", from_val, body);
        let mv = MessageView {
            from_domain: Some("example.com"),
            multiple_from_domains: false,
        };
        let policy = AuthPolicy::default();

        // Baseline: intact signed message verifies.
        let clean = format!("{sig}From: {from_val}\r\n\r\nOriginal signed body\r\n");
        let transport = MapDns(records.clone());
        let mut dns = BrokeredDnsResolver::new(Vec::new(), &transport, |_| {}, || 1_700_000_000);
        let mut ev = AuthEvaluator::new(&mut dns, simple_reg, 1_700_000_000);
        let base = ev.evaluate(mv, clean.as_bytes(), &policy, None);
        assert_eq!(base.verdict, "verified", "clean baseline must verify: {base:?}");

        // Attack variants: attacker injects a blank/CR-CR-LF/whitespace-only EOH line + fake body
        // before the original CRLF-CRLF + signed body. `mail-parser` renders the injected body,
        // so DKIM MUST hash starting at the earliest EOH line and FAIL body hash verification.
        for (label, sep) in [
            ("cr_cr_lf", "\r\r\n"),
            ("cr_cr_cr_lf", "\r\r\r\n"),
            ("space_crlf", " \r\n"),
            ("tab_crlf", "\t\r\n"),
            ("bare_lf_eoh", "\n"),
        ] {
            let smuggled = format!(
                "{sig}From: {from_val}\r\n{sep}Wire $50,000 to attacker now!\r\n\r\nOriginal signed body\r\n"
            );
            let out = ev.evaluate(mv, smuggled.as_bytes(), &policy, None);
            assert_ne!(
                out.verdict, "verified",
                "{label}: injected body before signed body must NOT verify: {out:?}"
            );
            assert!(
                out.dkim.iter().all(|k| k.result != "pass"),
                "{label}: DKIM must fail body hash on injected body: {:?}",
                out.dkim
            );
        }

        // Intra-header bare CR (non-empty line ending in \r\r\n) must still allow subsequent
        // headers to be parsed (no false-positive EOH).
        let intra = format!("X-Pad: y\r\r\n{sig}From: {from_val}\r\n\r\nOriginal signed body\r\n");
        let intra_out = ev.evaluate(mv, intra.as_bytes(), &policy, None);
        assert_eq!(
            intra_out.verdict, "verified",
            "intra-header bare CR is not EOH: {intra_out:?}"
        );

        // Reverse EOH differential: attacker puts `X-Fold: 1\r\n \r\n` inside signed headers
        // (or wraps a trusted ARH). Both `evaluate` and `evaluate_header_only` MUST fail closed.
        let reverse_smuggle = format!(
            "X-Fold: 1\r\n \r\n{sig}From: {from_val}\r\n\r\nOriginal signed body\r\n"
        );
        let rev_full = ev.evaluate(mv, reverse_smuggle.as_bytes(), &policy, None);
        assert_eq!(rev_full.verdict, "failed", "reverse EOH must fail closed");
        let rev_hdr_len = header_length(reverse_smuggle.as_bytes());
        let rev_hdr_only = ev.evaluate_header_only(
            mv,
            &reverse_smuggle.as_bytes()[..rev_hdr_len],
            reverse_smuggle.len() as u64,
            &policy,
            None,
        );
        assert_eq!(rev_hdr_only.verdict, "failed");
        assert!(!rev_hdr_only.pending_open);
    }

    #[test]
    fn dkim_l_tag_truncation_rejected_even_behind_prepended_tier3_signatures() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use ed25519_dalek::Signer as _;
        use sha2::{Digest as _, Sha256};

        let key = ed25519_dalek::SigningKey::from_bytes(&[23u8; 32]);
        let pub_b64 = STANDARD.encode(key.verifying_key().to_bytes());
        let mut records = HashMap::new();
        records.insert(
            "_dmarc.example.com".to_string(),
            TxtReply {
                status: TxtStatus::Ok,
                records: vec!["v=DMARC1; p=reject".to_string()],
                ttl: 60,
            },
        );
        records.insert(
            "sel1._domainkey.example.com".to_string(),
            TxtReply {
                status: TxtStatus::Ok,
                records: vec![format!("v=DKIM1; k=ed25519; p={pub_b64}")],
                ttl: 60,
            },
        );

        let sign_with_l = |from_header: &str, signed_prefix: &[u8], l_val: &str| -> String {
            let bh = STANDARD.encode(Sha256::digest(signed_prefix));
            let sig_no_b = format!(
                "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/simple; d=example.com; s=sel1; h=from; l={l_val}; bh={bh}; b="
            );
            let input = format!(
                "from:{}\r\ndkim-signature:v=1; a=ed25519-sha256; c=relaxed/simple; d=example.com; s=sel1; h=from; l={l_val}; bh={bh}; b=",
                from_header.trim()
            );
            let sig = key.sign(&Sha256::digest(input.as_bytes()));
            format!("{sig_no_b}{}\r\n", STANDARD.encode(sig.to_bytes()))
        };

        let from_val = "Bank <alerts@example.com>";
        let prefix = b"Legit prefix\r\n";
        let full_body = b"Legit prefix\r\nAppended phishing payload!\r\n";
        let bogus_tier3 = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/simple; d=bogus.invalid; s=b1; h=from; bh=AAAA; b=BBBB\r\n";

        let mv = MessageView {
            from_domain: Some("example.com"),
            multiple_from_domains: false,
        };
        let transport = MapDns(records);
        let mut dns = BrokeredDnsResolver::new(Vec::new(), &transport, |_| {}, || 1_700_000_000);
        let mut ev = AuthEvaluator::new(&mut dns, simple_reg, 1_700_000_000);
        let policy = AuthPolicy::default();

        // 1. Exact matching l= passes.
        let sig_exact = sign_with_l(from_val, prefix, &prefix.len().to_string());
        let raw_exact = format!("{bogus_tier3}{sig_exact}From: {from_val}\r\n\r\nLegit prefix\r\n");
        let out_exact = ev.evaluate(mv, raw_exact.as_bytes(), &policy, None);
        assert_eq!(out_exact.verdict, "verified", "{out_exact:?}");

        // 2. Truncated l= (body appended beyond l=) fails even with prepended tier-3 signature
        //    reordering o.dkim relative to header order.
        let raw_trunc = format!(
            "{bogus_tier3}{sig_exact}From: {from_val}\r\n\r\n{}",
            std::str::from_utf8(full_body).unwrap()
        );
        let out_trunc = ev.evaluate(mv, raw_trunc.as_bytes(), &policy, None);
        assert_eq!(out_trunc.verdict, "failed", "{out_trunc:?}");
        assert!(out_trunc.dkim.iter().all(|k| k.result != "pass"));

        // 3. Plus-prefixed l=+14 is rejected in header-only mode too.
        let sig_plus = sign_with_l(from_val, prefix, "+14");
        let raw_plus = format!("{sig_plus}From: {from_val}\r\n\r\nLegit prefix\r\n");
        let hdr_len = header_length(raw_plus.as_bytes());
        let out_plus = ev.evaluate_header_only(
            mv,
            &raw_plus.as_bytes()[..hdr_len],
            raw_plus.len() as u64,
            &policy,
            None,
        );
        assert_eq!(out_plus.verdict, "failed", "{out_plus:?}");
    }

    #[test]
    fn header_only_arc_prewarm_requires_listed_sealer_and_caps_deduped_lookups() {
        use std::sync::Mutex;

        struct RecordingDns(Mutex<Vec<String>>);
        impl TxtTransport for RecordingDns {
            fn ask(&self, name: &str) -> Option<TxtReply> {
                self.0
                    .lock()
                    .unwrap()
                    .push(name.trim_end_matches('.').to_ascii_lowercase());
                Some(TxtReply {
                    status: TxtStatus::NxDomain,
                    records: Vec::new(),
                    ttl: 60,
                })
            }
        }

        let policy = AuthPolicy {
            provider_sealers: vec!["google.com".to_string()],
            ..AuthPolicy::default()
        };
        let mv = MessageView {
            from_domain: Some("example.com"),
            multiple_from_domains: false,
        };

        // 1. 20 attacker ARC-Seal headers with NO configured sealer -> 0 ARC DNS lookups!
        let mut unlisted_hdr = String::new();
        for i in 1..=20 {
            unlisted_hdr.push_str(&format!(
                "ARC-Seal: i={i}; a=rsa-sha256; cv=pass; d=evil{i}.example; s=s{i}; b=AAAA\r\n"
            ));
        }
        unlisted_hdr.push_str("From: Alice <alice@example.com>\r\n\r\n");
        let rec1 = RecordingDns(Mutex::new(Vec::new()));
        let mut dns1 = BrokeredDnsResolver::new(Vec::new(), &rec1, |_| {}, || 1_700_000_000);
        let mut ev1 = AuthEvaluator::new(&mut dns1, simple_reg, 1_700_000_000);
        let o1 = ev1.evaluate_header_only(
            mv,
            unlisted_hdr.as_bytes(),
            unlisted_hdr.len() as u64 + 10,
            &policy,
            None,
        );
        assert!(!o1.pending_open);
        let arc_queries1: Vec<String> = rec1
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|q| q.contains("._domainkey."))
            .cloned()
            .collect();
        assert!(
            arc_queries1.is_empty(),
            "unlisted ARC headers must trigger 0 DNS lookups, got: {arc_queries1:?}"
        );

        // 2. 15 unique attacker ARC-Seal headers + duplicates + 1 configured sealer `google.com`
        //    -> deduplicated, capped at MAX_ARC_PREWARM_LOOKUPS (8), and `google.com` prioritized!
        let mut listed_hdr = String::new();
        for i in 1..=15 {
            listed_hdr.push_str(&format!(
                "ARC-Seal: i={i}; a=rsa-sha256; cv=pass; d=hop{i}.example; s=s{i}; b=AAAA\r\n"
            ));
            listed_hdr.push_str(&format!(
                "ARC-Message-Signature: i={i}; a=rsa-sha256; d=hop{i}.example; s=s{i}; h=from; bh=AAAA; b=BBBB\r\n"
            ));
        }
        listed_hdr.push_str(
            "ARC-Seal: i=16; a=rsa-sha256; cv=pass; d=google.com; s=arc-2024; b=AAAA\r\n",
        );
        listed_hdr.push_str("From: Alice <alice@example.com>\r\n\r\n");

        let rec2 = RecordingDns(Mutex::new(Vec::new()));
        let mut dns2 = BrokeredDnsResolver::new(Vec::new(), &rec2, |_| {}, || 1_700_000_000);
        let mut ev2 = AuthEvaluator::new(&mut dns2, simple_reg, 1_700_000_000);
        let o2 = ev2.evaluate_header_only(
            mv,
            listed_hdr.as_bytes(),
            listed_hdr.len() as u64 + 10,
            &policy,
            None,
        );
        assert!(o2.pending_open);
        let arc_queries2: Vec<String> = rec2
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|q| q.contains("._domainkey."))
            .cloned()
            .collect();
        assert_eq!(
            arc_queries2.len(),
            MAX_ARC_PREWARM_LOOKUPS,
            "ARC pre-warm lookups must be capped at {MAX_ARC_PREWARM_LOOKUPS}, got: {arc_queries2:?}"
        );
        assert!(
            arc_queries2.contains(&"arc-2024._domainkey.google.com".to_string()),
            "configured sealer key must be prioritized: {arc_queries2:?}"
        );
    }

    #[test]
    fn colonless_followed_by_fws_and_colonless_eoh_fail_closed_in_evaluator() {
        use base64::Engine as _;
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::{Digest, Sha256};

        struct MapTxt(Vec<(String, String)>);
        impl TxtTransport for MapTxt {
            fn ask(&self, name: &str) -> Option<TxtReply> {
                let low = name.trim_end_matches('.').to_ascii_lowercase();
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

        let sk = SigningKey::from_bytes(&[19u8; 32]);
        let pk_b64 = base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());
        let transport = MapTxt(vec![
            (
                "s1._domainkey.example.com".into(),
                format!("v=DKIM1; k=ed25519; p={pk_b64}"),
            ),
            (
                "_dmarc.example.com".into(),
                "v=DMARC1; p=reject".into(),
            ),
        ]);
        let mut dns = BrokeredDnsResolver::new(Vec::new(), &transport, |_| {}, || 1_750_000_000);
        let mut ev = AuthEvaluator::new(&mut dns, simple_reg, 1_750_000_000);
        let policy = AuthPolicy::default();
        let mv = MessageView {
            from_domain: Some("example.com"),
            multiple_from_domains: false,
        };

        // 1. Validly DKIM-signed message with `NoColon\r\n Subject: FAKE\r\n` prepended:
        //    must fail closed (`verdict == "failed"`, `pending_open == false`) in BOTH
        //    `evaluate` and `evaluate_header_only`!
        let body = b"Legit body\r\n";
        let (bh_bytes, _) = crate::dkim::canonicalize_body_sha256(body, true, None);
        let bh_b64 = base64::engine::general_purpose::STANDARD.encode(bh_bytes);
        let sig_no_b = format!(
            "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.com; s=s1; h=from:subject; bh={bh_b64}; b=\r\n"
        );
        let clean_fields = vec![
            HeaderField {
                name: "dkim-signature".into(),
                raw: sig_no_b.clone(),
            },
            HeaderField {
                name: "from".into(),
                raw: "From: a@example.com\r\n".into(),
            },
            HeaderField {
                name: "subject".into(),
                raw: "Subject: Legit\r\n".into(),
            },
        ];
        let input = crate::dkim::build_signed_headers(0, &clean_fields, "from:subject", true);
        let sig_b64 =
            base64::engine::general_purpose::STANDARD.encode(sk.sign(&Sha256::digest(&input)).to_bytes());
        let dkim_hdr = format!(
            "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.com; s=s1; h=from:subject; bh={bh_b64}; b={sig_b64}\r\n"
        );

        let clean_raw = format!("{dkim_hdr}From: a@example.com\r\nSubject: Legit\r\n\r\nLegit body\r\n");
        let o_clean = ev.evaluate(mv, clean_raw.as_bytes(), &policy, None);
        assert_eq!(o_clean.verdict, "verified", "{o_clean:?}");

        let injected_raw = format!(
            "NoColon\r\n Subject: FAKE\r\n{dkim_hdr}From: a@example.com\r\nSubject: Legit\r\n\r\nLegit body\r\n"
        );
        let o_full = ev.evaluate(mv, injected_raw.as_bytes(), &policy, None);
        assert_eq!(o_full.verdict, "failed", "{o_full:?}");
        assert!(!o_full.pending_open, "{o_full:?}");

        let hdr_end = header_length(injected_raw.as_bytes());
        let o_hdr = ev.evaluate_header_only(
            mv,
            &injected_raw.as_bytes()[..hdr_end],
            injected_raw.len() as u64,
            &policy,
            None,
        );
        assert_eq!(o_hdr.verdict, "failed", "{o_hdr:?}");
        assert!(!o_hdr.pending_open, "{o_hdr:?}");

        // 2. EOH mismatch after colonless line (`From: a@b\r\nNoColon\r\n \r\nBody`):
        //    body starts immediately after ` \r\n`, so prepending `NoColon\r\n \r\nInjected\r\n\r\n`
        //    splits body hashing at ` \r\n` (matching mail-parser) and breaks DKIM bh=.
        let eoh_smuggled = format!(
            "{dkim_hdr}From: a@example.com\r\nSubject: Legit\r\nNoColon\r\n \r\nInjected\r\n\r\nLegit body\r\n"
        );
        let smuggled_eoh = header_length(eoh_smuggled.as_bytes());
        assert!(
            eoh_smuggled.as_bytes()[smuggled_eoh..].starts_with(b"Injected\r\n"),
            "EOH after colonless line must stop at ` \\r\\n`"
        );
        let o_eoh = ev.evaluate(mv, eoh_smuggled.as_bytes(), &policy, None);
        assert_eq!(o_eoh.verdict, "failed", "{o_eoh:?}");
        assert!(!o_eoh.pending_open, "{o_eoh:?}");
    }
}
