//! Account trust policy and shipped sealer-signer list (`data/sealer-signers.json`).

use std::collections::HashMap;
use std::sync::OnceLock;

use serde::Deserialize;

use crate::verdicts::VerdictConfig;

/// A sealer-signer pairing: `tenant == false` (`exact`: organizational domain equals `signer`) or
/// `tenant == true` (host under `signer` matching `From` or `List-Id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerEntry {
    pub signer: String,
    pub tenant: bool,
}

/// Trust inputs of one account for [`crate::AuthEvaluator`].
#[derive(Debug, Clone, Default)]
pub struct AuthPolicy {
    pub authserv_id: Option<String>,
    pub provider_sealers: Vec<String>,
    pub forwarder_sealers: Vec<String>,
    pub sealer_signers: HashMap<String, Vec<SignerEntry>>,
    pub verdicts: Option<VerdictConfig>,
}

impl AuthPolicy {
    /// Matches an authserv-id or host against an exact name or a `*.suffix` pattern.
    #[must_use]
    pub fn matches(pattern: Option<&str>, value: Option<&str>) -> bool {
        let (Some(pat), Some(val)) = (pattern, value) else {
            return false;
        };
        if pat.is_empty() || val.is_empty() {
            return false;
        }
        let val_norm = val.to_ascii_lowercase();
        let val_norm = val_norm.trim_end_matches('.');
        let pat_norm = pat.to_ascii_lowercase();
        if let Some(suffix) = pat_norm.strip_prefix('*') {
            // suffix starts with '.'
            val_norm.len() > suffix.len() && val_norm.ends_with(suffix)
        } else {
            val_norm == pat_norm
        }
    }
}

/// Shipped ARC sealer to DKIM signer pairings.
pub struct SealerSigners;

#[derive(Deserialize)]
struct ShippedDoc {
    sealers: HashMap<String, Vec<ShippedEntry>>,
}

#[derive(Deserialize)]
struct ShippedEntry {
    signer: String,
    kind: String,
}

impl SealerSigners {
    const SHIPPED_JSON: &'static str = include_str!("../data/sealer-signers.json");

    /// The shipped sealer-signer list, parsed once and shared.
    #[must_use]
    pub fn shipped() -> &'static HashMap<String, Vec<SignerEntry>> {
        static CACHE: OnceLock<HashMap<String, Vec<SignerEntry>>> = OnceLock::new();
        CACHE.get_or_init(|| {
            Self::load(Self::SHIPPED_JSON).expect("embedded sealer-signers.json must be valid")
        })
    }

    /// Parses a JSON document in the shipped format.
    pub fn load(json: &str) -> Result<HashMap<String, Vec<SignerEntry>>, serde_json::Error> {
        let doc: ShippedDoc = serde_json::from_str(json)?;
        let mut out = HashMap::with_capacity(doc.sealers.len());
        for (sealer, entries) in doc.sealers {
            let list = entries
                .into_iter()
                .map(|e| SignerEntry {
                    signer: e.signer.to_ascii_lowercase(),
                    tenant: e.kind == "tenant",
                })
                .collect();
            out.insert(sealer.to_ascii_lowercase(), list);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_and_wildcard() {
        assert!(AuthPolicy::matches(
            Some("mx.example.com"),
            Some("MX.EXAMPLE.COM.")
        ));
        assert!(!AuthPolicy::matches(
            Some("mx.example.com"),
            Some("a.mx.example.com")
        ));
        assert!(AuthPolicy::matches(
            Some("*.example.com"),
            Some("mx.example.com")
        ));
        assert!(!AuthPolicy::matches(
            Some("*.example.com"),
            Some("example.com")
        ));
    }

    #[test]
    fn loads_shipped_sealer_signers() {
        let m = SealerSigners::shipped();
        let ms = m.get("microsoft.com").expect("microsoft.com present");
        assert_eq!(ms.len(), 1);
        assert_eq!(ms[0].signer, "onmicrosoft.com");
        assert!(ms[0].tenant);
    }
}
