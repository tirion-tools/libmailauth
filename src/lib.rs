//! Pure-Rust client-side email authentication library (DKIM, ARC, DMARC, header-only DKIM,
//! delivery-time expiry, provider verdict binding).
//!
//! Zero network I/O, zero async runtime, `#![forbid(unsafe_code)]`. All DNS TXT lookups go through
//! the caller-supplied [`TxtTransport`] trait (bounded, cached, and key-validated by
//! [`BrokeredDnsResolver`]).

#![forbid(unsafe_code)]

pub mod ar;
pub mod arc;
pub mod dkim;
pub mod dmarc;
pub mod dns;
pub mod evaluator;
pub mod policy;
pub mod tags;
pub mod verdicts;

pub use ar::{AuthenticationMethodResult, AuthenticationProperty, AuthenticationResults};
pub use dkim::{DkimStatus, DkimVerification, HeaderField};
pub use dmarc::{DmarcAlignment, DmarcPolicy, DmarcResult, DmarcStatus};
pub use dns::{
    BrokeredDnsResolver, DnsQueryStatus, DnsTxtResponse, KeyRecordState, TxtCacheRow, TxtReply,
    TxtStatus, TxtTransport,
};
pub use evaluator::{AuthEvaluator, AuthOutcome, DkimInfo, MessageView};
pub use policy::{AuthPolicy, SealerSigners, SignerEntry};
pub use tags::Tags;
pub use verdicts::{
    BoundVerdictField, BoundVerdicts, IgnoredCounts, ProviderVerdicts, VerdictAnchor,
    VerdictConfig, VerdictForm, VerdictStatus,
};
