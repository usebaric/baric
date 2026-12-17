//! Pure Sans-I/O return-route hop classification (`route.cn_return_hops.v1`).
//!
//! ## Architectural Boundary
//! - **Owns**: Classifying TTL-ordered return-route hop observations collected via
//!   unprivileged `IP_RECVERR` or traceroute adapters into carrier backbone tiers,
//!   returning `Field::InsufficientEvidence` whenever hops are missing or border routers
//!   filter ICMP Time Exceeded.
//! - **Does not own**: Raw sockets, `setsockopt`, `recvmsg(MSG_ERRQUEUE)`, or BGP feeds.

use serde::{Deserialize, Serialize};

use crate::evidence::{Field, ReasonCode};

/// Mainland China carrier family for return-route backbone classification.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CnCarrier {
    ChinaTelecom,
    ChinaUnicom,
    ChinaMobile,
}

impl CnCarrier {
    /// Two-letter carrier code (`"CT"`, `"CU"`, `"CM"`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ChinaTelecom => "CT",
            Self::ChinaUnicom => "CU",
            Self::ChinaMobile => "CM",
        }
    }
}

/// Identified carrier international/domestic backbone tier.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CnRouteTier {
    /// China Telecom AS4809 pure `59.43.x.x` premium backbone.
    Cn2Gia,
    /// China Telecom mixed `202.97.x.x` + `59.43.x.x`.
    Cn2Gt,
    /// China Telecom AS4134 `202.97.x.x` standard ChinaNet 163.
    Ct163,
    /// China Telecom Global AS23764 international transit.
    CtgNet,
    /// China Unicom AS9929 (`218.105.x.x` / `210.51.x.x`) CUII premium.
    Cu9929,
    /// China Unicom AS4837 (`219.158.x.x`) China169 standard.
    Cu4837,
    /// China Unicom Global AS10099 international transit.
    Cug10099,
    /// China Mobile AS58807 CMIN2 premium international backbone.
    CmCmin2,
    /// China Mobile International AS58453 (`223.120.x.x` / `223.118.x.x` / `223.119.x.x`).
    CmCmi,
    /// China Mobile domestic AS9808 (`221.183.x.x` / `221.176.x.x`) CMNET.
    CmCmnet,
}

/// Single TTL hop observation supplied by an external route collector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteHopSample {
    pub ttl: u8,
    pub hop_ip: Option<String>,
    pub rtt_us: Option<u64>,
    #[serde(default)]
    pub asn: Option<u32>,
}

/// Redaction-safe return-route backbone observation (never persists the caller's source IP).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnBackboneFact {
    pub tier: CnRouteTier,
    pub matched_signature: String,
    pub border_ttl: u8,
    pub border_rtt_us: Option<u64>,
}

fn parse_ipv4_octets(ip: &str) -> Option<[u8; 4]> {
    let mut iter = ip.trim().split('.');
    let a = iter.next()?.parse::<u8>().ok()?;
    let b = iter.next()?.parse::<u8>().ok()?;
    let c = iter.next()?.parse::<u8>().ok()?;
    let d = iter.next()?.parse::<u8>().ok()?;
    if iter.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

/// Classify return-route TTL hops into a [`CnBackboneFact`], returning
/// [`Field::InsufficientEvidence`] whenever hops are empty or filtered hops make pure-path
/// attribution ambiguous.
#[must_use]
pub fn classify_cn_return_route_hops(
    carrier: CnCarrier,
    hops: &[RouteHopSample],
) -> Field<CnBackboneFact> {
    if hops.is_empty() {
        return Field::insufficient_evidence(ReasonCode::NoReturnRouteHopsCollected);
    }

    let mut has_unidentified_hop = false;
    let mut saw_59_43: Option<(u8, Option<u64>)> = None;
    let mut saw_202_97: Option<(u8, Option<u64>)> = None;
    let mut saw_ctg_23764: Option<(u8, Option<u64>)> = None;

    let mut saw_9929: Option<(u8, Option<u64>)> = None;
    let mut saw_4837: Option<(u8, Option<u64>)> = None;
    let mut saw_10099: Option<(u8, Option<u64>)> = None;

    let mut saw_58807: Option<(u8, Option<u64>)> = None;
    let mut saw_58453: Option<(u8, Option<u64>)> = None;
    let mut saw_9808: Option<(u8, Option<u64>)> = None;

    for hop in hops {
        let octets = hop.hop_ip.as_deref().and_then(parse_ipv4_octets);
        let asn = hop.asn;
        if octets.is_none() && asn.is_none() {
            has_unidentified_hop = true;
        }

        if asn == Some(4809) || matches!(octets, Some([59, 43, _, _])) {
            saw_59_43.get_or_insert((hop.ttl, hop.rtt_us));
        }
        if asn == Some(4134) || matches!(octets, Some([202, 97, _, _])) {
            saw_202_97.get_or_insert((hop.ttl, hop.rtt_us));
        }
        if asn == Some(23764) {
            saw_ctg_23764.get_or_insert((hop.ttl, hop.rtt_us));
        }

        if asn == Some(9929) || matches!(octets, Some([218, 105, _, _] | [210, 51, _, _])) {
            saw_9929.get_or_insert((hop.ttl, hop.rtt_us));
        }
        if asn == Some(4837) || matches!(octets, Some([219, 158, _, _])) {
            saw_4837.get_or_insert((hop.ttl, hop.rtt_us));
        }
        if asn == Some(10099) {
            saw_10099.get_or_insert((hop.ttl, hop.rtt_us));
        }

        if asn == Some(58807) {
            saw_58807.get_or_insert((hop.ttl, hop.rtt_us));
        }
        if asn == Some(58453)
            || matches!(
                octets,
                Some([223, 120, _, _] | [223, 118, _, _] | [223, 119, _, _])
            )
        {
            saw_58453.get_or_insert((hop.ttl, hop.rtt_us));
        }
        if asn == Some(9808) || matches!(octets, Some([221, 183, _, _] | [221, 176, _, _])) {
            saw_9808.get_or_insert((hop.ttl, hop.rtt_us));
        }
    }

    match carrier {
        CnCarrier::ChinaTelecom => {
            if let (Some((ttl_cn2, rtt_cn2)), Some(_)) = (saw_59_43, saw_202_97) {
                return Field::observed(CnBackboneFact {
                    tier: CnRouteTier::Cn2Gt,
                    matched_signature: format!("mixed 202.97.x.x + 59.43.x.x at TTL {ttl_cn2}"),
                    border_ttl: ttl_cn2,
                    border_rtt_us: rtt_cn2,
                });
            }
            if let Some((ttl, rtt)) = saw_59_43 {
                if has_unidentified_hop {
                    return Field::insufficient_evidence(
                        ReasonCode::As4809ObservedWithFilteredHopsGiaVsGtAmbiguous,
                    );
                }
                return Field::observed(CnBackboneFact {
                    tier: CnRouteTier::Cn2Gia,
                    matched_signature: format!("AS4809 (59.43.x.x) pure path at TTL {ttl}"),
                    border_ttl: ttl,
                    border_rtt_us: rtt,
                });
            }
            if let Some((ttl, rtt)) = saw_ctg_23764 {
                return Field::observed(CnBackboneFact {
                    tier: CnRouteTier::CtgNet,
                    matched_signature: format!("AS23764 (CTGNet) at TTL {ttl}"),
                    border_ttl: ttl,
                    border_rtt_us: rtt,
                });
            }
            if let Some((ttl, rtt)) = saw_202_97 {
                return Field::observed(CnBackboneFact {
                    tier: CnRouteTier::Ct163,
                    matched_signature: format!("AS4134 (202.97.x.x) at TTL {ttl}"),
                    border_ttl: ttl,
                    border_rtt_us: rtt,
                });
            }
        }
        CnCarrier::ChinaUnicom => {
            if let Some((ttl, rtt)) = saw_9929 {
                return Field::observed(CnBackboneFact {
                    tier: CnRouteTier::Cu9929,
                    matched_signature: format!("AS9929 (218.105.x.x/210.51.x.x) at TTL {ttl}"),
                    border_ttl: ttl,
                    border_rtt_us: rtt,
                });
            }
            if let Some((ttl, rtt)) = saw_4837 {
                return Field::observed(CnBackboneFact {
                    tier: CnRouteTier::Cu4837,
                    matched_signature: format!("AS4837 (219.158.x.x) at TTL {ttl}"),
                    border_ttl: ttl,
                    border_rtt_us: rtt,
                });
            }
            if let Some((ttl, rtt)) = saw_10099 {
                return Field::observed(CnBackboneFact {
                    tier: CnRouteTier::Cug10099,
                    matched_signature: format!("AS10099 (CUG) at TTL {ttl}"),
                    border_ttl: ttl,
                    border_rtt_us: rtt,
                });
            }
        }
        CnCarrier::ChinaMobile => {
            if let Some((ttl, rtt)) = saw_58807 {
                return Field::observed(CnBackboneFact {
                    tier: CnRouteTier::CmCmin2,
                    matched_signature: format!("AS58807 (CMIN2) at TTL {ttl}"),
                    border_ttl: ttl,
                    border_rtt_us: rtt,
                });
            }
            if let Some((ttl, rtt)) = saw_58453 {
                return Field::observed(CnBackboneFact {
                    tier: CnRouteTier::CmCmi,
                    matched_signature: format!("AS58453 (223.120.x.x/223.118.x.x) at TTL {ttl}"),
                    border_ttl: ttl,
                    border_rtt_us: rtt,
                });
            }
            if let Some((ttl, rtt)) = saw_9808 {
                return Field::observed(CnBackboneFact {
                    tier: CnRouteTier::CmCmnet,
                    matched_signature: format!("AS9808 (221.183.x.x) at TTL {ttl}"),
                    border_ttl: ttl,
                    border_rtt_us: rtt,
                });
            }
        }
    }

    let code = match carrier {
        CnCarrier::ChinaTelecom => ReasonCode::NoCtBackboneBorderHopObserved,
        CnCarrier::ChinaUnicom => ReasonCode::NoCuBackboneBorderHopObserved,
        CnCarrier::ChinaMobile => ReasonCode::NoCmBackboneBorderHopObserved,
    };
    Field::insufficient_evidence(code)
}
