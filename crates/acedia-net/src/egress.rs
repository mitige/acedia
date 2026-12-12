#![forbid(unsafe_code)]

use acedia_core::guard::{GateDecision, evaluate_scope};
use acedia_core::model::ScopeRule;
use ipnet::IpNet;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EgressError {
    #[error("target is outside the approved scope")]
    OutsideScope,
    #[error("target needs explicit operator approval")]
    ApprovalRequired,
    #[error("target is a forbidden management or special-purpose address")]
    ForbiddenManagement,
    #[error("target has no usable public or explicitly approved address")]
    ForbiddenAddress,
    #[error("dns results changed after the initial pin")]
    Rebinding,
}

pub fn normalized_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let octets = v6.octets();
            if octets.starts_with(&[0x00, 0x64, 0xff, 0x9b]) {
                IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ))
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

pub fn forbidden_management_ip(ip: IpAddr) -> bool {
    let v6_mapped = match ip {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => true,
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            octets.starts_with(&[0x00, 0x64, 0xff, 0x9b])
        }
        _ => false,
    };
    if v6_mapped && forbidden_management_ip(normalized_ip(ip)) {
        return true;
    }
    match normalized_ip(ip) {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            ip == Ipv4Addr::new(169, 254, 169, 254)
                || ip == Ipv4Addr::new(169, 254, 170, 2)
                || ip == Ipv4Addr::new(168, 63, 129, 16)
                || ip == Ipv4Addr::new(100, 100, 100, 200)
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        }
        IpAddr::V6(ip) => {
            ip == "fd00:ec2::254".parse::<Ipv6Addr>().expect("constant ipv6")
                || ip == "fd20:ce::254".parse::<Ipv6Addr>().expect("constant ipv6")
        }
    }
}

pub fn is_management_masked(ip: Ipv4Addr) -> bool {
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_link_local()
        || ip.is_private()
        || ip.is_documentation()
        || ip == Ipv4Addr::BROADCAST
    {
        return true;
    }
    let [a, b, c, _] = ip.octets();
    a == 0
        || (a == 100 && (b & 0xc0) == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b & 0xfe) == 18)
        || a >= 240
}

pub fn is_global_context(ip: Ipv6Addr) -> bool {
    let first = ip.octets()[0];
    (0x20..=0x3f).contains(&first)
}

pub fn is_public_address(ip: IpAddr) -> bool {
    if forbidden_management_ip(ip) {
        return false;
    }
    match normalized_ip(ip) {
        IpAddr::V4(ip) => !is_management_masked(ip),
        IpAddr::V6(ip) => is_global_context(ip),
    }
}

pub fn label_for_address(ip: IpAddr) -> &'static str {
    if forbidden_management_ip(ip) {
        "management"
    } else if is_public_address(ip) {
        "public"
    } else {
        "private"
    }
}

pub fn authorize_scoped_address(
    ip: IpAddr,
    scopes: &[ScopeRule],
    allow_private: bool,
) -> Result<(), EgressError> {
    if forbidden_management_ip(ip) {
        return Err(EgressError::ForbiddenManagement);
    }
    let ip = normalized_ip(ip);
    let host = ip.to_string();
    if evaluate_scope(scopes, &host, true) == GateDecision::Deny {
        return Err(EgressError::OutsideScope);
    }
    if evaluate_scope(scopes, &host, true) == GateDecision::Allow {
        return Ok(());
    }
    if allow_private
        && scopes.iter().any(|rule| {
            rule.decision == acedia_core::model::ScopeDecision::Allow
                && rule
                    .pattern
                    .strip_prefix("cidr:")
                    .and_then(|network| network.parse::<IpNet>().ok())
                    .is_some_and(|network| network.contains(&ip))
        })
    {
        return Ok(());
    }
    if scopes.iter().any(|rule| {
        rule.decision == acedia_core::model::ScopeDecision::Allow
            && matches!(rule.pattern.as_str(), "localhost" | "127.0.0.1" | "::1")
    }) && ip.is_loopback()
    {
        return Ok(());
    }
    if is_public_address(ip) {
        Ok(())
    } else {
        Err(EgressError::ForbiddenAddress)
    }
}

pub fn authorize_initial_target(
    target: &str,
    scopes: &[ScopeRule],
    declarations: usize,
) -> Result<(), EgressError> {
    match evaluate_scope(scopes, target, declarations > 0) {
        GateDecision::Allow => Ok(()),
        GateDecision::Ask => Err(EgressError::ApprovalRequired),
        GateDecision::Deny => Err(EgressError::OutsideScope),
    }
}

pub fn verify_pin(
    host: &str,
    original: &BTreeSet<IpAddr>,
    current: &[IpAddr],
) -> Result<(), EgressError> {
    if current.is_empty() || original.is_empty() {
        return Err(EgressError::Rebinding);
    }
    let current: BTreeSet<_> = current.iter().copied().map(normalized_ip).collect();
    let original: BTreeSet<_> = original.iter().copied().map(normalized_ip).collect();
    if current.is_empty() || current != original {
        return Err(EgressError::Rebinding);
    }
    if acedia_core::guard::scope_host(host).is_none() {
        return Err(EgressError::Rebinding);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_metadata_endpoint_is_blocked_even_with_a_matching_rule() {
        for ip in [
            "169.254.169.254",
            "169.254.170.2",
            "168.63.129.16",
            "100.100.100.200",
            "fd00:ec2::254",
            "fd20:ce::254",
            "::ffff:169.254.169.254",
        ] {
            let scopes = vec![ScopeRule::allow("*")];
            assert_eq!(
                authorize_scoped_address(ip.parse().unwrap(), &scopes, true),
                Err(EgressError::ForbiddenManagement),
                "{ip}"
            );
        }
    }

    #[test]
    fn private_destination_requires_explicit_scope_or_own_exception() {
        assert!(is_management_masked("192.168.1.42".parse().unwrap()));
        assert!(forbidden_management_ip("100.100.100.100".parse().unwrap()));
        assert!(!is_public_address("100.64.10.1".parse().unwrap()));
        assert!(!is_public_address(
            "::ffff:169.254.169.254".parse().unwrap()
        ));
        assert!(!is_public_address("198.18.1.2".parse().unwrap()));
        assert_eq!(
            authorize_scoped_address("192.168.1.42".parse().unwrap(), &[], false),
            Err(EgressError::ForbiddenAddress)
        );
        let scopes = vec![ScopeRule::allow("cidr:192.168.1.0/24")];
        assert_eq!(
            authorize_scoped_address("192.168.1.42".parse().unwrap(), &scopes, true),
            Ok(())
        );
    }

    #[test]
    fn loopback_is_permitted_only_by_an_explicit_local_declaration() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            authorize_scoped_address(ip, &[], false),
            Err(EgressError::ForbiddenAddress)
        );
        assert_eq!(
            authorize_scoped_address(ip, &[ScopeRule::allow("localhost")], false),
            Ok(())
        );
        assert_eq!(
            authorize_initial_target("http://other.test", &[ScopeRule::allow("localhost")], 1),
            Err(EgressError::ApprovalRequired)
        );
    }

    #[test]
    fn ipv4_mapped_and_nat64_classes_are_preserved() {
        assert!(normalized_ip("::ffff:192.168.1.42".parse().unwrap()).is_ipv4());
        assert_eq!(
            normalized_ip("64:ff9b::169.254.169.254".parse().unwrap()),
            IpAddr::V4("169.254.169.254".parse().unwrap())
        );
    }

    #[test]
    fn rebinding_check_requires_identical_complete_sets() {
        let pinned = BTreeSet::from([IpAddr::from([127, 0, 0, 1])]);
        assert!(verify_pin("localhost", &pinned, &[IpAddr::from([127, 0, 0, 1])]).is_ok());
        assert_eq!(
            verify_pin("localhost", &pinned, &[IpAddr::from([127, 0, 0, 2])]),
            Err(EgressError::Rebinding)
        );
        assert_eq!(
            verify_pin("localhost", &pinned, &[]),
            Err(EgressError::Rebinding)
        );
    }
}
