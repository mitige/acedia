#![forbid(unsafe_code)]
//! final-dial resolution for the recording proxy: every address a host
//! resolves to is checked against the task scope and the never-list, and the
//! first resolution of a host is pinned so a later change is rebinding.

use crate::egress::{EgressError, authorize_scoped_address, normalized_ip, verify_pin};
use crate::http_client::TargetResolver;
use acedia_core::model::ScopeRule;
use parking_lot::RwLock;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

#[derive(Clone)]
pub struct ScopedResolver {
    inner: Arc<dyn TargetResolver>,
    rules: Vec<ScopeRule>,
    allow_private: bool,
    pins: Arc<RwLock<BTreeMap<String, BTreeSet<IpAddr>>>>,
}

impl ScopedResolver {
    pub fn new(inner: Arc<dyn TargetResolver>, rules: Vec<ScopeRule>, allow_private: bool) -> Self {
        Self {
            inner,
            rules,
            allow_private,
            pins: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }
}

impl reqwest::dns::Resolve for ScopedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let this = self.clone();
        let host = name.as_str().trim_end_matches('.').to_lowercase();
        Box::pin(async move {
            type BoxError = Box<dyn std::error::Error + Send + Sync>;
            let addresses = this
                .inner
                .resolve(&host, 0)
                .await
                .map_err(|error| Box::new(error) as BoxError)?;
            let mut normalized = Vec::new();
            for address in addresses {
                let ip = normalized_ip(address.ip());
                authorize_scoped_address(ip, &this.rules, this.allow_private)
                    .map_err(|error| Box::new(error) as BoxError)?;
                normalized.push(SocketAddr::new(ip, 0));
            }
            normalized.sort_unstable();
            normalized.dedup();
            let current: Vec<IpAddr> = normalized.iter().map(|address| address.ip()).collect();
            let mut pins = this.pins.write();
            match pins.get(&host) {
                Some(original) => {
                    verify_pin(&host, original, &current)
                        .map_err(|error| Box::new(error) as BoxError)?;
                }
                None => {
                    pins.insert(host, current.into_iter().collect());
                }
            }
            Ok(Box::new(normalized.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// the first resolution error text a tool or a trace may show.
pub fn resolution_error(error: &EgressError) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::HttpClientError;
    use acedia_core::{Id, ScopeRule};
    use reqwest::dns::Resolve as _;

    struct Fixed(Vec<std::net::IpAddr>);

    #[async_trait::async_trait]
    impl TargetResolver for Fixed {
        async fn resolve(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<Vec<SocketAddr>, HttpClientError> {
            Ok(self.0.iter().map(|ip| SocketAddr::new(*ip, 0)).collect())
        }
    }

    #[tokio::test]
    async fn addresses_are_scoped_and_the_first_resolution_is_pinned() {
        let rules = vec![ScopeRule::allow("localhost"), ScopeRule::allow("127.0.0.1")];
        let resolver = ScopedResolver::new(
            Arc::new(Fixed(vec![
                "127.0.0.1".parse().unwrap(),
                "::ffff:127.0.0.1".parse().unwrap(),
            ])),
            rules.clone(),
            true,
        );
        let resolved = resolver
            .resolve("localhost".parse().unwrap())
            .await
            .unwrap()
            .collect::<Vec<_>>();
        // the mapped duplicate collapses and the port is left to the url.
        assert_eq!(resolved, [SocketAddr::from(([127, 0, 0, 1], 0))]);
        let second = ScopedResolver::new(
            Arc::new(Fixed(vec!["127.0.0.2".parse().unwrap()])),
            rules.clone(),
            true,
        );
        // a fresh resolver has no pin; the pinned one refuses a new address.
        assert!(second.resolve("localhost".parse().unwrap()).await.is_ok());
        let mut pins = BTreeMap::new();
        pins.insert(
            "localhost".to_owned(),
            BTreeSet::from([IpAddr::from([127, 0, 0, 1])]),
        );
        let pinned = ScopedResolver {
            pins: Arc::new(RwLock::new(pins)),
            ..ScopedResolver::new(
                Arc::new(Fixed(vec!["127.0.0.2".parse().unwrap()])),
                rules.clone(),
                true,
            )
        };
        let error = pinned
            .resolve("localhost".parse().unwrap())
            .await
            .err()
            .expect("resolution is refused");
        assert!(
            matches!(
                error.downcast_ref::<EgressError>(),
                Some(EgressError::Rebinding)
            ),
            "{error}"
        );
        // a management address is refused even when a rule would match.
        let management = ScopedResolver::new(
            Arc::new(Fixed(vec!["169.254.169.254".parse().unwrap()])),
            vec![ScopeRule::allow("*")],
            true,
        );
        let error = management
            .resolve("metadata".parse().unwrap())
            .await
            .err()
            .expect("resolution is refused");
        assert!(
            matches!(
                error.downcast_ref::<EgressError>(),
                Some(EgressError::ForbiddenManagement)
            ),
            "{error}"
        );
        let _ = Id::new_v4();
        assert_eq!(
            resolution_error(&EgressError::Rebinding),
            EgressError::Rebinding.to_string()
        );
    }
}
