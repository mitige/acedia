#![forbid(unsafe_code)]

use acedia_core::{Asset, AssetKind, Id};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyncQuery {
    Project,
    Task,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SyncSelection {
    pub query: SyncQuery,
    pub target: String,
    pub company_id: Id,
    pub kinds: Vec<AssetKind>,
}

#[derive(Clone)]
pub struct ScopeSentry {
    client: reqwest::Client,
    endpoint: Url,
}

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("invalid integration url: {0}")]
    Url(#[from] url::ParseError),
    #[error("integration endpoint must use http or https")]
    Scheme,
    #[error("integration request failed: {0}")]
    Request(String),
    #[error("integration response is too large or malformed")]
    Response,
}

impl ScopeSentry {
    pub fn new(endpoint: &str) -> Result<Self, SyncError> {
        let endpoint = Url::parse(endpoint)?;
        if !matches!(endpoint.scheme(), "http" | "https") {
            return Err(SyncError::Scheme);
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .user_agent("acedia/0.1")
            .build()
            .map_err(|error| SyncError::Request(error.to_string()))?;
        Ok(Self { client, endpoint })
    }

    pub async fn import(
        &self,
        selection: &SyncSelection,
        api_key: Option<&str>,
    ) -> Result<Vec<Asset>, SyncError> {
        let mut url = self.endpoint.clone();
        let query = match selection.query {
            SyncQuery::Project => "project",
            SyncQuery::Task => "task",
        };
        url.query_pairs_mut().append_pair(query, &selection.target);
        let mut request = self.client.get(url);
        if let Some(key) = api_key.filter(|key| !key.is_empty()) {
            request = request.bearer_auth(key);
        }
        let response = request
            .send()
            .await
            .map_err(|error| SyncError::Request(error.to_string()))?;
        if !response.status().is_success() {
            return Err(SyncError::Request(format!(
                "remote returned {}",
                response.status()
            )));
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|error| SyncError::Request(error.to_string()))?;
        if bytes.len() > 8 * 1024 * 1024 {
            return Err(SyncError::Response);
        }
        let root: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| SyncError::Response)?;
        let mut observations = Vec::new();
        collect_observations(&root, &mut observations);
        let mut assets: Vec<Asset> = observations
            .into_iter()
            .filter_map(|(kind, value)| {
                if !selection.kinds.is_empty() && !selection.kinds.contains(&kind) {
                    return None;
                }
                infer_asset(selection.company_id, kind, &value)
            })
            .collect();
        assets.sort_by(|a, b| a.dedupe_key.cmp(&b.dedupe_key));
        assets.dedup_by(|a, b| a.dedupe_key == b.dedupe_key);
        Ok(assets)
    }
}

pub fn infer_asset(company: Id, kind: AssetKind, value: &str) -> Option<Asset> {
    let value = value.trim().trim_matches(['"', '\'', '[', ']']).trim();
    if value.is_empty() || value.chars().any(char::is_control) || value.len() > 4096 {
        return None;
    }
    let valid = match kind {
        AssetKind::RootDomain | AssetKind::Subdomain => value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')),
        AssetKind::Ip => value.parse::<std::net::IpAddr>().is_ok(),
        AssetKind::Service => {
            value.parse::<u16>().is_ok() || value.contains("://") || value.contains(':')
        }
        AssetKind::Endpoint | AssetKind::App => Url::parse(value).is_ok() || value.starts_with('/'),
    };
    valid.then(|| Asset::new(company, kind, value, None))
}

fn collect_observations(value: &serde_json::Value, out: &mut Vec<(AssetKind, String)>) {
    match value {
        serde_json::Value::Object(object) => {
            for (key, value) in object {
                let key = key.to_ascii_lowercase().replace(['-', ' '], "_");
                let kind = match key.as_str() {
                    "root_domain" | "root_domains" | "domain" | "domains" => {
                        Some(AssetKind::RootDomain)
                    }
                    "subdomain" | "subdomains" | "host" | "hosts" => Some(AssetKind::Subdomain),
                    "ip" | "ips" | "address" => Some(AssetKind::Ip),
                    "port" | "ports" | "service" | "services" => Some(AssetKind::Service),
                    "app" | "apps" | "site" | "sites" | "url" | "urls" => Some(AssetKind::App),
                    "endpoint" | "endpoints" | "path" | "paths" => Some(AssetKind::Endpoint),
                    _ => None,
                };
                if let Some(kind) = kind {
                    match value {
                        serde_json::Value::String(value) => out.push((kind, value.clone())),
                        serde_json::Value::Number(value) => out.push((kind, value.to_string())),
                        serde_json::Value::Array(values) => {
                            for value in values {
                                if let Some(value) = value.as_str() {
                                    out.push((kind, value.to_owned()));
                                }
                            }
                        }
                        _ => {}
                    }
                } else {
                    collect_observations(value, out);
                }
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                collect_observations(value, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_domains_and_ips_become_bounded_observations() {
        let company = Id::new_v4();
        assert!(infer_asset(company, AssetKind::RootDomain, "example.test").is_some());
        assert_eq!(
            infer_asset(company, AssetKind::Ip, "127.0.0.1")
                .unwrap()
                .value,
            "127.0.0.1"
        );
        assert!(infer_asset(company, AssetKind::RootDomain, "https://path.example").is_none());
        assert!(infer_asset(company, AssetKind::Endpoint, "/health").is_some());
    }
}
