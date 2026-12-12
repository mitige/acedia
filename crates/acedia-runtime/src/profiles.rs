#![forbid(unsafe_code)]

//! Local desktop configuration only. Saving or checking a profile must not
//! resolve a credential, contact a provider or change an existing task chain.
use crate::AppRuntime;
use acedia_llm::{Profile, ProviderKind, SecretRef};
use url::Url;

const BAD_BASE: &str =
    "enter an https base url or loopback http, without credentials, query or fragment";
const BAD_KEY: &str = "use env:name for a variable reference, not a key, or leave it blank";
const DUPLICATE: &str = "profile id already exists; choose a different id";
const CHANGED: &str = "the profile changed since it was read; reopen and review it";
const STORE_FAILURE: &str = "could not save the profile; check local storage";

fn validate(profile: &Profile) -> Result<(), &'static str> {
    let id = &profile.id;
    if !(1..=64).contains(&id.len())
        || !id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
    {
        return Err("use 1–64 lowercase letters, digits, dots, underscores or hyphens for the id");
    }
    if !(1..=256).contains(&profile.model.len())
        || profile
            .model
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("enter a model id of up to 256 bytes without spaces");
    }
    if profile.provider == ProviderKind::BedrockGateway || !profile.headers.is_empty() {
        return Err("gateway and custom headers are not supported in this form");
    }
    let base = &profile.base_url;
    let authority = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"))
        .ok_or(BAD_BASE)?;
    if base.len() > 2048
        || authority.starts_with('/')
        || base.contains(['@', '\\'])
        || base.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(BAD_BASE);
    }
    let url = Url::parse(base).map_err(|_| BAD_BASE)?;
    let local = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain("localhost")) => true,
        _ => false,
    };
    if !url.has_host()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
        || (url.scheme() != "https" && !(url.scheme() == "http" && local))
    {
        return Err(BAD_BASE);
    }
    if let Some(reference) = &profile.api_key_ref {
        let SecretRef::Environment(name) = reference else {
            return Err(BAD_KEY);
        };
        if !(1..=128).contains(&name.len())
            || name.as_bytes()[0].is_ascii_digit()
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return Err(BAD_KEY);
        }
    }
    Ok(())
}

/// The credential field accepts a reference only. Preserve case in the model,
/// endpoint path and environment variable name even in the lowercase desktop.
pub fn desktop_profile(
    id: &str,
    provider: ProviderKind,
    model: &str,
    base: &str,
    credential: &str,
) -> Result<Profile, &'static str> {
    let mut profile = Profile::ollama(id.trim(), model.trim(), base.trim());
    profile.provider = provider;
    if !credential.trim().is_empty() {
        profile.api_key_ref = Some(SecretRef::parse(credential.trim()).map_err(|_| BAD_KEY)?);
    }
    validate(&profile)?;
    Ok(profile)
}

impl AppRuntime {
    pub fn add_desktop_profile(&self, profile: Profile) -> Result<(), &'static str> {
        validate(&profile)?;
        if self
            .pool
            .profiles()
            .iter()
            .any(|p| p.id.eq_ignore_ascii_case(&profile.id))
        {
            return Err(DUPLICATE);
        }
        let document = serde_json::to_value(&profile).map_err(|_| STORE_FAILURE)?;
        if !self
            .database
            .insert_profile(&profile.id, &document)
            .map_err(|_| STORE_FAILURE)?
        {
            return Err(DUPLICATE);
        }
        self.pool.upsert(profile);
        Ok(())
    }

    /// replaces a saved profile. the form keeps the id, because tasks name a
    /// profile by it, and its previous values: a change made by another
    /// process in between is refused instead of being overwritten.
    pub fn edit_desktop_profile(
        &self,
        previous: &Profile,
        profile: Profile,
    ) -> Result<(), &'static str> {
        validate(&profile)?;
        if !previous.id.eq_ignore_ascii_case(&profile.id) {
            return Err("a profile keeps its id; add a new profile to rename it");
        }
        if self
            .pool
            .profiles()
            .iter()
            .any(|known| known.id.eq_ignore_ascii_case(&profile.id) && known != previous)
        {
            return Err(CHANGED);
        }
        let expected = serde_json::to_value(previous).map_err(|_| STORE_FAILURE)?;
        let document = serde_json::to_value(&profile).map_err(|_| STORE_FAILURE)?;
        match self
            .database
            .replace_profile(&profile.id, &expected, &document)
        {
            Ok(true) => {}
            Ok(false) => return Err(CHANGED),
            Err(_) => return Err(STORE_FAILURE),
        }
        self.pool.upsert(profile);
        Ok(())
    }

    /// removes a saved profile. a profile that a task names stays: its chain
    /// would silently lose a model. remove it from that task first.
    pub fn remove_desktop_profile(&self, profile: &Profile) -> Result<(), &'static str> {
        let assigned: Vec<String> = self
            .workspace
            .read()
            .tasks
            .values()
            .filter(|task| {
                task.llm_profile_ids
                    .iter()
                    .any(|id| id.eq_ignore_ascii_case(&profile.id))
            })
            .map(|task| task.title.clone())
            .collect();
        if !assigned.is_empty() {
            return Err("remove the profile from its task before deleting it");
        }
        if self
            .pool
            .profiles()
            .iter()
            .any(|known| known.id.eq_ignore_ascii_case(&profile.id) && known != profile)
        {
            return Err(CHANGED);
        }
        let expected = serde_json::to_value(profile).map_err(|_| STORE_FAILURE)?;
        match self.database.delete_profile(&profile.id, &expected) {
            Ok(true) => {}
            Ok(false) => return Err(CHANGED),
            Err(_) => return Err(STORE_FAILURE),
        }
        self.pool.remove(&profile.id);
        Ok(())
    }

    pub fn check_desktop_profiles(&self) -> Result<(), &'static str> {
        let saved = self
            .database
            .list_json("llm_profiles")
            .map_err(|_| "could not read local profiles")?;
        let current = self.pool.profiles();
        let changed = "saved profiles differ from this session; reopen to review";
        if saved.len() != current.len() {
            return Err(changed);
        }
        if saved.is_empty() {
            return Err("no saved profiles to check");
        }
        for ((key, doc), profile) in saved.into_iter().zip(current) {
            if key != profile.id
                || serde_json::from_value::<Profile>(doc).ok().as_ref() != Some(&profile)
            {
                return Err(changed);
            }
            validate(&profile)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acedia_llm::MockTransport;
    use std::sync::Arc;

    fn fixture() -> Profile {
        desktop_profile(
            "local",
            ProviderKind::OpenAiResponses,
            "case/Model:7b",
            "https://fixture.invalid/V1/",
            "env:FIXTURE_AI_KEY",
        )
        .unwrap()
    }

    #[test]
    fn refuse_inline_keys_and_ambiguous_endpoints() {
        for base in [
            "https://name:fixture@host.invalid",
            "https://host.invalid/?key=fixture",
            "https://host.invalid/#fragment",
            "http://remote.invalid",
            "https:////host.invalid",
            "https://host.invalid:0",
            "file:///tmp",
            "localhost:1234",
            "https://",
        ] {
            assert_eq!(
                desktop_profile("local", ProviderKind::Ollama, "model", base, "").unwrap_err(),
                BAD_BASE
            );
        }
        for key in [
            "fixture",
            "env:1BAD",
            "env:",
            "vault:fixture",
            "env:key=value",
        ] {
            assert_eq!(
                desktop_profile(
                    "local",
                    ProviderKind::Ollama,
                    "model",
                    "http://[::1]:11434",
                    key
                )
                .unwrap_err(),
                BAD_KEY
            );
        }
        for provider in [
            ProviderKind::Ollama,
            ProviderKind::Anthropic,
            ProviderKind::OpenAi,
            ProviderKind::OpenAiResponses,
        ] {
            let profile =
                desktop_profile("local", provider, "Model:7b", "http://[::1]:11434", "").unwrap();
            assert_eq!(profile.provider, provider);
            assert!(profile.api_key_ref.is_none());
        }
    }

    #[test]
    fn failed_audit_does_not_publish_profile() {
        let home = tempfile::tempdir().unwrap();
        let app = AppRuntime::open_with(home.path(), Arc::new(MockTransport::default())).unwrap();
        let sql = rusqlite::Connection::open(home.path().join("acedia.db")).unwrap();
        sql.execute_batch("create trigger skip before insert on audit_events when new.event='profile_created' begin select raise(ignore); end;").unwrap();
        assert_eq!(app.add_desktop_profile(fixture()), Err(STORE_FAILURE));
        assert!(app.pool().profiles().is_empty());
        assert!(app.database().list_json("llm_profiles").unwrap().is_empty());
    }

    #[test]
    fn stale_session_cannot_replace_profile() {
        let home = tempfile::tempdir().unwrap();
        let open =
            || AppRuntime::open_with(home.path(), Arc::new(MockTransport::default())).unwrap();
        let first = open();
        let second = open();
        first.add_desktop_profile(fixture()).unwrap();
        let replacement = Profile::ollama("local", "second", "http://localhost:11434");
        assert_eq!(second.add_desktop_profile(replacement), Err(DUPLICATE));
        assert!(second.pool().profiles().is_empty());
        assert!(second.check_desktop_profiles().is_err());
        let reopened = open();
        assert_eq!(reopened.pool().profiles(), vec![fixture()]);
        reopened.check_desktop_profiles().unwrap();
        let audit = reopened.database().audit_events(None).unwrap();
        let events: Vec<_> = audit
            .iter()
            .filter(|row| row.event == "profile_created")
            .collect();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].payload, serde_json::json!({"id":"local"}));
        assert!(reopened.database().verify_audit().unwrap());
    }
}
