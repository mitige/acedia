#![forbid(unsafe_code)]

//! Local desktop configuration and AES-256-GCM vault credential storage.
//! Saving or checking a profile must not contact a provider or change an
//! existing task chain. Raw API keys are sealed in `sealed_values` under
//! `llm_vault` and referenced from profiles as `vault:profile.<id>`, never
//! written in plaintext to profile JSON, audit logs, or snapshots.
use crate::AppRuntime;
use acedia_core::Database;
use acedia_core::guard::SecretBox;
use acedia_llm::{
    CredentialResolver, EnvironmentCredentials, LlmError, Profile, ProviderKind, SecretRef,
};
use std::sync::Arc;
use url::Url;

pub const LLM_VAULT_NAMESPACE: &str = "llm_vault";

const BAD_BASE: &str =
    "enter an https base url or loopback http, without credentials, query or fragment";
const BAD_KEY: &str =
    "enter a valid api key, env:name, or vault:name without spaces, or leave it blank";
const BAD_OUTPUT: &str = "output token limit cannot exceed the input context window";
const DUPLICATE: &str = "profile id already exists; choose a different id";
const CHANGED: &str = "the profile changed since it was read; reopen and review it";
const STORE_FAILURE: &str = "could not save the profile; check local storage";

pub fn profile_vault_name(profile_id: &str) -> String {
    format!("profile.{profile_id}")
}

/// resolves `env:name` from the process environment and `vault:name` from
/// `acedia.db`'s AES-256-GCM `sealed_values` vault using the home's master key.
#[derive(Clone)]
pub struct VaultCredentials {
    database: Database,
    secrets: SecretBox,
}

impl VaultCredentials {
    pub fn new(database: Database, secrets: SecretBox) -> Self {
        Self { database, secrets }
    }

    pub fn seal(&self, name: &str, secret: &str) -> Result<(), &'static str> {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        {
            return Err(BAD_KEY);
        }
        let secret = secret.trim();
        if secret.is_empty()
            || secret.len() > 4096
            || secret.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(BAD_KEY);
        }
        let aad = format!("{LLM_VAULT_NAMESPACE}.{name}");
        let sealed = self
            .secrets
            .seal(&aad, secret.as_bytes())
            .map_err(|_| STORE_FAILURE)?;
        self.database
            .seal(LLM_VAULT_NAMESPACE, name, &sealed)
            .map_err(|_| STORE_FAILURE)
    }

    pub fn delete(&self, name: &str) -> Result<(), &'static str> {
        self.database
            .delete_sealed(LLM_VAULT_NAMESPACE, name)
            .map_err(|_| STORE_FAILURE)
    }
}

impl CredentialResolver for VaultCredentials {
    fn resolve(&self, reference: &SecretRef) -> Result<String, LlmError> {
        match reference {
            SecretRef::Environment(_) => EnvironmentCredentials.resolve(reference),
            SecretRef::Vault(name) => {
                let ciphertext = self
                    .database
                    .unseal(LLM_VAULT_NAMESPACE, name)
                    .map_err(|_| {
                        LlmError::Credential(format!("vault:{name} could not be read from vault"))
                    })?
                    .ok_or_else(|| {
                        LlmError::Credential(format!("vault:{name} is not stored in this home"))
                    })?;
                let aad = format!("{LLM_VAULT_NAMESPACE}.{name}");
                let bytes = self.secrets.open(&aad, &ciphertext).map_err(|_| {
                    LlmError::Credential(format!("vault:{name} failed vault decryption"))
                })?;
                let value = String::from_utf8(bytes).map_err(|_| {
                    LlmError::Credential(format!("vault:{name} is not valid utf-8"))
                })?;
                if value.trim().is_empty() {
                    return Err(LlmError::Credential(format!("vault:{name} is empty")));
                }
                Ok(value)
            }
        }
    }
}

fn valid_vault_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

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
        match reference {
            SecretRef::Environment(name) => {
                if !(1..=128).contains(&name.len())
                    || name.as_bytes()[0].is_ascii_digit()
                    || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    return Err(BAD_KEY);
                }
            }
            SecretRef::Vault(name) => {
                if !valid_vault_name(name) {
                    return Err(BAD_KEY);
                }
            }
        }
    }
    if let Some(out) = profile.max_output_tokens {
        if out == 0 {
            return Err("output token limit must be a positive whole number");
        }
        if let Some(window) = profile.context_window
            && u64::from(out) > window
        {
            return Err(BAD_OUTPUT);
        }
    }
    Ok(())
}

/// Parses a desktop profile whose credential input may be blank (keyless),
/// `env:NAME`, `vault:NAME`, or a normal raw API key. When a raw API key is
/// given, it is returned separately to be sealed in the AES-256-GCM vault and
/// the profile itself stores only `vault:profile.<id>`.
pub fn desktop_profile_with_secret(
    id: &str,
    provider: ProviderKind,
    model: &str,
    base: &str,
    credential: &str,
) -> Result<(Profile, Option<String>), &'static str> {
    let mut profile = Profile::ollama(id.trim(), model.trim(), base.trim());
    profile.provider = provider;
    let raw = credential.trim();
    let mut secret_to_seal = None;
    if !raw.is_empty() {
        if raw.starts_with("env:") || raw.starts_with("vault:") {
            profile.api_key_ref = Some(SecretRef::parse(raw).map_err(|_| BAD_KEY)?);
        } else {
            if raw.len() > 4096 || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(BAD_KEY);
            }
            profile.api_key_ref = Some(SecretRef::Vault(profile_vault_name(&profile.id)));
            secret_to_seal = Some(raw.to_owned());
        }
    }
    validate(&profile)?;
    Ok((profile, secret_to_seal))
}

/// Reference-only profile builder (`env:name`, `vault:name`, or blank).
/// Rejects raw inline keys so callers that cannot seal a key never persist one.
pub fn desktop_profile(
    id: &str,
    provider: ProviderKind,
    model: &str,
    base: &str,
    credential: &str,
) -> Result<Profile, &'static str> {
    let (profile, secret) = desktop_profile_with_secret(id, provider, model, base, credential)?;
    if secret.is_some() {
        return Err(BAD_KEY);
    }
    Ok(profile)
}

impl AppRuntime {
    /// credential resolver backed by this home's AES-256-GCM vault plus env vars.
    pub fn credentials_resolver(&self) -> Arc<dyn CredentialResolver> {
        Arc::new(VaultCredentials::new(
            self.database.clone(),
            self.secrets.clone(),
        ))
    }

    /// vault helper for sealing or deleting profile API keys in this home.
    pub fn vault(&self) -> VaultCredentials {
        VaultCredentials::new(self.database.clone(), self.secrets.clone())
    }

    pub fn add_desktop_profile(&self, profile: Profile) -> Result<(), &'static str> {
        self.add_desktop_profile_with_key(profile, None)
    }

    /// adds a profile and, when `raw_key` is supplied, seals it into the local
    /// AES-256-GCM vault under `profile.<id>`. profile JSON stores only the
    /// `vault:` reference and never the raw key.
    pub fn add_desktop_profile_with_key(
        &self,
        mut profile: Profile,
        raw_key: Option<&str>,
    ) -> Result<(), &'static str> {
        let vault_name = profile_vault_name(&profile.id);
        if raw_key.is_some() {
            profile.api_key_ref = Some(SecretRef::Vault(vault_name.clone()));
        }
        validate(&profile)?;
        if self
            .pool
            .profiles()
            .iter()
            .any(|p| p.id.eq_ignore_ascii_case(&profile.id))
        {
            return Err(DUPLICATE);
        }
        if let Some(secret) = raw_key {
            self.vault().seal(&vault_name, secret)?;
        }
        let document = serde_json::to_value(&profile).map_err(|_| STORE_FAILURE)?;
        match self.database.insert_profile(&profile.id, &document) {
            Ok(true) => {}
            Ok(false) => {
                if raw_key.is_some() {
                    let _ = self.vault().delete(&vault_name);
                }
                return Err(DUPLICATE);
            }
            Err(_) => {
                if raw_key.is_some() {
                    let _ = self.vault().delete(&vault_name);
                }
                return Err(STORE_FAILURE);
            }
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
        self.edit_desktop_profile_with_key(previous, profile, None)
    }

    pub fn edit_desktop_profile_with_key(
        &self,
        previous: &Profile,
        mut profile: Profile,
        raw_key: Option<&str>,
    ) -> Result<(), &'static str> {
        let vault_name = profile_vault_name(&profile.id);
        if raw_key.is_some() {
            profile.api_key_ref = Some(SecretRef::Vault(vault_name.clone()));
        }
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
        if let Some(secret) = raw_key {
            self.vault().seal(&vault_name, secret)?;
        } else if previous.api_key_ref == Some(SecretRef::Vault(vault_name.clone()))
            && profile.api_key_ref != Some(SecretRef::Vault(vault_name.clone()))
        {
            let _ = self.vault().delete(&vault_name);
        }
        self.pool.upsert(profile);
        Ok(())
    }

    /// removes a saved profile and any sealed vault key owned by it. a profile
    /// that a task names stays: its chain would silently lose a model.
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
        let _ = self.vault().delete(&profile_vault_name(&profile.id));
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
    fn refuse_invalid_references_and_ambiguous_endpoints_and_seal_raw_keys() {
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
            "env:1BAD",
            "env:",
            "vault:",
            "env:key=value",
            "bad key with space",
        ] {
            assert_eq!(
                desktop_profile_with_secret(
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
        // normal pasted API key produces a vault: reference plus transient secret.
        let (vault_profile, secret) = desktop_profile_with_secret(
            "local",
            ProviderKind::OpenAiResponses,
            "glm-5.4",
            "https://fixture.invalid/v1",
            "sk-fixture-normal-key-1234",
        )
        .unwrap();
        assert_eq!(
            vault_profile.api_key_ref,
            Some(SecretRef::Vault("profile.local".into()))
        );
        assert_eq!(secret.as_deref(), Some("sk-fixture-normal-key-1234"));
        // sealing and resolving through AppRuntime keeps plaintext out of profile JSON.
        let home = tempfile::tempdir().unwrap();
        let app = AppRuntime::open_with(home.path(), Arc::new(MockTransport::default())).unwrap();
        let mut sized = vault_profile.clone();
        sized.context_window = Some(128_000);
        sized.max_output_tokens = Some(16_384);
        sized.reasoning_effort = Some(acedia_llm::ReasoningEffort::ExtraHigh);
        app.add_desktop_profile_with_key(sized.clone(), secret.as_deref())
            .unwrap();
        let stored_json = app
            .database()
            .get_json("llm_profiles", "local")
            .unwrap()
            .unwrap()
            .to_string();
        assert!(!stored_json.contains("sk-fixture-normal-key-1234"));
        assert!(stored_json.contains("profile.local"));
        assert!(
            stored_json.contains("\"reasoning_effort\":\"extra-high\""),
            "{stored_json}"
        );
        // reopened runtime preserves reasoning_effort and vault resolution.
        let reopened =
            AppRuntime::open_with(home.path(), Arc::new(MockTransport::default())).unwrap();
        assert_eq!(
            reopened.pool().profiles()[0].reasoning_effort,
            Some(acedia_llm::ReasoningEffort::ExtraHigh)
        );
        drop(reopened);
        let resolved = app
            .credentials_resolver()
            .resolve(sized.api_key_ref.as_ref().unwrap())
            .unwrap();
        assert_eq!(resolved, "sk-fixture-normal-key-1234");
        // output token limit greater than input context window is refused.
        let mut bad_limits = sized.clone();
        bad_limits.id = "too-wide-out".into();
        bad_limits.context_window = Some(8_192);
        bad_limits.max_output_tokens = Some(16_384);
        assert_eq!(app.add_desktop_profile(bad_limits), Err(BAD_OUTPUT));
        // removing the profile also deletes its sealed vault secret.
        app.remove_desktop_profile(&sized).unwrap();
        assert!(
            app.credentials_resolver()
                .resolve(&SecretRef::Vault("profile.local".into()))
                .is_err()
        );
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
