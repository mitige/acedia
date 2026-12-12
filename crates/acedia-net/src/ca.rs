#![forbid(unsafe_code)]

use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, PublicKeyData,
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use x509_parser::parse_x509_certificate;

#[derive(Debug, Error)]
pub enum CaError {
    #[error("certificate generation failed: {0}")]
    Certificate(#[from] rcgen::Error),
    #[error("certificate file operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate is missing, malformed or not a regular file")]
    InvalidCertificate,
    #[error("certificate and private key do not match")]
    PinMismatch,
}

struct RootIdentity {
    certificate_der: Vec<u8>,
    certificate_pem: String,
    signing_key: KeyPair,
}

#[derive(Clone)]
pub struct CertificateAuthority {
    root: Arc<RootIdentity>,
    leaves: Arc<Mutex<BTreeMap<String, Leaf>>>,
}

#[derive(Clone)]
pub struct Leaf {
    pub certificate_der: Vec<u8>,
    pub private_key_der: Vec<u8>,
    pub certificate_pem: String,
}

impl CertificateAuthority {
    pub fn load_or_create(directory: &Path) -> Result<Self, CaError> {
        std::fs::create_dir_all(directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
        }
        let cert_path = directory.join("recording-ca.pem");
        let key_path = directory.join("recording-ca.key");
        match (read_regular(&cert_path)?, read_regular(&key_path)?) {
            (Some(certificate_pem), Some(_)) => {
                let key_pem = std::fs::read_to_string(key_path)?;
                let signing_key = KeyPair::from_pem_and_sign_algo(&key_pem, &PKCS_ED25519)?;
                let certificate_der = CertificateDer::from_pem_slice(certificate_pem.as_bytes())
                    .map_err(|_| CaError::InvalidCertificate)?;
                Self::from_parts(certificate_der.to_vec(), certificate_pem, signing_key)
            }
            (None, None) => {
                let issuer = CertifiedIssuer::self_signed(
                    ca_parameters(),
                    KeyPair::generate_for(&PKCS_ED25519)?,
                )?;
                // the key and certificate are created exclusively: a second
                // process opening the same fresh home waits for the winner
                // instead of reading a half-written pair.
                match write_new(&key_path, issuer.key().serialize_pem().as_bytes(), true) {
                    Ok(()) => {}
                    Err(CaError::Io(ref error))
                        if error.kind() == std::io::ErrorKind::AlreadyExists =>
                    {
                        return Self::wait_for_pair(&cert_path, &key_path);
                    }
                    Err(error) => return Err(error),
                }
                match write_new(&cert_path, issuer.pem().as_bytes(), false) {
                    Ok(()) => {}
                    Err(CaError::Io(ref error))
                        if error.kind() == std::io::ErrorKind::AlreadyExists =>
                    {
                        return Self::wait_for_pair(&cert_path, &key_path);
                    }
                    Err(error) => return Err(error),
                }
                Self::from_parts(
                    issuer.der().to_vec(),
                    issuer.pem(),
                    KeyPair::from_pem(&issuer.key().serialize_pem())?,
                )
            }
            // a key without its certificate is a creation in progress; a
            // certificate without its key stays refused.
            (None, Some(_)) => Self::wait_for_pair(&cert_path, &key_path),
            _ => Err(CaError::InvalidCertificate),
        }
    }

    /// another process is creating the pair: wait briefly for both files.
    fn wait_for_pair(cert_path: &Path, key_path: &Path) -> Result<Self, CaError> {
        for attempt in 0..100 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if let (Ok(Some(certificate_pem)), Ok(Some(key_pem))) =
                (read_regular(cert_path), read_regular(key_path))
            {
                let signing_key = KeyPair::from_pem_and_sign_algo(&key_pem, &PKCS_ED25519)?;
                let certificate_der = CertificateDer::from_pem_slice(certificate_pem.as_bytes())
                    .map_err(|_| CaError::InvalidCertificate)?;
                return Self::from_parts(certificate_der.to_vec(), certificate_pem, signing_key);
            }
        }
        Err(CaError::InvalidCertificate)
    }

    pub fn ephemeral() -> Result<Self, CaError> {
        let issuer =
            CertifiedIssuer::self_signed(ca_parameters(), KeyPair::generate_for(&PKCS_ED25519)?)?;
        Self::from_parts(
            issuer.der().to_vec(),
            issuer.pem(),
            KeyPair::from_pem(&issuer.key().serialize_pem())?,
        )
    }

    fn from_parts(
        certificate_der: Vec<u8>,
        certificate_pem: String,
        signing_key: KeyPair,
    ) -> Result<Self, CaError> {
        let (_, parsed) =
            parse_x509_certificate(&certificate_der).map_err(|_| CaError::InvalidCertificate)?;
        if parsed.public_key().subject_public_key.data.as_ref() != signing_key.public_key_raw() {
            return Err(CaError::PinMismatch);
        }
        let _ = Issuer::from_ca_cert_pem(&certificate_pem, &signing_key)?;
        Ok(Self {
            root: Arc::new(RootIdentity {
                certificate_der,
                certificate_pem,
                signing_key,
            }),
            leaves: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    pub fn certificate_pem(&self) -> String {
        self.root.certificate_pem.clone()
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.root.certificate_der
    }

    pub fn spki_sha256(&self) -> String {
        format!(
            "{:x}",
            Sha256::digest(self.root.signing_key.subject_public_key_info())
        )
    }

    pub fn leaf(&self, host: &str) -> Result<Leaf, CaError> {
        let host = host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_lowercase();
        if host.is_empty()
            || host.len() > 253
            || host
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(CaError::InvalidCertificate);
        }
        if let Some(leaf) = self.leaves.lock().get(&host).cloned() {
            return Ok(leaf);
        }
        let signing_key = KeyPair::generate_for(&PKCS_ED25519)?;
        let mut params = CertificateParams::new(vec![host.clone()])?;
        params
            .distinguished_name
            .push(DnType::CommonName, host.clone());
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
        params.not_after = OffsetDateTime::now_utc() + Duration::days(30);
        let issuer = Issuer::from_ca_cert_pem(&self.root.certificate_pem, &self.root.signing_key)?;
        let certificate = params.signed_by(&signing_key, &issuer)?;
        let leaf = Leaf {
            certificate_der: certificate.der().to_vec(),
            private_key_der: signing_key.serialize_der(),
            certificate_pem: certificate.pem(),
        };
        let mut leaves = self.leaves.lock();
        if leaves.len() >= 100 {
            leaves.pop_first();
        }
        leaves.insert(host, leaf.clone());
        Ok(leaf)
    }
}

fn ca_parameters() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "acedia local recording ca");
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = OffsetDateTime::now_utc() - Duration::days(1);
    params.not_after = OffsetDateTime::now_utc() + Duration::days(1095);
    params
}

fn read_regular(path: &Path) -> Result<Option<String>, CaError> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(None);
    };
    if !meta.file_type().is_file() {
        return Err(CaError::InvalidCertificate);
    }
    Ok(Some(std::fs::read_to_string(path)?))
}

fn write_new(path: &Path, contents: &[u8], private: bool) -> Result<(), CaError> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(if private {
            0o600
        } else {
            0o644
        }))?;
    }
    file.write_all(contents)?;
    file.sync_all()?;
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_leaf_have_distinct_material() {
        let authority = CertificateAuthority::ephemeral().unwrap();
        assert!(authority.certificate_pem().contains("BEGIN CERTIFICATE"));
        assert_eq!(authority.spki_sha256().len(), 64);
        let first = authority.leaf("localhost").unwrap();
        let second = authority.leaf("127.0.0.1").unwrap();
        assert_ne!(first.certificate_der, second.certificate_der);
        assert_eq!(
            authority.leaf("localhost").unwrap().certificate_der,
            first.certificate_der
        );
    }

    #[test]
    fn persisted_root_is_byte_identical_on_reload() {
        let directory = tempfile::tempdir().unwrap();
        let original = CertificateAuthority::load_or_create(directory.path()).unwrap();
        let restored = CertificateAuthority::load_or_create(directory.path()).unwrap();
        assert_eq!(original.certificate_der(), restored.certificate_der());
        assert_eq!(original.certificate_pem(), restored.certificate_pem());
        assert_eq!(original.spki_sha256(), restored.spki_sha256());
        let leaf = restored.leaf("localhost").unwrap();
        let (_, parsed_leaf) = parse_x509_certificate(&leaf.certificate_der).unwrap();
        assert_eq!(
            parsed_leaf.issuer(),
            parse_x509_certificate(restored.certificate_der())
                .unwrap()
                .1
                .subject()
        );
    }

    #[test]
    fn concurrent_processes_share_one_created_root() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().to_path_buf();
        let roots: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let path = path.clone();
                    scope.spawn(move || CertificateAuthority::load_or_create(&path).unwrap())
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        let fingerprint = roots[0].spki_sha256();
        assert!(roots.iter().all(|root| root.spki_sha256() == fingerprint));
        // a later process reloads the same pair byte for byte.
        let reloaded = CertificateAuthority::load_or_create(&path).unwrap();
        assert_eq!(reloaded.certificate_der(), roots[0].certificate_der());
    }

    #[test]
    fn mismatched_or_incomplete_roots_are_refused() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("recording-ca.pem"), "not a key").unwrap();
        assert!(CertificateAuthority::load_or_create(directory.path()).is_err());
        let first_root = tempfile::tempdir().unwrap();
        let authority = CertificateAuthority::load_or_create(first_root.path()).unwrap();
        let second_root = tempfile::tempdir().unwrap();
        CertificateAuthority::load_or_create(second_root.path()).unwrap();
        let mixed_root = tempfile::tempdir().unwrap();
        std::fs::copy(
            first_root.path().join("recording-ca.pem"),
            mixed_root.path().join("recording-ca.pem"),
        )
        .unwrap();
        std::fs::copy(
            second_root.path().join("recording-ca.key"),
            mixed_root.path().join("recording-ca.key"),
        )
        .unwrap();
        assert!(CertificateAuthority::load_or_create(mixed_root.path()).is_err());
        let _ = authority.leaf("localhost").unwrap();
    }
}
