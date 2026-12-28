//! This device's identity: a key pair and a self-signed certificate made once and kept in the state folder. The device id is derived
//! from the certificate, so a peer's id can always be checked against the certificate it shows in the TLS handshake: an id can't be
//! claimed, only proven.

use std::io::Read;
use std::path::Path;

use anyhow::Context as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const CERT_FILE: &str = "cert.der";
const KEY_FILE: &str = "key.der";
const MAX_IDENTITY_FILE_BYTES: u64 = 64 * 1024;

pub struct Identity {
    pub cert: CertificateDer<'static>,
    key: Vec<u8>,
    /// SHA-256 of the certificate, lower-case hex (64 characters).
    pub fingerprint: String,
    /// The short form other devices know this one by: the first 20 hex characters of the fingerprint.
    pub id: String,
}

impl Identity {
    /// The identity kept in `dir`, or a new one written there (the folder is made when missing).
    pub fn load_or_create(dir: &Path) -> anyhow::Result<Identity> {
        let (cert_path, key_path) = (dir.join(CERT_FILE), dir.join(KEY_FILE));
        match (
            read_identity_file(&cert_path),
            read_identity_file(&key_path),
        ) {
            (Ok(Some(cert)), Ok(Some(key))) => {
                anyhow::ensure!(
                    !cert.is_empty() && !key.is_empty(),
                    "corrupt identity files in {}: empty certificate or key",
                    dir.display()
                );
                // Verify the stored PKCS#8 private key is parseable instead of returning a broken
                // identity that fails every later TLS handshake.
                let parsed = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone()));
                rustls::crypto::ring::sign::any_supported_type(&parsed).with_context(|| {
                    format!("corrupt private key in {}", key_path.display())
                })?;
                return Ok(Identity::from_parts(CertificateDer::from(cert), key));
            }
            (Ok(None), Ok(None)) => {}
            (Ok(None), Ok(Some(_))) => {
                anyhow::bail!(
                    "incomplete identity in {}: {} is missing while {} exists",
                    dir.display(),
                    cert_path.display(),
                    key_path.display()
                );
            }
            (Ok(Some(_)), Ok(None)) => {
                anyhow::bail!(
                    "incomplete identity in {}: {} is missing while {} exists",
                    dir.display(),
                    key_path.display(),
                    cert_path.display()
                );
            }
            (Err(ce), _) => {
                return Err(ce).with_context(|| format!("cannot read {}", cert_path.display()));
            }
            (_, Err(ke)) => {
                return Err(ke).with_context(|| format!("cannot read {}", key_path.display()));
            }
        }
        std::fs::create_dir_all(dir).with_context(|| format!("cannot make {}", dir.display()))?;
        let key = rcgen::KeyPair::generate().context("cannot make a key")?;
        let params = rcgen::CertificateParams::new(vec!["rustyfiles".to_string()])
            .context("certificate parameters")?;
        let cert = params
            .self_signed(&key)
            .context("cannot sign the certificate")?;
        let (cert, key) = (cert.der().clone(), key.serialize_der());
        crate::trust::atomic_write_bytes_nofollow_private(&key_path, &key)
            .with_context(|| format!("cannot write {}", key_path.display()))?;
        crate::trust::atomic_write_bytes_nofollow_private(&cert_path, cert.as_ref())
            .with_context(|| format!("cannot write {}", cert_path.display()))?;
        Ok(Identity::from_parts(cert, key))
    }

    fn from_parts(cert: CertificateDer<'static>, key: Vec<u8>) -> Identity {
        let fingerprint = fingerprint(&cert);
        let id = id_of(&fingerprint);
        Identity {
            cert,
            key,
            fingerprint,
            id,
        }
    }

    pub fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()))
    }
}

fn read_identity_file(path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
    match crate::trust::open_regular_read_nofollow(path) {
        Ok(file) => {
            let mut buf = Vec::new();
            file.take(MAX_IDENTITY_FILE_BYTES.saturating_add(1))
                .read_to_end(&mut buf)?;
            anyhow::ensure!(
                buf.len() as u64 <= MAX_IDENTITY_FILE_BYTES,
                "identity file {} exceeds maximum size",
                path.display()
            );
            Ok(Some(buf))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// SHA-256 of a certificate, lower-case hex.
pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, cert.as_ref());
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// The device id for a fingerprint.
pub fn id_of(fingerprint: &str) -> String {
    fingerprint.chars().take(20).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_identity_is_made_once_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let a = super::Identity::load_or_create(dir.path()).unwrap();
        let b = super::Identity::load_or_create(dir.path()).unwrap();
        assert_eq!(a.fingerprint, b.fingerprint);
        assert_eq!(a.id.len(), 20);
        assert_eq!(super::fingerprint(&a.cert), a.fingerprint);
    }

    #[test]
    fn partial_or_corrupt_identity_is_never_silently_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let a = super::Identity::load_or_create(dir.path()).unwrap();
        let orig_cert = std::fs::read(dir.path().join("cert.der")).unwrap();
        let orig_key = std::fs::read(dir.path().join("key.der")).unwrap();

        // Missing cert while key exists must fail instead of rotating identity.
        std::fs::remove_file(dir.path().join("cert.der")).unwrap();
        assert!(super::Identity::load_or_create(dir.path()).is_err());
        assert_eq!(std::fs::read(dir.path().join("key.der")).unwrap(), orig_key);

        // Corrupt key bytes must fail instead of returning an unusable identity or overwriting.
        std::fs::write(dir.path().join("cert.der"), &orig_cert).unwrap();
        std::fs::write(dir.path().join("key.der"), b"not-valid-pkcs8").unwrap();
        assert!(super::Identity::load_or_create(dir.path()).is_err());
        assert_eq!(
            std::fs::read(dir.path().join("key.der")).unwrap(),
            b"not-valid-pkcs8"
        );
        assert_eq!(
            std::fs::read(dir.path().join("cert.der")).unwrap(),
            orig_cert
        );
        let _ = a;
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_identity_file_errors_instead_of_clobbering() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let a = super::Identity::load_or_create(dir.path()).unwrap();
        let key_path = dir.path().join("key.der");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let res = super::Identity::load_or_create(dir.path());
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(res.is_err());
        let b = super::Identity::load_or_create(dir.path()).unwrap();
        assert_eq!(a.fingerprint, b.fingerprint);
    }
}
