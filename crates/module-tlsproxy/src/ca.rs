//! The proxy's own certificate authority: made on this computer at the first start, its key kept
//! like scribed's other secrets (readable by scribed only), and the short-lived certificates it
//! signs for the hosts that are decrypted. Nothing trusts it until the user says so.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use scribe_secrets::{SecretError, SecretRef};

/// The authority's key and certificate in `data_dir`.
pub const KEY_FILE: &str = "tlsproxy_ca.key";
pub const CERT_FILE: &str = "tlsproxy_ca.pem";

const DAY: Duration = Duration::from_secs(86_400);
/// How long the authority lasts, and a host's certificate.
pub const CA_LIFE: Duration = Duration::from_secs(730 * 86_400);
const LEAF_LIFE: Duration = Duration::from_secs(7 * 86_400);
/// A host's certificate is made anew after this.
const LEAF_USE: Duration = Duration::from_secs(3 * 86_400);
/// Certificates kept ready.
const MAX_LEAVES: usize = 512;

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    /// The certificate as PEM, to give to programs.
    pem: String,
    /// The certificate was made just now.
    pub fresh: bool,
    leaf_key: KeyPair,
    leaves: Mutex<HashMap<String, (SystemTime, Arc<rustls::ServerConfig>)>>,
}

fn date(t: SystemTime) -> Result<time::OffsetDateTime, String> {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    time::OffsetDateTime::from_unix_timestamp(secs as i64).map_err(|e| e.to_string())
}

fn params(key: &KeyPair) -> CertificateParams {
    let mut p = CertificateParams::default();
    // Which one it is, when a computer has seen several.
    let digest = ring::digest::digest(&ring::digest::SHA256, key.public_key_raw());
    let id: String = digest.as_ref()[..3]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name
        .push(DnType::CommonName, format!("scribe TLS proxy {id}"));
    // It signs certificates of hosts only, never of another authority.
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p
}

impl Ca {
    /// The authority kept in `dir`, or a new one; without `dir` (tests) it is not kept.
    pub fn open(dir: Option<&Path>, now: SystemTime) -> Result<Self, String> {
        let Some(dir) = dir else {
            let key = KeyPair::generate().map_err(|e| e.to_string())?;
            let pem = certificate(&key, now)?;
            return Self::with(key, pem, true);
        };
        let (key_ref, cert) = (SecretRef::File(dir.join(KEY_FILE)), dir.join(CERT_FILE));
        let key = match scribe_secrets::read(&key_ref) {
            Ok(secret) => {
                let text = std::str::from_utf8(secret.expose()).map_err(|e| e.to_string())?;
                KeyPair::from_pem(text).map_err(|e| format!("{key_ref}: {e}"))?
            }
            Err(SecretError::NotFound(_)) => {
                let key = KeyPair::generate().map_err(|e| e.to_string())?;
                scribe_secrets::store(&key_ref, key.serialize_pem().as_bytes())
                    .map_err(|e| e.to_string())?;
                // The certificate of a key that is gone is of no use.
                match std::fs::remove_file(&cert) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        return Err(format!("{}: {e}", cert.display()))
                    }
                    _ => {}
                }
                key
            }
            Err(e) => return Err(e.to_string()),
        };
        let (pem, fresh) = match std::fs::read_to_string(&cert) {
            Ok(pem) => (pem, false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let pem = certificate(&key, now)?;
                std::fs::write(&cert, &pem).map_err(|e| format!("{}: {e}", cert.display()))?;
                (pem, true)
            }
            Err(e) => return Err(format!("{}: {e}", cert.display())),
        };
        Self::with(key, pem, fresh)
    }

    fn with(key: KeyPair, pem: String, fresh: bool) -> Result<Self, String> {
        Ok(Self {
            issuer: Issuer::new(params(&key), key),
            pem,
            fresh,
            leaf_key: KeyPair::generate().map_err(|e| e.to_string())?,
            leaves: Mutex::default(),
        })
    }

    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// The TLS settings the proxy answers with as `host` (a name or an IP address).
    pub fn server(&self, host: &str, now: SystemTime) -> Result<Arc<rustls::ServerConfig>, String> {
        let mut leaves = self.leaves.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((made, config)) = leaves.get(host) {
            if now.duration_since(*made).is_ok_and(|age| age < LEAF_USE) {
                return Ok(config.clone());
            }
        }
        let mut p = CertificateParams::new(vec![host.to_owned()]).map_err(|e| e.to_string())?;
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.not_before = date(now - DAY)?;
        p.not_after = date(now + LEAF_LIFE)?;
        p.use_authority_key_identifier_extension = true;
        // Without one rcgen derives it from the key, the same for every host; browsers refuse two
        // certificates of one authority with one number.
        let mut serial = [0u8; 16];
        SystemRandom::new()
            .fill(&mut serial)
            .map_err(|_| "no random bytes available")?;
        serial[0] = serial[0] & 0x7f | 0x40;
        p.serial_number = Some(serial.to_vec().into());
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = p
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(|e| e.to_string())?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        let chain: Vec<CertificateDer<'static>> = vec![cert.der().clone()];
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| e.to_string())?;
        config.alpn_protocols = vec![crate::proxy::ALPN.to_vec()];
        let config = Arc::new(config);
        if leaves.len() >= MAX_LEAVES {
            leaves.clear();
        }
        leaves.insert(host.to_owned(), (now, config.clone()));
        Ok(config)
    }
}

fn certificate(key: &KeyPair, now: SystemTime) -> Result<String, String> {
    let mut p = params(key);
    p.not_before = date(now - DAY)?;
    p.not_after = date(now + CA_LIFE)?;
    let cert = p.self_signed(key).map_err(|e| e.to_string())?;
    Ok(cert.pem())
}
