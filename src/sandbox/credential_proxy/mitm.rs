//! MITM mode (#1571): a per-task CA, generated on the host when the injector
//! starts, whose private key exists only in this process's memory and is
//! dropped with the injector at task end. The guest only ever receives the CA
//! CERTIFICATE. Leaf certificates are minted on demand, and only for the
//! declared hosts of the task's MITM secrets; the CA itself carries X.509 name
//! constraints restricting it to those hosts, so even a stolen key could not
//! sign a certificate any constraint-checking client would accept for another
//! name.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, ensure};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, KeyPair, KeyUsagePurpose, NameConstraints,
};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

/// Validity of the CA and its leaves. Long enough for a long task; the CA is
/// useless once the injector (and its key) is gone anyway.
const VALIDITY: time::Duration = time::Duration::days(7);

pub(super) struct TaskCa {
    /// Never serialized, logged or written anywhere.
    key: KeyPair,
    cert: rcgen::Certificate,
    pem: String,
    leaves: Mutex<BTreeMap<String, Arc<CertifiedKey>>>,
}

impl TaskCa {
    /// A fresh CA constrained to `hosts` (DNS names, no ports).
    pub(super) fn new(task_id: Option<u64>, hosts: &[String]) -> Result<Self> {
        ensure!(!hosts.is_empty(), "a task CA needs at least one host");
        let key = KeyPair::generate().context("generate the task CA key")?;
        let mut params = CertificateParams::default();
        let mut name = DistinguishedName::new();
        let task = task_id.map_or_else(|| "-".to_owned(), |id| id.to_string());
        name.push(
            DnType::CommonName,
            format!("varda task {task} credential injector CA"),
        );
        name.push(DnType::OrganizationName, "varda (per-task, ephemeral)");
        params.distinguished_name = name;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: hosts
                .iter()
                .map(|host| GeneralSubtree::DnsName(host.clone()))
                .collect(),
            excluded_subtrees: Vec::new(),
        });
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(1);
        params.not_after = now + VALIDITY;
        let cert = params.self_signed(&key).context("sign the task CA")?;
        let pem = cert.pem();
        Ok(Self {
            key,
            cert,
            pem,
            leaves: Mutex::new(BTreeMap::new()),
        })
    }

    /// The CA key's PKCS#8 DER, for tests that prove it is never written out.
    #[cfg(test)]
    pub(super) fn key_der_for_test(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.key.serialize_der())
    }

    /// The CA certificate (PEM) — the only part of the CA the guest receives.
    pub(super) fn cert_pem(&self) -> &str {
        &self.pem
    }

    /// The leaf for `host`, minted on first use and cached for the task.
    fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let mut leaves = self
            .leaves
            .lock()
            .map_err(|_| anyhow!("leaf cache poisoned"))?;
        if let Some(leaf) = leaves.get(host) {
            return Ok(Arc::clone(leaf));
        }
        let key = KeyPair::generate().context("generate a leaf key")?;
        let mut params =
            CertificateParams::new(vec![host.to_owned()]).context("leaf subject name")?;
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, host);
        params.distinguished_name = name;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(1);
        params.not_after = now + VALIDITY;
        let cert = params
            .signed_by(&key, &self.cert, &self.key)
            .context("sign a leaf")?;
        let der = Zeroizing::new(key.serialize_der());
        let signer = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(der.to_vec()),
        ))
        .map_err(|_| anyhow!("load a leaf key"))?;
        let leaf = Arc::new(CertifiedKey::new(
            vec![cert.der().clone(), self.cert.der().clone()],
            signer,
        ));
        leaves.insert(host.to_owned(), Arc::clone(&leaf));
        Ok(leaf)
    }

    /// TLS server config presenting `host`'s leaf, and only to a client whose
    /// SNI names `host`. HTTP/1.1 only (ALPN): the injector speaks no HTTP/2.
    pub(super) fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let leaf = self.leaf(host)?;
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(OneHost {
                host: host.to_owned(),
                leaf,
            }));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

#[derive(Debug)]
struct OneHost {
    host: String,
    leaf: Arc<CertifiedKey>,
}

impl ResolvesServerCert for OneHost {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        hello
            .server_name()
            .filter(|name| name.trim_end_matches('.').eq_ignore_ascii_case(&self.host))
            .map(|_| Arc::clone(&self.leaf))
    }
}

/// The task's placeholder for one MITM secret: `<prefix><64 hex>`, prefix
/// [`DEFAULT_PLACEHOLDER_PREFIX`] unless the secret configures one.
pub(super) fn placeholder(prefix: Option<&str>) -> String {
    format!(
        "{}{}{}",
        prefix.unwrap_or(crate::secrets::DEFAULT_PLACEHOLDER_PREFIX),
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}
