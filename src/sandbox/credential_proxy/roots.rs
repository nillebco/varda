//! System trust anchors for the injector's upstream TLS leg. `SSL_CERT_FILE`
//! wins; otherwise the OS store (macOS System Roots keychain, the Windows
//! LocalMachine ROOT store, or the first distribution CA bundle on Linux/BSD).
//! No user-added roots on macOS or Windows: a credential is only ever sent to
//! an endpoint the machine trusts.

use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};

/// The upstream TLS config, and the same roots as PEM (the public part of the
/// guest's MITM CA bundle).
pub(super) fn system_tls() -> Result<(Arc<ClientConfig>, String)> {
    let certificates = system_certificates()?;
    let pem = to_pem(&certificates);
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(certificates);
    ensure!(
        !roots.is_empty(),
        "no usable system TLS roots for the credential proxy"
    );
    Ok((
        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ),
        pem,
    ))
}

fn to_pem(certificates: &[CertificateDer<'_>]) -> String {
    use base64::Engine as _;
    let mut pem = String::new();
    for certificate in certificates {
        let encoded = base64::engine::general_purpose::STANDARD.encode(certificate.as_ref());
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        for line in encoded.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap_or_default());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    pem
}

fn from_pem(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem)
        .filter_map(Result::ok)
        .collect()
}

fn system_certificates() -> Result<Vec<CertificateDer<'static>>> {
    if let Some(bundle) = std::env::var_os("SSL_CERT_FILE").filter(|path| !path.is_empty()) {
        return Ok(from_pem(
            &std::fs::read(bundle).context("read host SSL_CERT_FILE")?,
        ));
    }
    platform_certificates()
}

#[cfg(target_os = "macos")]
fn platform_certificates() -> Result<Vec<CertificateDer<'static>>> {
    // Export Apple's OS trust anchors from the read-only System Roots keychain.
    let output = std::process::Command::new("/usr/bin/security")
        .args([
            "find-certificate",
            "-a",
            "-p",
            "/System/Library/Keychains/SystemRootCertificates.keychain",
        ])
        .output()
        .context("read macOS System Roots keychain")?;
    ensure!(
        output.status.success(),
        "macOS System Roots keychain export failed"
    );
    Ok(from_pem(&output.stdout))
}

#[cfg(windows)]
fn platform_certificates() -> Result<Vec<CertificateDer<'static>>> {
    // The LocalMachine `ROOT` system store, read-only: the OS-managed trust
    // anchors plus enterprise (GPO) roots, but not the current user's added
    // roots. Windows fills this store lazily (automatic root update), so a
    // rarely used public root may be missing on a fresh host; SSL_CERT_FILE
    // overrides.
    use windows_sys::Win32::Security::Cryptography::{
        CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_LOCAL_MACHINE,
        CertCloseStore, CertEnumCertificatesInStore, CertOpenStore,
    };
    let name: Vec<u16> = "ROOT\0".encode_utf16().collect();
    // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the call.
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG,
            name.as_ptr().cast(),
        )
    };
    ensure!(
        !store.is_null(),
        "open the Windows LocalMachine ROOT certificate store"
    );
    let mut certificates = Vec::new();
    let mut context = std::ptr::null();
    loop {
        // SAFETY: `store` is open; passing the previous context continues the
        // enumeration (and frees it), and a null return ends it.
        context = unsafe { CertEnumCertificatesInStore(store, context) };
        if context.is_null() {
            break;
        }
        // SAFETY: a non-null context points at a valid CERT_CONTEXT whose
        // encoded bytes stay alive until the next enumeration call.
        let encoded = unsafe {
            let context = &*context;
            std::slice::from_raw_parts(context.pbCertEncoded, context.cbCertEncoded as usize)
        };
        certificates.push(CertificateDer::from(encoded.to_vec()));
    }
    // SAFETY: the enumeration ended (context freed); close the store once.
    unsafe { CertCloseStore(store, 0) };
    Ok(certificates)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn platform_certificates() -> Result<Vec<CertificateDer<'static>>> {
    // Distribution-managed system bundles (Debian, Fedora, OpenSUSE, Alpine
    // and FreeBSD). Use the first installed bundle, matching SSL_CERT_FILE.
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
        "/usr/local/share/certs/ca-root-nss.crt",
    ] {
        match std::fs::read(path) {
            Ok(pem) => return Ok(from_pem(&pem)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("read TLS root bundle {path}"));
            }
        }
    }
    anyhow::bail!("no system TLS root bundle found")
}
