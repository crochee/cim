//! Root CA + intermediate certificate lifecycle (reconcile.md §5).
//!
//! The operator runs an internal PKI: the root CA's **private key
//! never leaves the operator process**, while the intermediate is
//! surfaced via a Kubernetes `Secret` that the cim-web Pod mounts.
//!
//! This module is the **pure-function** layer — it takes typed
//! inputs and returns the bytes (PEM-encoded) and metadata (serial,
//! not_after, owner reference) the caller needs to upsert the
//! corresponding `Secret`. The IO side (apply via `Api::patch`)
//! lives in [`crate::controllers`].
//!
//! Implementation notes:
//! - We use [`openssl`] (vendored) for both EC P-256 generation and
//!   PEM parsing.
//! - The root private key never leaves this process: it is stored
//!   in `Secret.data["tls.key"]` only for cross-replica handoff
//!   and read on operator restart, never mounted into a Pod.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use openssl::{
    asn1::{Asn1Time, Asn1TimeRef},
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{
        extension::{BasicConstraints, KeyUsage, SubjectKeyIdentifier},
        X509Builder, X509NameBuilder, X509,
    },
};
use thiserror::Error;

/// Annotation key for the root CA's next-issued serial number.
pub const CA_SERIAL_ANNOTATION: &str = "cim.crochee.io/ca-serial";

/// Annotation key for the intermediate cert's TLS version — bumps
/// on every renewal so the web Deployment's pod template is patched
/// to trigger a rolling restart.
pub const TLS_VERSION_ANNOTATION: &str = "cim.crochee.io/tls-version";

const ROOT_CA_VALIDITY: Duration = Duration::from_secs(60 * 60 * 24 * 365 * 10);
const DEFAULT_INTERMEDIATE_VALIDITY: Duration =
    Duration::from_secs(60 * 60 * 24 * 90);
const DEFAULT_RENEW_BEFORE: Duration = Duration::from_secs(60 * 60 * 24 * 30);

/// Errors emitted by the CA / TLS reconciler.
#[derive(Debug, Error)]
pub enum CertError {
    /// The input spec was invalid (empty CN, negative validity, ...).
    #[error("invalid spec: {0}")]
    InvalidSpec(String),
    /// `openssl` failed to build / parse a cert.
    #[error("openssl: {0}")]
    Openssl(String),
}

/// Render an [`openssl::error::ErrorStack`] into a single-line
/// description — [`openssl::error::ErrorStack::to_string`] is empty,
/// so without this helper `CertError::Openssl("OpenSSL error")` is
/// all the caller learns.
fn render_stack(stack: &openssl::error::ErrorStack) -> String {
    let errors = stack.errors();
    if errors.is_empty() {
        return "unknown openssl failure".to_string();
    }
    let mut out = String::new();
    for (i, e) in errors.iter().enumerate() {
        if i > 0 {
            out.push_str(" | ");
        }
        let reason = e.reason().unwrap_or("<no reason>");
        let code = e.code();
        out.push_str(&format!("{code:?}/{reason}"));
    }
    out
}
/// Convert an ASN.1 time to a Unix timestamp. The openssl crate's
/// `Display` impl renders the legacy `Jan  1 00:00:00 2030 GMT`
/// format which `ASN1_TIME_set_string` rejects on openssl >=1.1.1;
/// we round-trip via `ASN1_TIME_diff` against `Asn1Time::from_unix`
/// to convert a difference in days/seconds back to an absolute
/// Unix timestamp.
fn asn1_to_unix(t: &Asn1TimeRef) -> Result<i64, CertError> {
    // `now` at second precision — diff gives a relative delta
    // anchored on this instant.
    let now = chrono::Utc::now().timestamp();
    let now_asn1 = Asn1Time::from_unix(now)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let diff = t
        .diff(&now_asn1)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    // `diff` returns `compare - self`; here `compare = now` and
    // `self = t`, so `delta = now - t`. Therefore `t = now - delta`.
    let delta = i64::from(diff.days) * 86_400 + i64::from(diff.secs);
    Ok(now - delta)
}
/// The desired intermediate cert configuration extracted from
/// `spec.web.tls`.
pub struct IntermediateTlsSpec {
    /// Subject CN — falls back to `spec.web.ingress.host` when blank.
    pub common_name: String,
    /// Additional DNS / IP SAN entries.
    pub sans: Vec<String>,
    /// Total validity window in seconds.
    pub validity_seconds: u32,
    /// Renew this many seconds before `not_after`.
    pub renew_before_seconds: u32,
}

impl IntermediateTlsSpec {
    /// Build from raw `spec.web.tls` plus the ingress host (used as
    /// the default CN).
    pub fn from_spec(
        common_name: &str,
        sans: &[String],
        intermediate_cert_validity_seconds: u32,
        renew_before_seconds: u32,
        ingress_host: &str,
    ) -> Self {
        let cn = if common_name.is_empty() {
            ingress_host.to_string()
        } else {
            common_name.to_string()
        };
        Self {
            common_name: cn,
            sans: sans.to_vec(),
            validity_seconds: intermediate_cert_validity_seconds,
            renew_before_seconds,
        }
    }
}

/// Bytes of a generated PEM-encoded cert pair.
pub struct PemCertKeyPair {
    /// PEM-encoded certificate.
    pub cert_pem: String,
    /// PEM-encoded private key.
    pub key_pem: String,
    /// `not_after` timestamp (for storage as Secret annotation).
    pub not_after: DateTime<Utc>,
}

/// A freshly minted root CA bundle — the operator stores the
/// `cert_pem`/`key_pem` in the root Secret.
pub struct RootCaBundle {
    /// Root cert PEM.
    pub cert_pem: String,
    /// Root key PEM — **never** mounted into a Pod.
    pub key_pem: String,
    /// `not_after` for the root cert.
    pub not_after: DateTime<Utc>,
}

/// Generate a self-signed EC P-256 root CA valid for 10 years.
pub fn generate_root_ca(_serial: u64) -> Result<RootCaBundle, CertError> {
    let (cert, key_pem) = build_self_signed(
        "CN=Crochee Internal Root CA",
        ROOT_CA_VALIDITY.as_secs(),
        true,
        &[],
    )?;
    let not_after = cert_not_after(&cert)?;
    let cert_pem = pem_encode(&cert);
    Ok(RootCaBundle {
        cert_pem,
        key_pem,
        not_after,
    })
}

/// Rebuild a [`RootCaBundle`] from PEM material loaded out of the
/// root Secret on operator restart — the operator must reuse the
/// existing root (continuity) instead of re-deriving one.
pub fn root_bundle_from_secret(
    cert_pem: &str,
    key_pem: &str,
) -> Result<RootCaBundle, CertError> {
    let cert = X509::from_pem(cert_pem.as_bytes())
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    PKey::private_key_from_pem(key_pem.as_bytes())
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let not_after = cert_not_after(&cert)?;
    Ok(RootCaBundle {
        cert_pem: cert_pem.to_string(),
        key_pem: key_pem.to_string(),
        not_after,
    })
}

/// Generate an intermediate cert using the supplied PEMs of the root
/// CA. The root key is consumed only inside this function (no
/// lifetimes escape — the caller must persist the root in its
/// Secret).
pub fn generate_intermediate_with_root(
    spec: &IntermediateTlsSpec,
    root: &RootCaBundle,
) -> Result<PemCertKeyPair, CertError> {
    if spec.common_name.is_empty() {
        return Err(CertError::InvalidSpec(
            "common_name must not be empty".to_string(),
        ));
    }

    let root_cert = X509::from_pem(root.cert_pem.as_bytes())
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let root_key = PKey::private_key_from_pem(root.key_pem.as_bytes())
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;

    let san_dns: Vec<String> = std::iter::once(spec.common_name.clone())
        .chain(spec.sans.iter().cloned())
        .collect();

    let (cert, key_pem) = build_signed(
        &format!("CN={}", spec.common_name),
        spec.validity_seconds,
        &root_cert,
        &root_key,
        false,
        &san_dns,
    )?;
    let not_after = cert_not_after(&cert)?;
    Ok(PemCertKeyPair {
        cert_pem: pem_encode(&cert),
        key_pem,
        not_after,
    })
}

/// Decide whether the supplied `not_after` is within the renewal
/// window of "now + renew_before_seconds" given `renew_before_seconds`.
pub fn should_renew(
    not_after: DateTime<Utc>,
    renew_before_seconds: u32,
) -> bool {
    Utc::now()
        >= not_after - chrono::Duration::seconds(renew_before_seconds as i64)
}

/// Default 90-day intermediate validity.
pub fn default_intermediate_validity() -> Duration {
    DEFAULT_INTERMEDIATE_VALIDITY
}

/// Default 30-day renew-before window.
pub fn default_renew_before() -> Duration {
    DEFAULT_RENEW_BEFORE
}

/// Build the k8s `Secret` payload the operator writes for the root
/// CA bundle. `tls.key` is intentionally kept here for cross-replica
/// handoff; no Pod mounts this Secret.
pub fn desired_root_secret(
    name: &str,
    namespace: &str,
    owner: k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference,
    bundle: &RootCaBundle,
) -> Secret {
    let mut annotations = BTreeMap::new();
    annotations.insert(CA_SERIAL_ANNOTATION.to_string(), "1".to_string());
    let mut data = BTreeMap::new();
    for (k, v) in [
        ("tls.crt", bundle.cert_pem.as_bytes()),
        ("tls.key", bundle.key_pem.as_bytes()),
        ("ca.crt", bundle.cert_pem.as_bytes()),
    ] {
        data.insert(k.to_string(), k8s_openapi::ByteString(v.to_vec()));
    }
    Secret {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(namespace.to_string()),
            owner_references: Some(vec![owner]),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        type_: Some("Opaque".to_string()),
        data: Some(data),
        ..Secret::default()
    }
}

/// Build the k8s `Secret` payload the operator writes for the
/// intermediate cert. Pods mount this with `defaultMode: 0o444`.
pub fn desired_intermediate_secret(
    name: &str,
    namespace: &str,
    owner: k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference,
    pair: &PemCertKeyPair,
) -> Secret {
    let mut data = BTreeMap::new();
    for (k, v) in [
        ("tls.crt", pair.cert_pem.as_bytes()),
        ("tls.key", pair.key_pem.as_bytes()),
    ] {
        data.insert(k.to_string(), k8s_openapi::ByteString(v.to_vec()));
    }
    Secret {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(namespace.to_string()),
            owner_references: Some(vec![owner]),
            ..ObjectMeta::default()
        },
        type_: Some("kubernetes.io/tls".to_string()),
        data: Some(data),
        ..Secret::default()
    }
}

// --- internals -------------------------------------------------------------

fn build_self_signed(
    subject_dn: &str,
    validity_seconds: u64,
    is_ca: bool,
    san_dns: &[String],
) -> Result<(X509, String), CertError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let key = EcKey::generate(&group)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let pkey = PKey::from_ec_key(key)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let key_pem = String::from_utf8(
        pkey.private_key_to_pem_pkcs8()
            .map_err(|e| CertError::Openssl(render_stack(&e)))?,
    )
    .map_err(|e| CertError::InvalidSpec(format!("key pem utf8: {e}")))?;

    let mut builder =
        X509Builder::new().map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .set_version(2)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let serial = openssl::bn::BigNum::from_u32(1)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let serial = openssl::asn1::Asn1Integer::from_bn(&serial)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .set_serial_number(&serial)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;

    let name = parse_dn(subject_dn)?;
    let issuer = parse_dn(subject_dn)?;
    builder
        .set_subject_name(&name)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .set_issuer_name(&issuer)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;

    let not_before = Asn1Time::days_from_now(0)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let not_after = Asn1Time::from_unix(
        chrono::Utc::now().timestamp() + validity_seconds as i64,
    )
    .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .set_not_before(&not_before)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .set_not_after(&not_after)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;

    builder
        .set_pubkey(&pkey)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;

    add_extensions(&mut builder, is_ca, san_dns)?;
    builder
        .sign(&pkey, MessageDigest::sha256())
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let cert = builder.build();
    Ok((cert, key_pem))
}

fn build_signed(
    subject_dn: &str,
    validity_seconds: u32,
    issuer_cert: &X509,
    issuer_key: &PKey<openssl::pkey::Private>,
    is_ca: bool,
    san_dns: &[String],
) -> Result<(X509, String), CertError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let key = EcKey::generate(&group)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let pkey = PKey::from_ec_key(key)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let key_pem = String::from_utf8(
        pkey.private_key_to_pem_pkcs8()
            .map_err(|e| CertError::Openssl(render_stack(&e)))?,
    )
    .map_err(|e| CertError::InvalidSpec(format!("key pem utf8: {e}")))?;

    let mut builder =
        X509Builder::new().map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .set_version(2)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let serial = openssl::bn::BigNum::from_u32(rand_serial_u32())
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let serial = openssl::asn1::Asn1Integer::from_bn(&serial)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .set_serial_number(&serial)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;

    let subject = parse_dn(subject_dn)?;
    let issuer_name = issuer_cert
        .subject_name()
        .to_owned()
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .set_subject_name(&subject)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .set_issuer_name(&issuer_name)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;

    let not_before = Asn1Time::days_from_now(0)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let not_after = Asn1Time::from_unix(
        chrono::Utc::now().timestamp() + i64::from(validity_seconds),
    )
    .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .set_not_before(&not_before)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .set_not_after(&not_after)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;

    builder
        .set_pubkey(&pkey)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;

    add_extensions(&mut builder, is_ca, san_dns)?;
    builder
        .sign(issuer_key, MessageDigest::sha256())
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    let cert = builder.build();
    Ok((cert, key_pem))
}

fn add_extensions(
    builder: &mut X509Builder,
    is_ca: bool,
    san_dns: &[String],
) -> Result<(), CertError> {
    let bc = BasicConstraints::new()
        .critical()
        .ca()
        .pathlen(0)
        .build()
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    builder
        .append_extension(bc)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;

    let ku = if is_ca {
        KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()
            .map_err(|e| CertError::Openssl(render_stack(&e)))?
    } else {
        KeyUsage::new()
            .critical()
            .digital_signature()
            .key_encipherment()
            .build()
            .map_err(|e| CertError::Openssl(render_stack(&e)))?
    };
    builder
        .append_extension(ku)
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;

    // Extensions that need an `X509v3Context` borrow `builder`
    // immutably; build them in a block and append once the borrow
    // ends (the borrow checker rejects appending while `ctx` lives).
    let mut pending: Vec<openssl::x509::X509Extension> = Vec::new();
    {
        let ctx = builder.x509v3_context(None, None);
        let skids = SubjectKeyIdentifier::new()
            .build(&ctx)
            .map_err(|e| CertError::Openssl(render_stack(&e)))?;
        pending.push(skids);
        for dns in san_dns {
            let ext = openssl::x509::extension::SubjectAlternativeName::new()
                .dns(dns)
                .build(&ctx)
                .map_err(|e| CertError::Openssl(render_stack(&e)))?;
            pending.push(ext);
        }
    }
    for ext in pending {
        builder
            .append_extension(ext)
            .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    }
    Ok(())
}

fn parse_dn(dn: &str) -> Result<openssl::x509::X509Name, CertError> {
    let mut builder = X509NameBuilder::new()
        .map_err(|e| CertError::Openssl(render_stack(&e)))?;
    for token in dn.split(',') {
        let token = token.trim();
        if let Some((k, v)) = token.split_once('=') {
            builder
                .append_entry_by_text(k.trim(), v.trim())
                .map_err(|e| CertError::Openssl(render_stack(&e)))?;
        }
    }
    Ok(builder.build())
}

fn cert_not_after(cert: &X509) -> Result<DateTime<Utc>, CertError> {
    let ts = asn1_to_unix(cert.not_after())?;
    DateTime::<Utc>::from_timestamp(ts, 0).ok_or_else(|| {
        CertError::InvalidSpec("cert not_after out of range".to_string())
    })
}

fn pem_encode(cert: &X509) -> String {
    String::from_utf8_lossy(&cert.to_pem().unwrap_or_default()).into_owned()
}

fn rand_serial_u32() -> u32 {
    use rand::Rng;
    let mut rng = rand::rng();
    let mut buf = [0u8; 4];
    rng.fill_bytes(&mut buf);
    let mut v = u32::from_le_bytes(buf);
    if v == 0 {
        v = 1;
    }
    v & 0x7FFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_ca_generates_non_empty_pem() {
        let bundle = generate_root_ca(1).expect("root");
        assert!(bundle.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(bundle.key_pem.contains("PRIVATE KEY"));
        assert!(!bundle.cert_pem.is_empty());
        assert!(!bundle.key_pem.is_empty());
    }

    #[test]
    fn intermediate_signed_by_root_verifies() {
        let root = generate_root_ca(1).expect("root");
        let spec = IntermediateTlsSpec::from_spec(
            "cim.example.com",
            &["api.cim.example.com".to_string()],
            3_600,
            1_800,
            "cim.example.com",
        );
        let pair = generate_intermediate_with_root(&spec, &root)
            .expect("intermediate");
        let cert = X509::from_pem(pair.cert_pem.as_bytes()).expect("cert pem");
        let root_cert =
            X509::from_pem(root.cert_pem.as_bytes()).expect("root pem");
        let subject = cert.subject_name();
        let mut entries = subject.entries();
        let cn = entries
            .find(|e| e.object().nid() == Nid::COMMONNAME)
            .expect("cn");
        assert_eq!(cn.data().as_slice(), b"cim.example.com");
        assert!(cert.verify(&root_cert.public_key().unwrap()).is_ok());
    }

    #[test]
    fn intermediate_rejects_empty_cn() {
        let root = generate_root_ca(1).expect("root");
        let mut spec = IntermediateTlsSpec::from_spec(
            "fallback.example.com",
            &[],
            3_600,
            1_800,
            "fallback.example.com",
        );
        spec.common_name = "".into();
        let err = generate_intermediate_with_root(&spec, &root)
            .err()
            .expect("err");
        assert!(matches!(err, CertError::InvalidSpec(_)));
    }

    #[test]
    fn should_renew_within_window() {
        let soon = Utc::now() + chrono::Duration::seconds(60);
        assert!(should_renew(soon, 600));
        let far = Utc::now() + chrono::Duration::days(60);
        assert!(!should_renew(far, 600));
    }

    #[test]
    fn desired_root_secret_has_annotations() {
        let bundle = generate_root_ca(1).expect("root");
        let owner =
            k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference {
                api_version: "cloud.crochee.io/v1alpha1".to_string(),
                kind: "Cim".to_string(),
                name: "cim".to_string(),
                uid: "uid".to_string(),
                controller: Some(true),
                block_owner_deletion: Some(true),
            };
        let sec = desired_root_secret(
            "cim-web-root-ca",
            "cim-system",
            owner.clone(),
            &bundle,
        );
        assert_eq!(sec.type_, Some("Opaque".to_string()));
        let annotations = sec.metadata.annotations.unwrap();
        assert_eq!(
            annotations.get(CA_SERIAL_ANNOTATION),
            Some(&"1".to_string())
        );
        let data = sec.data.unwrap();
        assert!(data.contains_key("tls.crt"));
        assert!(data.contains_key("tls.key"));
    }
}
