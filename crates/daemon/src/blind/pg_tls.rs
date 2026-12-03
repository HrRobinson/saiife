//! TLS for a Postgres source on another host (plan 55, R55-1..R55-4): a
//! `tokio_postgres` TLS connector over the daemon's rustls. Its roots are
//! the certificates of the admin's CA file only (never the system's); the
//! name checked is the policy's `server_name` or the host; the stream
//! reports `tls-server-end-point` so `ChannelBinding::Require` logs in with
//! SCRAM-SHA-256-PLUS.
//!
//! Errors are fixed texts. What failed is read from the connector's own
//! record ([`TlsOutcome`]), never from a library's message.

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use std::future::Future;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};

/// The server's chain does not verify to the CA file, or its name does not
/// match.
pub const TLS_UNTRUSTED: &str = "the database's TLS certificate is not trusted \
     (check [blind.dataset] tls.ca_file and the host name)";
/// The server answered the TLS request with no.
pub const TLS_REFUSED: &str = "the database does not accept TLS";
/// The server cannot log in with SCRAM-SHA-256-PLUS.
pub const CB_REFUSED: &str =
    "the database cannot bind the login to TLS (it needs SCRAM-SHA-256-PLUS)";
/// The CA file is missing, unsafe (locked mode), too big, or holds no
/// usable certificate.
pub const CA_BAD: &str = "tls.ca_file is not a usable CA file";

/// The largest CA file read.
pub const CA_MAX_BYTES: u64 = 64 * 1024;
/// The most certificates a CA file may hold.
pub const CA_MAX_CERTS: usize = 32;

/// A Postgres source's TLS settings, as the daemon uses them (the policy's
/// `tls` table maps onto this).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgTlsOpts {
    /// The admin's CA file (absolute): the only roots trusted.
    pub ca_file: PathBuf,
    /// The name the server's certificate must carry; the host when `None`.
    pub server_name: Option<String>,
}

/// Whether `p` is a regular file whose path is root-owned and writable by
/// no one else, every parent included.
fn root_owned_file(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())
        && saiife_system::fsops::root_owned_chain(p).is_ok()
}

/// The certificates of the CA file at `path` (absolute), read now: at most
/// [`CA_MAX_BYTES`] and [`CA_MAX_CERTS`], at least one. In locked mode the
/// file must be root-owned and writable by root only (R55-3).
pub fn load_ca(path: &Path, locked: bool) -> Result<RootCertStore, &'static str> {
    if !path.is_absolute() || (locked && !root_owned_file(path)) {
        return Err(CA_BAD);
    }
    // Never open a FIFO or a device (an open could block): a regular file
    // only, checked before the open and again on the open file.
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return Err(CA_BAD);
    }
    // Locked: never through a symlink, and the open file itself is root's
    // and writable by root only (on top of the path check above).
    let mut flags = rustix::fs::OFlags::NONBLOCK;
    if locked {
        flags |= rustix::fs::OFlags::NOFOLLOW;
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
        .map_err(|_| CA_BAD)?;
    let m = f.metadata().map_err(|_| CA_BAD)?;
    if !m.is_file() || m.len() > CA_MAX_BYTES {
        return Err(CA_BAD);
    }
    if locked && (m.uid() != 0 || m.mode() & 0o022 != 0) {
        return Err(CA_BAD);
    }
    let mut buf = Vec::new();
    f.take(CA_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| CA_BAD)?;
    if buf.len() as u64 > CA_MAX_BYTES {
        return Err(CA_BAD);
    }
    let mut roots = RootCertStore::empty();
    for (n, cert) in CertificateDer::pem_slice_iter(&buf).enumerate() {
        let cert = cert.map_err(|_| CA_BAD)?;
        if n >= CA_MAX_CERTS {
            return Err(CA_BAD);
        }
        roots.add(cert).map_err(|_| CA_BAD)?;
    }
    if roots.is_empty() {
        return Err(CA_BAD);
    }
    Ok(roots)
}

/// How far the connector got, as it recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsOutcome {
    /// No handshake began: the server did not answer the TLS request with
    /// yes (or the connection failed before).
    NotStarted,
    /// The handshake began and did not finish (no answer in time, a
    /// protocol error).
    Started,
    /// The server's certificate did not verify (chain or name).
    Untrusted,
    /// The handshake finished: the server is the one the CA file vouches
    /// for.
    Verified,
}

/// The connector: a client config whose roots are the CA file's only, and
/// the name to check. A clone shares the [`TlsOutcome`] record.
#[derive(Clone)]
pub struct PgTls {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    outcome: Arc<Mutex<TlsOutcome>>,
}

impl std::fmt::Debug for PgTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgTls")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl PgTls {
    /// TLS 1.2 or 1.3 (rustls defaults, ring) trusting `ca` only, for a
    /// server whose certificate names `server_name` (a DNS name or an IP).
    pub fn new(ca: RootCertStore, server_name: &str) -> Result<PgTls, &'static str> {
        if ca.is_empty() {
            return Err(CA_BAD);
        }
        let name = ServerName::try_from(server_name.to_string()).map_err(|_| TLS_UNTRUSTED)?;
        let config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| TLS_UNTRUSTED)?
                .with_root_certificates(ca)
                .with_no_client_auth();
        Ok(PgTls {
            config: Arc::new(config),
            name,
            outcome: Arc::new(Mutex::new(TlsOutcome::NotStarted)),
        })
    }

    /// What the last connect through this connector (or a clone) recorded.
    pub fn outcome(&self) -> TlsOutcome {
        *self.outcome.lock().unwrap_or_else(|p| p.into_inner())
    }
}

fn record(slot: &Mutex<TlsOutcome>, o: TlsOutcome) {
    *slot.lock().unwrap_or_else(|p| p.into_inner()) = o;
}

/// The connector's error: fixed, so nothing of a library's text travels.
#[derive(Debug)]
pub struct TlsFail;

impl std::fmt::Display for TlsFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the TLS handshake failed")
    }
}

impl std::error::Error for TlsFail {}

impl<S> MakeTlsConnect<S> for PgTls
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type TlsConnect = PgTls;
    type Error = TlsFail;

    /// The name checked is the connector's own (the policy's), not the
    /// `domain` tokio-postgres passes. Called once per address tried, so
    /// the record starts over: the outcome is the last attempt's, as the
    /// error tokio-postgres returns is. tokio-postgres calls it only after
    /// a TCP connect succeeded, so when a later address fails at TCP the
    /// record is still an earlier address's: the text may then name the
    /// wrong cause, but it is always a refusal.
    fn make_tls_connect(&mut self, _domain: &str) -> Result<PgTls, TlsFail> {
        record(&self.outcome, TlsOutcome::NotStarted);
        Ok(self.clone())
    }
}

impl<S> TlsConnect<S> for PgTls
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type Error = TlsFail;
    type Future = Pin<Box<dyn Future<Output = Result<PgTlsStream<S>, TlsFail>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            record(&self.outcome, TlsOutcome::Started);
            let conn = tokio_rustls::TlsConnector::from(Arc::clone(&self.config));
            match conn.connect(self.name.clone(), stream).await {
                Ok(tls) => {
                    let end_point = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .and_then(|leaf| tls_server_end_point(leaf));
                    record(&self.outcome, TlsOutcome::Verified);
                    Ok(PgTlsStream {
                        inner: tls,
                        end_point,
                    })
                }
                Err(e) => {
                    let untrusted = e
                        .get_ref()
                        .and_then(|i| i.downcast_ref::<rustls::Error>())
                        .is_some_and(|r| {
                            matches!(
                                r,
                                rustls::Error::InvalidCertificate(_)
                                    | rustls::Error::NoCertificatesPresented
                            )
                        });
                    if untrusted {
                        record(&self.outcome, TlsOutcome::Untrusted);
                    }
                    Err(TlsFail)
                }
            }
        })
    }
}

/// A verified TLS session with the server, and its `tls-server-end-point`.
pub struct PgTlsStream<S> {
    inner: tokio_rustls::client::TlsStream<S>,
    /// `None` when the certificate's signature names no usable hash: no
    /// channel binding, so `ChannelBinding::Require` refuses the login.
    end_point: Option<Vec<u8>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for PgTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for PgTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for PgTlsStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        match &self.end_point {
            Some(h) => ChannelBinding::tls_server_end_point(h.clone()),
            None => ChannelBinding::none(),
        }
    }
}

/// One DER element: its tag, its contents and what follows it.
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |a, &d| (a << 8) | usize::from(d));
        (len, &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The certificate's signatureAlgorithm OID (its DER contents).
fn signature_oid(cert: &[u8]) -> Option<&[u8]> {
    const SEQ: u8 = 0x30;
    const OID: u8 = 0x06;
    let (SEQ, body, _) = der(cert)? else {
        return None;
    };
    let (SEQ, _tbs, rest) = der(body)? else {
        return None;
    };
    let (SEQ, alg, _) = der(rest)? else {
        return None;
    };
    let (OID, oid, _) = der(alg)? else {
        return None;
    };
    Some(oid)
}

/// The `tls-server-end-point` channel binding of a certificate (RFC 5929
/// §4.1): the hash of its DER with its signature's hash function, SHA-256
/// for MD5 and SHA-1. `None` for a signature without a single hash
/// (Ed25519, RSA-PSS) or a certificate that does not parse.
pub fn tls_server_end_point(cert: &[u8]) -> Option<Vec<u8>> {
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
    const ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04];
    enum H {
        S224,
        S256,
        S384,
        S512,
    }
    let oid = signature_oid(cert)?;
    let h = if let Some(r) = oid.strip_prefix(RSA) {
        match r {
            // md5, sha1, sha256 with RSA.
            [0x04] | [0x05] | [0x0b] => H::S256,
            [0x0c] => H::S384,
            [0x0d] => H::S512,
            [0x0e] => H::S224,
            _ => return None,
        }
    } else {
        match oid.strip_prefix(ECDSA)? {
            // ecdsa-with-SHA1, -SHA256.
            [0x01] | [0x03, 0x02] => H::S256,
            [0x03, 0x01] => H::S224,
            [0x03, 0x03] => H::S384,
            [0x03, 0x04] => H::S512,
            _ => return None,
        }
    };
    Some(match h {
        H::S224 => Sha224::digest(cert).to_vec(),
        H::S256 => Sha256::digest(cert).to_vec(),
        H::S384 => Sha384::digest(cert).to_vec(),
        H::S512 => Sha512::digest(cert).to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_lengths() {
        assert_eq!(der(&[0x30, 0x01, 0xaa]), Some((0x30, &[0xaa][..], &[][..])));
        // Long form, and a length past the end.
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend(std::iter::repeat_n(0u8, 0x80));
        assert_eq!(der(&long).unwrap().1.len(), 0x80);
        assert!(der(&[0x04, 0x81, 0x80, 0x00]).is_none());
        assert!(der(&[0x04, 0x80]).is_none());
        assert!(der(&[0x04, 0x85, 1, 1, 1, 1, 1]).is_none());
        assert!(der(&[0x04]).is_none());
    }

    #[test]
    fn empty_roots_refused() {
        assert_eq!(
            PgTls::new(RootCertStore::empty(), "db.test").unwrap_err(),
            CA_BAD
        );
    }
}
