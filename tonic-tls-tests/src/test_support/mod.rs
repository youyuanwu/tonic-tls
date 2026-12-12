pub(crate) mod backend;
pub(crate) mod certs;
pub(crate) mod grpc;

/// Keeps ring-based test coverage despite its lack of post-quantum support.
#[allow(deprecated)]
pub(crate) fn rustls_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
