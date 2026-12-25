use rustls::{
    crypto::aws_lc_rs::cipher_suite,
    pki_types::{self, pem::PemObject as _},
};
use std::io::Read as _;

/// what both sides of a connection are made of
#[derive(Clone)]
pub(crate) struct Pair {
    pub(crate) client: rustls::ClientConfig,
    pub(crate) server: rustls::ServerConfig,
}

/// the other side, by rustls
pub(crate) struct Far {
    pub(crate) conn: rustls::Connection,
    /// of a record that has not come whole
    rest: Vec<u8>,
    pub(crate) sizes: Vec<usize>,
    pub(crate) text: Vec<u8>,
    pub(crate) is_over: bool,
    pub(crate) fault: Option<rustls::Error>,
}

impl Pair {
    pub(crate) fn new(suite: rustls::SupportedCipherSuite) -> Self {
        use dope_test::Cert;
        use rustls::{crypto::aws_lc_rs::default_provider, version::TLS13};
        use std::sync::Arc;
        let cert = pki_types::CertificateDer::from_pem_slice(Cert::TEXT.as_bytes());
        let key = pki_types::PrivateKeyDer::from_pem_slice(Cert::KEY.as_bytes());
        let cert = cert.expect("certificate");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).expect("root");
        let mut provider = default_provider();
        provider.cipher_suites = vec![suite];
        let provider = Arc::new(provider);
        let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .expect("version")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut server = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .expect("version")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.expect("key"))
            .expect("identity");
        client.enable_secret_extraction = true;
        server.enable_secret_extraction = true;
        Self { client, server }
    }

    pub(crate) fn aes() -> Self {
        Self::new(cipher_suite::TLS13_AES_128_GCM_SHA256)
    }

    /// a key lasts for so many records, the last of them a KeyUpdate
    pub(crate) fn short(limit: u64) -> Self {
        use rustls::{CipherSuiteCommon, Tls13CipherSuite};
        let suite = cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .expect("a suite of 1.3");
        let suite = Tls13CipherSuite {
            common: CipherSuiteCommon {
                confidentiality_limit: limit,
                ..suite.common
            },
            ..*suite
        };
        Self::new(rustls::SupportedCipherSuite::Tls13(Box::leak(Box::new(
            suite,
        ))))
    }

    pub(crate) fn name() -> pki_types::ServerName<'static> {
        "localhost".try_into().expect("name")
    }
}

impl Far {
    fn new(mut conn: rustls::Connection) -> Self {
        conn.set_buffer_limit(None);
        Self {
            conn,
            rest: Vec::new(),
            sizes: Vec::new(),
            text: Vec::new(),
            is_over: false,
            fault: None,
        }
    }

    pub(crate) fn dials(pair: &Pair) -> Self {
        let conn = rustls::ClientConnection::new(pair.client.clone().into(), Pair::name());
        Self::new(conn.expect("client").into())
    }

    pub(crate) fn serves(pair: &Pair) -> Self {
        let conn = rustls::ServerConnection::new(pair.server.clone().into());
        Self::new(conn.expect("server").into())
    }

    pub(crate) fn is_busy(&self) -> bool {
        self.conn.is_handshaking() || self.conn.wants_write()
    }

    pub(crate) fn write(&mut self, text: &[u8]) {
        use std::io::Write as _;
        self.conn.writer().write_all(text).expect("text");
    }

    /// all that it has to send
    pub(crate) fn send(&mut self) -> Vec<u8> {
        let mut bytes = Vec::new();
        while self.conn.wants_write() {
            assert!(self.conn.write_tls(&mut bytes).expect("bytes") > 0);
        }
        bytes
    }

    /// hears what we have sent, record by record
    pub(crate) fn hear(&mut self, bytes: &[u8]) {
        self.rest.extend(bytes);
        while let Some(&[_, _, _, high, low]) = self.rest.first_chunk() {
            let size = 5 + usize::from(u16::from_be_bytes([high, low]));
            if self.rest.len() < size {
                return;
            }
            let record: Vec<u8> = self.rest.drain(..size).collect();
            self.sizes.push(size);
            assert!(!self.is_over, "nothing comes behind the end");
            let mut record = &record[..];
            while !record.is_empty() && self.fault.is_none() {
                self.conn.read_tls(&mut record).expect("bytes");
                match self.conn.process_new_packets() {
                    Ok(state) => {
                        self.is_over = state.peer_has_closed();
                        let at = self.text.len();
                        self.text.resize(at + state.plaintext_bytes_to_read(), 0);
                        let mut reader = self.conn.reader();
                        reader.read_exact(&mut self.text[at..]).expect("text");
                    }
                    Err(fault) => self.fault = Some(fault),
                }
            }
        }
    }
}
