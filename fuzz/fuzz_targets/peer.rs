#![no_main]

use aws_lc_rs::aead;
use dope_manifold::io::layer;
use rustls::{
    client,
    pki_types::{self, pem::PemObject as _},
    server,
};
use std::{fmt, sync};

type Near = server::UnbufferedServerConnection;

static PAIR: sync::LazyLock<Pair> = sync::LazyLock::new(Pair::new);

/// what both sides of a connection are made of
struct Pair {
    near: sync::Arc<rustls::ServerConfig>,
    far: sync::Arc<rustls::ClientConfig>,
}

/// the key of the peer, for records that rustls would not make
struct Keys {
    key: aead::LessSafeKey,
    base: u128,
    next: u64,
}

impl Pair {
    fn new() -> Self {
        use dope_test::Cert;
        use rustls::{
            crypto::aws_lc_rs::{cipher_suite::TLS13_AES_128_GCM_SHA256, default_provider},
            version::TLS13,
        };
        let cert = pki_types::CertificateDer::from_pem_slice(Cert::TEXT.as_bytes());
        let key = pki_types::PrivateKeyDer::from_pem_slice(Cert::KEY.as_bytes());
        let cert = cert.expect("certificate");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).expect("root");
        let mut provider = default_provider();
        provider.cipher_suites = vec![TLS13_AES_128_GCM_SHA256];
        let provider = sync::Arc::new(provider);
        let mut far = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .expect("version")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut near = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .expect("version")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.expect("key"))
            .expect("identity");
        far.enable_secret_extraction = true;
        near.enable_secret_extraction = true;
        Self {
            near: near.into(),
            far: far.into(),
        }
    }

    /// shakes hands in memory
    fn shake(&self) -> (Near, client::ClientConnection) {
        let name = "localhost".try_into().expect("name");
        let mut near = Near::new(self.near.clone()).expect("server");
        let mut far = client::ClientConnection::new(self.far.clone(), name).expect("client");
        let mut came = Vec::new();
        while far.is_handshaking() || far.wants_write() {
            while far.wants_write() {
                far.write_tls(&mut came).expect("memory");
            }
            let said = answer(&mut near, &mut came);
            let mut said = &said[..];
            while !said.is_empty() {
                far.read_tls(&mut said).expect("memory");
                far.process_new_packets().expect("handshake");
            }
        }
        (near, far)
    }
}

/// all that the server says to what has come
fn answer(near: &mut Near, came: &mut Vec<u8>) -> Vec<u8> {
    let mut said = Vec::new();
    loop {
        use rustls::unbuffered::{ConnectionState, UnbufferedStatus};
        let UnbufferedStatus { discard, state, .. } = near.process_tls_records(came);
        let is_over = match state.expect("handshake") {
            ConnectionState::EncodeTlsData(mut data) => {
                let at = said.len();
                said.resize(at + (16 << 10), 0);
                let size = data.encode(&mut said[at..]).expect("room");
                said.truncate(at + size);
                false
            }
            ConnectionState::TransmitTlsData(data) => {
                data.done();
                false
            }
            _ => true,
        };
        came.drain(..discard);
        if is_over {
            return said;
        }
    }
}

impl Keys {
    fn new(far: client::ClientConnection) -> Self {
        use aws_lc_rs::aead::{AES_128_GCM, UnboundKey};
        use rustls::ConnectionTrafficSecrets;
        let (next, secret) = far.dangerous_extract_secrets().expect("keys").tx;
        let ConnectionTrafficSecrets::Aes128Gcm { key, iv } = secret else {
            panic!("AES")
        };
        let key = UnboundKey::new(&AES_128_GCM, key.as_ref()).expect("key");
        let mut base = [0; 16];
        base[4..].copy_from_slice(iv.as_ref());
        Self {
            key: aead::LessSafeKey::new(key),
            base: u128::from_be_bytes(base),
            next,
        }
    }

    /// `words` in a good record: text, the byte of its type and padding, or what stands in their place
    fn record(&mut self, words: &[u8]) -> Vec<u8> {
        let [high, low] = (words.len() as u16 + 16).to_be_bytes();
        let head = [23, 3, 3, high, low];
        let bits = (self.base ^ u128::from(self.next)).to_be_bytes();
        self.next += 1;
        let nonce = aead::Nonce::try_assume_unique_for_key(&bits[4..]).expect("nonce");
        let mut body = words.to_vec();
        // rustls goes by the level of an alert, which says nothing in 1.3 (6)
        if let [level, _, 21, ..] = &mut body[..] {
            *level = 1;
        }
        self.key
            .seal_in_place_append_tag(nonce, aead::Aad::from(head), &mut body)
            .expect("seal");
        [&head[..], &body].concat()
    }

    /// a length of two bytes and so many bytes behind it are one part, as it is or in a good record
    fn sent(&mut self, bytes: &[u8]) -> Vec<u8> {
        // behind 32 records without text shin ends the connection, rustls does not
        const MOST: usize = 30;
        const RAW: u16 = 1 << 15;
        let mut sent = Vec::new();
        let mut rest = bytes;
        for _ in 0..MOST {
            let Some((&size, behind)) = rest.split_first_chunk() else {
                break;
            };
            let size = u16::from_be_bytes(size);
            // a byte longer than a record may be
            let count = usize::from(size % RAW % 16_387).min(behind.len());
            let (words, behind) = behind.split_at(count);
            rest = behind;
            // a message without a byte ends the connection (5.4), rustls lets it pass
            if let [22, pad @ ..] = words
                && pad.iter().all(|&byte| byte == 0)
            {
                continue;
            }
            if size < RAW {
                sent.extend(self.record(words));
            } else {
                sent.extend(words);
            }
        }
        sent
    }
}

/// what `R` reads of a peer that sends `bytes`; the first of them says how large the pieces are that land
fn read<R>(bytes: &[u8]) -> Vec<u8>
where
    R: layer::Maker<Near, Records: layer::Records<Error: fmt::Debug>>,
{
    use dope::wake::Bell;
    use dope_manifold::io::layer::Records;
    use dope_test::play::Wire;
    use std::num::NonZeroUsize;
    const LIMIT: NonZeroUsize = NonZeroUsize::new(1 << 14).expect("record size");
    let (&piece, bytes) = bytes.split_first().unwrap_or((&0, bytes));
    let (near, far) = PAIR.shake();
    let sent = Keys::new(far).sent(bytes);
    let bell = Bell::new().expect("bell");
    let mut wire = Wire::new(bell.wake(0), sent.len() as u32);
    let mut records = R::make(near, LIMIT).expect("keys");
    let mut text = Default::default();
    let mut got = Vec::new();
    let mut pieces = sent.chunks(1 + usize::from(piece).pow(2));
    let mut is_over = false;
    while !is_over && let Some(piece) = pieces.next() {
        wire.land(piece);
        let mut wire = wire.lend();
        is_over = loop {
            use dope_manifold::io::layer::Look;
            match records.next(&mut wire, &mut text) {
                Ok(Look::None | Look::Last) => break false,
                Ok(Look::More) => {}
                Ok(Look::Over) | Err(_) => break true,
            }
        };
        let plain = R::Records::plain(&mut text, &mut wire.input);
        let count = plain.len();
        got.extend_from_slice(plain);
        R::Records::leave(&mut text, &mut wire.input, count);
    }
    got
}

// whatever a peer sends, shin reads of it what rustls reads
libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    assert_eq!(
        read::<shin::Records>(bytes),
        read::<dope_tls::Library>(bytes)
    );
});
