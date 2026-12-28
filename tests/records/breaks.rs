use crate::far;
use aws_lc_rs::aead;
use dope::wake;
use dope_manifold::io;

type Met<'d> = crate::Met<'d, shin::Records>;

/// the keys of the peer, for records that rustls would not make
pub(crate) struct Keys {
    /// theirs to open, what its nonces begin with, and the next number; then the same to seal
    ways: [(aead::LessSafeKey, u128, u64); 2],
}

fn nonce(bits: u128) -> aead::Nonce {
    aead::Nonce::try_assume_unique_for_key(&bits.to_be_bytes()[4..]).expect("nonce")
}

impl Keys {
    pub(crate) fn new(conn: rustls::Connection) -> Self {
        let secrets = conn.dangerous_extract_secrets().expect("keys");
        let ways = [secrets.rx, secrets.tx].map(|(next, secret)| {
            use aws_lc_rs::aead::{AES_128_GCM, UnboundKey};
            use rustls::ConnectionTrafficSecrets;
            let ConnectionTrafficSecrets::Aes128Gcm { key, iv } = secret else {
                panic!("AES")
            };
            let key = UnboundKey::new(&AES_128_GCM, key.as_ref()).expect("key");
            let mut base = [0; 16];
            base[4..].copy_from_slice(iv.as_ref());
            (aead::LessSafeKey::new(key), u128::from_be_bytes(base), next)
        });
        Self { ways }
    }

    /// a record of ours, with the byte of its type
    pub(crate) fn read(&mut self, bytes: &[u8]) -> Vec<u8> {
        let Some((head, body)) = bytes.split_at_checked(5) else {
            return Vec::new();
        };
        let (key, base, next) = &mut self.ways[0];
        let mut body = body.to_vec();
        let nonce = nonce(*base ^ u128::from(*next));
        *next += 1;
        let text = key.open_in_place(nonce, aead::Aad::from(head), &mut body);
        text.expect("open").to_vec()
    }

    /// `inner` is the text and the byte of its type, or what stands in their place
    pub(crate) fn record(&mut self, inner: &[u8]) -> Vec<u8> {
        let [high, low] = (inner.len() as u16 + 16).to_be_bytes();
        let head = [23, 3, 3, high, low];
        let (key, base, next) = &mut self.ways[1];
        let mut body = inner.to_vec();
        let nonce = nonce(*base ^ u128::from(*next));
        *next += 1;
        key.seal_in_place_append_tag(nonce, aead::Aad::from(head), &mut body)
            .expect("seal");
        [&head[..], &body].concat()
    }
}

/// bytes in the clear, then what is sealed, and the alert that the peer hears
type Case<'a> = (&'a [u8], &'a [&'a [u8]], Option<rustls::AlertDescription>);

/// each broken record ends the connection, with the alert of RFC 8446
#[test]
fn breaks() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let long = [vec![7; 16_385], vec![23]].concat();
    let zeros = [0; 40];
    let cases: [Case<'_>; 22] = [
        // no other type of record comes behind a handshake, whole or not (5)
        (
            &[20, 3, 3, 0, 1, 1],
            &[],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        (
            &[21, 3, 3, 0, 2],
            &[],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        (
            &[22, 3, 3, 0, 0],
            &[],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        (
            &[24, 3, 3, 0, 1, 1],
            &[],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        // too short for a tag, too long for a text (5.2)
        (
            &[23, 3, 3, 0, 0],
            &[],
            Some(rustls::AlertDescription::BadRecordMac),
        ),
        (
            &[23, 3, 3, 0, 16],
            &[],
            Some(rustls::AlertDescription::BadRecordMac),
        ),
        (
            &[23, 3, 3, 0x40, 0x12],
            &[],
            Some(rustls::AlertDescription::RecordOverflow),
        ),
        (
            &[23, 3, 3, 0xff, 0xff],
            &[],
            Some(rustls::AlertDescription::RecordOverflow),
        ),
        (
            &[],
            &[&long],
            Some(rustls::AlertDescription::RecordOverflow),
        ),
        // no type behind the text (5.4)
        (
            &[],
            &[&[0]],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        (
            &[],
            &[&zeros],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        // alerts of one byte, of three, of none (5.1)
        (
            &[],
            &[&[21]],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        (
            &[],
            &[&[1, 21]],
            Some(rustls::AlertDescription::DecodeError),
        ),
        (
            &[],
            &[&[1, 90, 0, 21]],
            Some(rustls::AlertDescription::DecodeError),
        ),
        // a type that nobody knows
        (
            &[],
            &[&[1, 99]],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        // two KeyUpdates in a record, one of two bytes, one that says neither (4.6.3, 5.1)
        (
            &[],
            &[&[24, 0, 0, 1, 0, 24, 0, 0, 1, 0, 22]],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        (
            &[],
            &[&[24, 0, 0, 2, 0, 0, 22]],
            Some(rustls::AlertDescription::DecodeError),
        ),
        (
            &[],
            &[&[24, 0, 0, 1, 2, 22]],
            Some(rustls::AlertDescription::IllegalParameter),
        ),
        // a text between the halves of a message (5.1)
        (
            &[],
            &[&[24, 0, 22], &[1, 23]],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        // a server is sent no ticket (4.6.1), and nobody says hello again
        (
            &[],
            &[&[4, 0, 0, 0, 22]],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        (
            &[],
            &[&[1, 0, 0, 0, 22]],
            Some(rustls::AlertDescription::UnexpectedMessage),
        ),
        // it has ended the connection itself
        (&[], &[&[2, 40, 21]], None),
    ];
    for (at, (raw, sealed, alert)) in cases.into_iter().enumerate() {
        let mut met = Met::new((&bell, &line), &far::Pair::aes(), 65_536);
        let mut keys = Keys::new(met.far.conn);
        met.row.wire.input.land(raw);
        for inner in sealed {
            met.row.wire.input.land(&keys.record(inner));
        }
        let step = met.row.run(&mut met.host).ok();
        let step = step.map(|said| said.pause.step);
        assert_eq!(step, alert.map(|_told| io::Step::Close), "case {at}");
        let told = alert.map(|alert| vec![2, u8::from(alert), 21]);
        let bytes = met.row.wire.send();
        assert_eq!(keys.read(&bytes), told.unwrap_or_default(), "case {at}");
        use dope_manifold::io::{Cause, Protocol as _};
        met.row.tls.end(&mut met.host, Cause::Done);
        assert_eq!(met.host.ends, [Cause::Layer]);
        assert_eq!(met.host.broken.len(), 1);
    }
}

/// a bit that was turned anywhere in a record
#[test]
fn turned() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let pair = far::Pair::aes();
    let header = [8, 16].into_iter().chain(24..40);
    for bit in header.chain((40..8 * 25).step_by(7)) {
        let mut met = Met::new((&bell, &line), &pair, 65_536);
        let mut keys = Keys::new(met.far.conn);
        let mut record = keys.record(b"one\x17");
        record[bit / 8] ^= 1 << (bit % 8);
        record.resize(17_000, 0);
        met.row.wire.input.land(&record);
        assert_eq!(met.row.step(&mut met.host), io::Step::Close, "{bit}");
        let told = keys.read(&met.row.wire.send());
        let alert = if u16::from_be_bytes([record[3], record[4]]) > 16_401 {
            rustls::AlertDescription::RecordOverflow
        } else {
            rustls::AlertDescription::BadRecordMac
        };
        assert_eq!(told, [2, u8::from(alert), 21], "{bit}");
        assert!(met.row.hold.got.is_empty(), "{bit}");
    }
}

/// 32 messages and records without text may come in a row
#[test]
fn voids() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let pair = far::Pair::aes();
    for void in [&[23][..], &[1, 90, 21], &[0, 0, 0, 23, 0, 0]] {
        let mut met = Met::new((&bell, &line), &pair, 65_536);
        let mut keys = Keys::new(met.far.conn);
        for n in 0..3 {
            for _ in 0..32 {
                met.row.wire.input.land(&keys.record(void));
            }
            met.row.wire.input.land(&keys.record(&[n, 23]));
            assert_eq!(met.row.step(&mut met.host), io::Step::Read);
        }
        assert!(met.row.hold.got.ends_with(&[2]));
        let mut count = 0;
        while met.row.step(&mut met.host) == io::Step::Read {
            count += 1;
            met.row.wire.input.land(&keys.record(&[23]));
        }
        assert_eq!(count, 33);
    }
    let mut met = Met::new((&bell, &line), &pair, 65_536);
    let mut count = 0;
    while met.row.step(&mut met.host) == io::Step::Read {
        count += 1;
        met.far.conn.refresh_traffic_keys().expect("update");
        met.row.wire.input.land(&met.far.send());
    }
    assert_eq!(count, 33);
}

/// a message that never comes whole
#[test]
fn hoards() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let mut met = Met::new((&bell, &line), &far::Pair::aes(), 65_536);
    let mut keys = Keys::new(met.far.conn);
    let mut count = 0;
    while met.row.step(&mut met.host) == io::Step::Read {
        count += 1;
        met.row.wire.input.land(&keys.record(&[24, 22]));
    }
    // 24 24 24 24: a message of six megabytes, where a KeyUpdate has one byte
    assert_eq!(count, 4);
}

/// a text with noughts behind its type, up to a whole record of them (5.4)
#[test]
fn padded() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let mut met = Met::new((&bell, &line), &far::Pair::aes(), 65_536);
    let mut keys = Keys::new(met.far.conn);
    let mut want = Vec::new();
    for size in [1, 2, 15, 16, 17, 31, 32, 33, 1_000, 16_000, 16_383] {
        for zeros in [0, 1, 15, 16, 17, 16_384 - size] {
            let mut inner = vec![size as u8; size];
            want.extend(&inner);
            inner.push(23);
            inner.resize((size + 1 + zeros).min(16_385), 0);
            met.row.wire.input.land(&keys.record(&inner));
            assert_eq!(met.row.step(&mut met.host), io::Step::Read);
        }
    }
    assert!(met.row.hold.got == want);
}

/// a record that comes twice, one that is missing, two that have changed places
#[test]
fn order() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    for (sent, heard) in [
        (&[0, 1, 1][..], &b"01"[..]),
        (&[0, 2], b"0"),
        (&[1, 0], b""),
        (&[0, 1, 2], b"012"),
    ] {
        let mut met = Met::new((&bell, &line), &far::Pair::aes(), 65_536);
        let mut keys = Keys::new(met.far.conn);
        let records = [b"0\x17", b"1\x17", b"2\x17"].map(|inner| keys.record(inner));
        for &at in sent {
            met.row.wire.input.land(&records[at]);
        }
        let step = met.row.step(&mut met.host);
        let is_whole = heard.len() == sent.len();
        assert_eq!(step == io::Step::Read, is_whole, "{sent:?}");
        if is_whole {
            assert_eq!(met.row.hold.got, heard);
        } else {
            let mac = u8::from(rustls::AlertDescription::BadRecordMac);
            assert_eq!(keys.read(&met.row.wire.send()), [2, mac, 21], "{sent:?}");
        }
    }
}
