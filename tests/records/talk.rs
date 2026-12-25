use crate::inner;
use dope::wake;
use dope_manifold::io;

const SIZES: [usize; 14] = [
    1, 2, 15, 16, 17, 4095, 4096, 4097, 16_383, 16_384, 16_385, 32_768, 60_000, 200_000,
];

fn suites() -> [rustls::SupportedCipherSuite; 3] {
    use rustls::crypto::aws_lc_rs::cipher_suite::{
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };
    [
        TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384,
        TLS13_CHACHA20_POLY1305_SHA256,
    ]
}

/// texts of every size, each way that they can be sent, over each cipher
#[test]
fn serves() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    for suite in suites() {
        let pair = crate::far::Pair::new(suite);
        let mut met = crate::Met::<shin::Records>::new((&bell, &line), &pair, 65_536);
        for size in SIZES {
            let text = crate::body(size);
            for say in [
                inner::Say::Back,
                inner::Say::load(&text),
                inner::Say::Bytes(text.clone(), 0),
            ] {
                for part in text.chunks(30_000) {
                    if part.len() == size || matches!(say, inner::Say::Back) {
                        met.row.hold.says.push_back(say.clone());
                    }
                    met.far.write(part);
                    while met.go() == io::Step::Room {}
                }
                if met.far.text.is_empty() {
                    met.row.hold.says.push_back(say);
                    while met.go() == io::Step::Room {}
                }
                assert!(met.row.hold.got == text && met.far.text == text, "{size}");
                met.row.hold.got.clear();
                met.far.text.clear();
            }
        }
    }
}

/// the same from a client of ours
#[test]
fn dials() {
    let bell = wake::Bell::new().expect("bell");
    for suite in suites() {
        let pair = crate::far::Pair::new(suite);
        let name = crate::far::Pair::name();
        use crate::{Dial, far::Far, inner::Host};
        use dope_tls::Client;
        let mut host = Host::new(Client::new(pair.client.clone(), name));
        let mut row = Dial::new(&mut host, bell.wake(0), 65_536);
        let mut far = Far::serves(&pair);
        row.shake(&mut host, &mut far);
        for size in SIZES {
            let text = crate::body(size);
            row.hold.says.push_back(inner::Say::load(&text));
            for part in text.chunks(60_000) {
                far.write(part);
                while row.go(&mut host, &mut far) == io::Step::Room {}
            }
            assert_eq!((&row.hold.got, &far.text), (&text, &text));
            row.hold.got.clear();
            far.text.clear();
        }
    }
}

/// a stream that comes in pieces of every size
#[test]
fn cuts() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let pair = crate::far::Pair::aes();
    for piece in [1, 2, 3, 4, 5, 6, 7, 21, 22, 23, 100, 1000] {
        let mut met = crate::Met::<shin::Records>::new((&bell, &line), &pair, 65_536);
        let mut want = Vec::new();
        for size in [0, 1, 5, 30, 400] {
            met.far.write(&crate::body(size));
            want.extend(crate::body(size));
        }
        met.far.conn.send_close_notify();
        for part in met.far.send().chunks(piece) {
            met.row.wire.input.land(part);
            met.row.step(&mut met.host);
        }
        assert_eq!(met.row.hold.got, want, "{piece}");
        assert!(met.row.hold.runs.last().is_some_and(|run| run.1));
    }
}
