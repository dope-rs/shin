use crate::{far, inner};
use dope::wake;
use dope_manifold::io;

type Met<'d> = crate::Met<'d, shin::Records>;

/// a KeyUpdate of the peer; ours goes in front of our next record
#[test]
fn update() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let mut met = Met::new((&bell, &line), &far::Pair::aes(), 65_536);
    for n in 0..40 {
        met.far.conn.refresh_traffic_keys().expect("update");
        met.far.write(&[n]);
        met.row.hold.says.push_back(inner::Say::Back);
        met.go();
        assert_eq!(met.far.sizes, [27, 23]);
        assert_eq!(met.far.text, [n]);
        met.far.sizes.clear();
        met.far.text.clear();
    }
}

/// one answer for all, and none by itself
#[test]
fn owed() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let mut met = Met::new((&bell, &line), &far::Pair::aes(), 65_536);
    for n in 1..4 {
        met.far.conn.refresh_traffic_keys().expect("update");
        met.far.write(&[n]);
        met.go();
        assert_eq!(met.far.sizes, [0; 0]);
    }
    met.row.hold.says.push_back(inner::Say::load(&[7; 3]));
    met.go();
    assert_eq!(
        (&met.far.sizes[..], &met.far.text[..]),
        (&[27, 25][..], &[7; 3][..])
    );
    assert_eq!(met.row.hold.got, [1, 2, 3]);
}

/// a key of ours at its end goes with a KeyUpdate, which asks the peer for one too
#[test]
fn spent() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let mut met = Met::new((&bell, &line), &far::Pair::short(17), 65_536);
    let mut renewed = Vec::new();
    for n in 0..40u8 {
        met.far.write(&[n]);
        met.row.hold.says.push_back(inner::Say::Back);
        met.go();
        if met.far.sizes.len() == 2 {
            assert_eq!(met.far.sizes, [27, 23]);
            renewed.push(n);
        }
        met.far.sizes.clear();
    }
    assert_eq!(renewed, [16, 32]);
    assert_eq!(met.far.text, (0..40).collect::<Vec<u8>>());
    assert_eq!(met.row.hold.got, met.far.text);
}

/// in the middle of a turn, behind an open record and between those of a body
#[test]
fn middle() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    for limit in 2..9 {
        let mut met = Met::new((&bell, &line), &far::Pair::short(limit), 200_000);
        use crate::body;
        let text = body(100_000);
        let mut want = Vec::new();
        for _ in 0..4 {
            want.extend([b'h'; 64]);
            want.extend(&text);
            let says = &mut met.row.hold.says;
            says.push_back(inner::Say::Put(vec![b'h'; 64]));
            says.push_back(inner::Say::load(&text));
            while met.go() == io::Step::Room {}
        }
        assert_eq!(met.far.text, want, "{limit}");
        assert!(met.far.sizes.iter().filter(|&&size| size == 27).count() > 2);
    }
}

/// a KeyUpdate cut in two records, and a text of ours between them
#[test]
fn halves() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    for cut in 1..5 {
        let mut met = Met::new((&bell, &line), &far::Pair::aes(), 65_536);
        use crate::breaks::Keys;
        let mut keys = Keys::new(met.far.conn);
        let (front, back) = [24, 0, 0, 1, 0].split_at(cut);
        for (n, part) in [front, back].into_iter().enumerate() {
            let record = keys.record(&[part, &[22]].concat());
            met.row.wire.input.land(&record);
            met.row.hold.says.push_back(inner::Say::load(&[n as u8]));
            assert_eq!(met.row.step(&mut met.host), io::Step::Read);
            assert_eq!(keys.read(&met.row.wire.send()), [n as u8, 23], "{cut}");
        }
    }
}

/// a client keeps the tickets that come later, and is known again with one
#[test]
fn tickets() {
    use crate::inner::Host;
    use dope_tls::Client;
    use rustls::HandshakeKind;
    let bell = wake::Bell::new().expect("bell");
    let pair = far::Pair::aes();
    let name = far::Pair::name();
    let mut host = Host::new(Client::new(pair.client.clone(), name));
    for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
        use crate::{Dial, far::Far};
        let mut row = Dial::new(&mut host, bell.wake(0), 65_536);
        let mut far = Far::serves(&pair);
        row.shake(&mut host, &mut far);
        assert_eq!(far.conn.handshake_kind(), Some(kind));
        far.write(b"text");
        row.go(&mut host, &mut far);
        assert_eq!(row.hold.got, b"text");
    }
}
