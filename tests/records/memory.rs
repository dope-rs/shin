use crate::far;
use dope::wake;
use dope_test::alloc;

/// a request and its answer allocate nothing, however large they are
#[test]
fn nothing() {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let pair = far::Pair::aes();
    let mut met = crate::Met::<shin::Records>::new((&bell, &line), &pair, 65_536);
    met.row.hold.got.reserve(1 << 20);
    met.row.hold.runs.reserve(1 << 10);
    met.row.hold.says.reserve(8);
    for size in [1, 100, 5_000, 40_000, 200_000] {
        use crate::inner::Say;
        met.far.write(&vec![7; size.min(30_000)]);
        met.row.wire.input.land(&met.far.send());
        let says = &mut met.row.hold.says;
        says.push_back(Say::Put(vec![b'h'; 200]));
        says.push_back(Say::load(&vec![b'b'; size]));
        loop {
            use dope_manifold::io::Step;
            let span = alloc::Span::begin();
            let step = met.row.step(&mut met.host);
            span.zero();
            met.far.hear(&met.row.wire.send());
            if step != Step::Room {
                break;
            }
        }
        assert_eq!(met.far.text.len(), 200 + size);
        met.far.text.clear();
    }
}

/// what is kept of a message that comes in halves goes back with its other half
#[test]
fn halves() {
    use crate::breaks::Keys;
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let mut met = crate::Met::<shin::Records>::new((&bell, &line), &far::Pair::aes(), 65_536);
    met.row.hold.runs.reserve(1 << 10);
    let mut keys = Keys::new(met.far.conn);
    let halves = [&[24, 0, 22][..], &[0, 1, 0, 22]].map(|half| keys.record(half));
    let span = alloc::Span::begin();
    for half in &halves {
        met.row.wire.input.land(half);
        met.row.step(&mut met.host);
    }
    let all = span.finish();
    assert_eq!(all.bytes, all.released, "{all:?}");
}

fn rest<R: crate::Made>() -> usize {
    let bell = wake::Bell::new().expect("bell");
    let line = dope_tls::Line::new();
    let pair = far::Pair::aes();
    let mut all = Vec::with_capacity(20);
    let mut last = 0;
    for _ in 0..20 {
        let met = crate::Met::<R>::new((&bell, &line), &pair, 65_536);
        let span = alloc::Span::begin();
        drop(met.row.tls);
        last = span.finish().released;
        all.push((met.host, met.far));
    }
    last
}

/// what a connection at rest holds on the heap
#[test]
fn small() {
    use dope_tls::Library;
    let [ours, theirs] = [rest::<shin::Records>(), rest::<Library>()];
    assert!(2 * ours < theirs, "{ours} {theirs}");
}
