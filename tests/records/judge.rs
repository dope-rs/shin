use crate::{far, inner};
use dope_manifold::io;

/// what happens to a connection, one after the other
#[derive(Clone)]
pub(crate) enum Act {
    Say(inner::Say),
    /// the peer writes
    Write(Vec<u8>),
    /// the peer takes a new key
    Renew,
    /// the peer says that nothing more comes
    Quit,
    /// so many bytes of what the peer has sent land
    Land(usize),
    Turn,
    /// the peer takes so many bytes of ours
    Hear(usize),
    Close,
}

/// all that a peer, and whoever asks for the turns, can see of it
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct Seen {
    turns: Vec<(io::Step, bool, u32)>,
    runs: Vec<(usize, bool)>,
    got: Vec<u8>,
    sizes: Vec<usize>,
    text: Vec<u8>,
    is_over: bool,
}

/// three bytes are one thing that happens
fn acts(bytes: &[u8]) -> Vec<Act> {
    let (all, _) = bytes.as_chunks::<3>();
    let read = |&[kind, high, low]: &[u8; 3]| {
        use crate::body;
        let size = usize::from(u16::from_be_bytes([high, low]));
        // most are short
        let size = if high % 4 == 0 { size } else { size % 700 };
        match kind % 16 {
            0 => Act::Say(inner::Say::Put(body(size % 300))),
            1 | 2 => Act::Say(inner::Say::load(&body(size))),
            3 => Act::Say(inner::Say::Bytes(body(size), 0)),
            4 => Act::Say(inner::Say::frames(&body(size), 1 + usize::from(low) * 100)),
            5 => Act::Say(inner::Say::frames(&body(size), 16_384)),
            6 => Act::Say(inner::Say::Back),
            7 | 8 => Act::Write(body(size % 3_000)),
            9 => Act::Renew,
            10 => Act::Land(size),
            11 => Act::Hear(size),
            _ => Act::Turn,
        }
    };
    all.iter().map(read).collect()
}

/// all of it, and then turns until nothing is left to do
fn play<R: crate::Made>(acts: &[Act], pair: &far::Pair, size: usize) -> Seen {
    use crate::Met;
    use dope::wake::Bell;
    use dope_tls::Line;
    const REST: [Act; 3] = [Act::Land(usize::MAX), Act::Turn, Act::Hear(usize::MAX)];
    let bell = Bell::new().expect("bell");
    let line = Line::new();
    let mut met = Met::<R>::new((&bell, &line), pair, size);
    let mut under = Vec::new();
    let mut seen = Seen::default();
    let mut left = acts.len() + REST.len();
    for act in acts.iter().chain(REST.iter().cycle()) {
        if left == 0 {
            break;
        }
        left -= 1;
        match act {
            Act::Say(say) => met.row.hold.says.push_back(say.clone()),
            Act::Write(text) => met.far.write(text),
            Act::Renew => met.far.conn.refresh_traffic_keys().expect("update"),
            Act::Quit => met.far.conn.send_close_notify(),
            Act::Land(most) => {
                under.extend(met.far.send());
                let count = under.len().min(*most);
                met.row.wire.input.land(&under[..count]);
                under.drain(..count);
            }
            Act::Turn => {
                let said = met.row.run(&mut met.host).expect("turn");
                let end = met.row.wire.output.end;
                seen.turns.push((said.pause.step, said.moved, end));
                if said.pause.step == io::Step::Close {
                    break;
                }
                if end != 0 || !met.row.hold.says.is_empty() || !under.is_empty() {
                    left = left.max(2 * REST.len());
                }
            }
            Act::Hear(most) => {
                let bytes = met.row.wire.output.send(*most);
                met.far.hear(&bytes);
            }
            Act::Close => met.row.hold.closes = true,
        }
    }
    met.far.hear(&met.row.wire.send());
    assert_eq!(met.far.fault, None);
    Seen {
        runs: met.row.hold.runs,
        got: met.row.hold.got,
        sizes: met.far.sizes,
        text: met.far.text,
        is_over: met.far.is_over,
        ..seen
    }
}

/// the same over shin and over rustls; the first byte says how large a page is
pub(crate) fn both(bytes: &[u8], pair: &far::Pair, end: Option<Act>) -> [Seen; 2] {
    use dope_tls::Library;
    use shin::Records;
    let (page, bytes) = bytes.split_first().unwrap_or((&0, bytes));
    let size = [400, 2_000, 16_500, 33_000, 65_536, 200_000][usize::from(page % 6)];
    let mut acts = acts(bytes);
    acts.extend(end);
    let ours = play::<Records>(&acts, pair, size);
    [ours, play::<Library>(&acts, pair, size)]
}

/// three hundred bytes at the most, by lot
fn lot(seed: u64) -> Vec<u8> {
    use dope_test::Dice;
    let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let count = dice.roll(300);
    (0..count).map(|_at| dice.word() as u8).collect()
}

/// nobody can tell them from the records of rustls by their sizes, their order or the turns
#[test]
fn alike() {
    let pair = far::Pair::aes();
    for seed in 1..=1_000 {
        let [ours, theirs] = both(&lot(seed), &pair, None);
        assert_eq!(ours.sizes, theirs.sizes, "seed {seed}");
        assert_eq!(
            (&ours.turns, &ours.runs),
            (&theirs.turns, &theirs.runs),
            "seed {seed}"
        );
        assert!(ours == theirs, "seed {seed}");
    }
}

/// the ends, and keys that end: a KeyUpdate may stand elsewhere, and rustls says one in front of its last word
#[test]
fn ends() {
    for seed in 1..=1_000 {
        let end = match seed % 4 {
            0 => Act::Close,
            1 => Act::Quit,
            2 => Act::Say(inner::Say::Fin),
            _ => Act::Turn,
        };
        let pair = far::Pair::short(seed % 20 + 2);
        let mut bytes = lot(seed);
        for kind in bytes.iter_mut().skip(1).step_by(3) {
            // where a frame ends hangs on the room that a KeyUpdate has left
            if matches!(*kind % 16, 4 | 5) {
                *kind -= 3;
            }
        }
        let [ours, theirs] = both(&bytes, &pair, Some(end));
        let [one, two] = [&ours, &theirs].map(|seen| (&seen.text, &seen.got, seen.is_over));
        assert!(one == two, "seed {seed}\n{ours:?}\n{theirs:?}");
    }
}
