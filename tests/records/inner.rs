use dope_manifold::{
    io::{self, layer},
    worker,
};
use o3::data::bytes;
use std::{collections, convert, marker, rc};

/// bytes in front of each frame
pub(crate) const HEAD: usize = 9;

type Load = rc::Rc<[u8]>;

/// what the inner protocol does with its output
#[derive(Clone)]
pub(crate) enum Say {
    /// into the open record, whole
    Put(Vec<u8>),
    /// a body, which may be sealed where it lies
    Load(bytes::Rest<Load>),
    /// bytes for this call only, from there on
    Bytes(Vec<u8>, usize),
    /// a body in frames of at most so many bytes
    Frames(bytes::Rest<Load>, usize),
    /// what has come goes back
    Back,
    Fin,
}

#[derive(Default)]
pub(crate) struct Hold {
    pub(crate) says: collections::VecDeque<Say>,
    pub(crate) got: Vec<u8>,
    /// input length and end of input of each turn
    pub(crate) runs: Vec<(usize, bool)>,
    pub(crate) is_open: bool,
    pub(crate) closes: bool,
}

pub(crate) struct Host<S> {
    tls: S,
    pub(crate) ends: Vec<io::Cause<convert::Infallible>>,
    pub(crate) broken: Vec<String>,
}

pub(crate) struct Inner<S>(marker::PhantomData<S>);

impl<S> Host<S> {
    pub(crate) const fn new(tls: S) -> Self {
        Self {
            tls,
            ends: Vec::new(),
            broken: Vec::new(),
        }
    }
}

impl Say {
    pub(crate) fn load(bytes: &[u8]) -> Self {
        Self::Load(Load::from(bytes).into())
    }

    pub(crate) fn frames(bytes: &[u8], most: usize) -> Self {
        Self::Frames(Load::from(bytes).into(), most)
    }

    /// `Err`: it goes on in another turn
    fn go<'w, O: io::Out<'w, Load>>(
        &mut self,
        wire: &mut io::Io<'w, '_, O>,
        got: &mut Vec<u8>,
    ) -> Result<(), io::Step> {
        use dope_manifold::io::Text;
        match self {
            Self::Put(text) => {
                if wire.out.space().put(text).is_err() {
                    return Err(wire.out.tide().full());
                }
                Ok(())
            }
            Self::Load(rest) => wire.out.send(Text::Load(rest)),
            Self::Bytes(text, at) => wire.out.send(Text::Bytes(text, at)),
            Self::Frames(rest, most) => {
                while !rest.as_ref().is_empty() {
                    let Ok((head, count)) = wire.out.frame::<HEAD>(rest, *most) else {
                        return Err(wire.out.tide().full());
                    };
                    *head = [count as u8; HEAD];
                }
                Ok(())
            }
            Self::Back => {
                let mut left = wire.input.bytes().len();
                got.extend(wire.input.bytes());
                let sent = wire.out.send(Text::Came(&mut wire.input, &mut left));
                got.truncate(got.len() - left);
                sent
            }
            Self::Fin => {
                wire.out.fin();
                Ok(())
            }
        }
    }
}

impl<S> worker::Host for Host<S> {
    type Log = ();
}

impl<'d, S: Clone + 'd> layer::Secure<'d, S> for Inner<S> {
    fn tls(host: &mut Host<S>, _: &mut Hold, _: u8) -> Option<S> {
        Some(host.tls.clone())
    }

    fn broken(host: &mut Host<S>, fault: layer::Fault) {
        host.broken.push(fault.to_string());
    }
}

impl<'d, S: Clone + 'd> io::Protocol<'d> for Inner<S> {
    type Host = Host<S>;
    type Hold = Hold;
    type Work = ();
    type Load = Load;
    type Error = convert::Infallible;
    const RX: usize = 40_000;
    const TX: usize = 65_280;
    const DUPLEX: bool = true;
    const FIRST: bool = false;

    fn open(_: &mut Host<S>, hold: &mut Hold, _: io::Origin<'_>) -> Self {
        hold.is_open = true;
        Self(marker::PhantomData)
    }

    fn turn<'w, O: io::Out<'w, Load>>(
        &mut self,
        io::Turn { hold, io: wire, .. }: io::Turn<'_, 'w, 'd, Self, O>,
    ) -> Result<io::Pause, Self::Error> {
        let count = wire.input.bytes().len();
        hold.runs.push((count, wire.seen.ended));
        if !matches!(hold.says.front(), Some(Say::Back)) {
            hold.got.extend(wire.input.bytes());
            wire.input.take(count);
        }
        while let Some(say) = hold.says.front_mut() {
            if let Err(step) = say.go(wire, &mut hold.got) {
                return Ok(step.into());
            }
            hold.says.pop_front();
        }
        Ok(if hold.closes {
            io::Step::Close.into()
        } else {
            io::Step::Read.into()
        })
    }

    fn end(self, host: &mut Host<S>, cause: io::Cause<Self::Error>) {
        host.ends.push(cause);
    }
}
