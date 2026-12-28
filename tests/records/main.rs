pub(crate) mod breaks;
pub(crate) mod far;
pub(crate) mod inner;
pub(crate) mod judge;
mod keys;
mod memory;
mod talk;

use dope::wake;
use dope_manifold::{
    io::{self, layer},
    keep,
};
use dope_test::{alloc, play};
use rustls::server;
use std::{fmt, rc};

#[global_allocator]
static ALLOC: alloc::Tracker = alloc::Tracker;

pub(crate) type Serves<'d, R> = dope_tls::Server<'d, R>;
pub(crate) type Dials = dope_tls::Client<shin::Records>;
pub(crate) type Accept<'d, R> =
    Row<'d, dope_tls::Wire<'d, Serves<'d, R>, inner::Inner<Serves<'d, R>>>>;
pub(crate) type Dial<'d> = Row<'d, dope_tls::Wire<'d, Dials, inner::Inner<Dials>>>;

/// who makes the records of a server
pub(crate) trait Made:
    layer::Maker<server::UnbufferedServerConnection, Records: layer::Records<Error = rustls::Error>>
{
}

impl Made for dope_tls::Library {}
impl Made for shin::Records {}

/// a connection in memory
pub(crate) struct Row<'d, T: io::Protocol<'d>> {
    pub(crate) tls: T,
    pub(crate) hold: T::Hold,
    pub(crate) wire: play::Wire<'d>,
    pub(crate) work: T::Work,
    pub(crate) message: keep::Message,
}

fn make<'d, H, W: keep::Keep<'d, H>>(host: &mut H) -> W {
    W::make(host, &mut Default::default())
}

impl<'d, T> Row<'d, T>
where
    T: io::Protocol<'d, Hold = inner::Hold, Load = rc::Rc<[u8]>>,
    T::Error: fmt::Debug,
{
    pub(crate) fn new(host: &mut T::Host, wake: wake::Wake<'d>, size: usize) -> Self {
        use dope_manifold::io::Origin;
        let from = Origin {
            door: 0,
            peer: None,
            alpn: None,
            leaf: None,
        };
        let mut wire = play::Wire::new(wake, 1 << 19);
        wire.output.bytes = vec![0; size].into_boxed_slice();
        let mut hold = inner::Hold::default();
        Self {
            tls: T::open(host, &mut hold, from),
            hold,
            wire,
            work: make(host),
            message: keep::Message::default(),
        }
    }

    pub(crate) fn run(&mut self, host: &mut T::Host) -> Result<keep::Said, T::Error> {
        use dope_test::Clock;
        self.wire.now = Clock::at(self.wire.now.ns() + 1);
        let site = (&mut self.hold, host);
        self.message
            .run(&mut self.work, &mut self.tls, site, &mut self.wire.lend())
    }

    pub(crate) fn step(&mut self, host: &mut T::Host) -> io::Step {
        self.run(host).expect("turn").pause.step
    }

    /// what the peer has sent lands, a turn, and the peer hears what comes of it
    pub(crate) fn go(&mut self, host: &mut T::Host, far: &mut far::Far) -> io::Step {
        self.wire.input.land(&far.send());
        let step = self.step(host);
        far.hear(&self.wire.send());
        step
    }

    pub(crate) fn shake(&mut self, host: &mut T::Host, far: &mut far::Far) {
        for _ in 0..12 {
            self.go(host, far);
            if self.hold.is_open && !far.is_busy() {
                far.sizes.clear();
                self.hold.runs.clear();
                return;
            }
        }
        panic!("handshake");
    }
}

/// an open connection to a server of ours
pub(crate) struct Met<'d, R: Made> {
    pub(crate) host: inner::Host<Serves<'d, R>>,
    pub(crate) row: Accept<'d, R>,
    pub(crate) far: far::Far,
}

impl<'d, R: Made> Met<'d, R> {
    pub(crate) fn new(
        (bell, line): (&'d wake::Bell, &'d dope_tls::Line),
        pair: &far::Pair,
        size: usize,
    ) -> Self {
        let door = pair.server.clone().try_into().expect("door");
        let mut host = inner::Host::new(Serves::new(door, line));
        let mut row = Accept::new(&mut host, bell.wake(0), size);
        let mut far = far::Far::dials(pair);
        row.shake(&mut host, &mut far);
        Self { host, row, far }
    }

    pub(crate) fn go(&mut self) -> io::Step {
        self.row.go(&mut self.host, &mut self.far)
    }
}

pub(crate) fn body(size: usize) -> Vec<u8> {
    (0..size).map(|at| (at * 7 + size) as u8).collect()
}
