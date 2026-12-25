use dope::{queue, timer, wake};
use dope_manifold::{
    conn,
    io::{self, layer},
    worker,
};
use o3::{data::bytes, proof::region};
use std::{mem, num, os::unix};

type Tls<'d> = dope_tls::Server<'d, shin::Records>;

pub(super) struct Start {
    pub(super) door: std::net::TcpListener,
    pub(super) end: unix::net::UnixStream,
    pub(super) config: rustls::ServerConfig,
}

pub(super) struct Host<'d>(Tls<'d>);

impl worker::Host for Host<'_> {
    type Log = ();
}

const fn count(n: u32) -> num::NonZeroU32 {
    num::NonZeroU32::new(n).expect("count")
}

impl Start {
    pub(super) fn run(self) {
        use dope::{limit::Purse, random::Seed};
        use dope_sys::ring::{Depth, Plan};
        use dope_test::HOUSE;
        let plan = Plan {
            entries: Depth::fixed::<256>(),
            returns: Depth::fixed::<512>(),
            files: count(140),
        };
        let mut store = (
            conn::Rooms::new::<Start>(count(128)).expect("rooms"),
            wake::Bell::new().expect("bell"),
            conn::Purse::new(
                Purse {
                    house: HOUSE,
                    line: count(128),
                    tails: 128,
                    windows: 64,
                    pool: 1 << 28,
                    workers: num::NonZeroU32::MIN,
                },
                &Seed::from_bytes([5; 16]),
            ),
        );
        queue::Ring::mount(&plan, &mut store, self).expect("mount");
    }
}

impl queue::Start for Start {
    type Store = (conn::Rooms, wake::Bell, conn::Purse);
    type Bed<'d> = (
        conn::Bed<'d, Self, worker::Zero>,
        mem::MaybeUninit<dope_tls::Line<'d>>,
    );
    type Out = ();

    fn start<'d>(
        self,
        ring: &mut queue::Ring<'d>,
        _: region::Sprout<'d, ()>,
        (rooms, bell, purse): &'d mut Self::Store,
        (bed, line): &'d mut Self::Bed<'d>,
    ) where
        Self: 'd,
    {
        use dope_manifold::worker::Worker;
        use std::os::fd::AsFd as _;
        let line = line.write(dope_tls::Line::new());
        let mut host = Host(Tls::new(self.config, line));
        let port = ring.files(1).expect("port").at(0);
        ring.install(port, self.door.as_fd()).expect("door");
        let door = conn::Listen::new([(port, 8)], (), purse);
        let kinds = rooms.mount(bed, ring, door, &mut host).expect("listen");
        let mut worker = Worker {
            ring,
            bell,
            host,
            kinds,
        };
        worker.watch(&self.end).expect("watch");
        worker.run();
    }
}

impl io::Pace for Start {
    const READ: timer::Span = timer::Span::ms(10_000);
    const WAIT: timer::Span = Self::READ;
    const SEND: timer::Span = Self::READ;
    const SHUT: Option<timer::Span> = Some(timer::Span::ms(500));
    const UNITS: u32 = 32;
}

impl<'d> conn::Kind<'d> for Start {
    type Protocol = dope_tls::Wire<'d, Tls<'d>, Http>;
    type Intake = conn::Pick<128, 64>;
    type Pace = Self;
    type Door = conn::Listen<'d, (), 1>;
    const BESIDE: bool = false;
}

/// `/n` has a body of n bytes, `/echo` sends back what it gets
pub(super) enum Http {
    Head,
    Body(bytes::Rest<&'static [u8]>, bool),
    Echo(usize, bool),
}

impl<'d> layer::Secure<'d, Tls<'d>> for Http {
    fn tls(host: &mut Host<'d>, (): &mut (), _: u8) -> Option<Tls<'d>> {
        Some(host.0.clone())
    }
}

impl Http {
    /// the next state behind a head, which is out
    fn head<'w, O: io::Out<'w, &'static [u8]>>(
        wire: &mut io::Io<'w, '_, O>,
    ) -> Result<Self, io::Step> {
        use std::io::Write as _;
        let text = wire.input.bytes();
        let Some(end) = text.windows(4).position(|part| part == b"\r\n\r\n") else {
            let step = if text.is_empty() {
                io::Step::Rest
            } else {
                io::Step::Read
            };
            return Err(step);
        };
        let head = str::from_utf8(&text[..end]).expect("head");
        let path = head.split(' ').nth(1).expect("path");
        let find = |name| head.lines().find_map(|line| line.strip_prefix(name));
        let last = find("Connection: close").is_some();
        let size = find("Content-Length: ").map_or(0, |size| size.parse().expect("size"));
        let (next, size) = match path {
            "/echo" => (Self::Echo(size, last), size),
            path => {
                use crate::DATA;
                let size: usize = path[1..].parse().expect("a number");
                (Self::Body(DATA[..size].into(), last), size)
            }
        };
        let mut answer = Vec::new();
        write!(answer, "HTTP/1.1 200 OK\r\ncontent-length: {size}\r\n\r\n").expect("text");
        if wire.out.space().put(&answer).is_err() {
            return Err(wire.out.tide().full());
        }
        wire.input.take(end + 4);
        Ok(next)
    }
}

impl<'d> io::Protocol<'d> for Http {
    type Host = Host<'d>;
    type Hold = ();
    type Work = ();
    type Load = &'static [u8];
    type Error = io::Step;
    const RX: usize = 32_768;
    const TX: usize = 65_536;
    const DUPLEX: bool = true;
    const FIRST: bool = false;

    fn open(_: &mut Host<'d>, (): &mut (), _: io::Origin<'_>) -> Self {
        Self::Head
    }

    fn turn<'w, O: io::Out<'w, &'static [u8]>>(
        &mut self,
        io::Turn { io: wire, .. }: io::Turn<'_, 'w, 'd, Self, O>,
    ) -> Result<io::Pause, Self::Error> {
        loop {
            use dope_manifold::io::Text;
            let last = match self {
                Self::Head => match Self::head(wire) {
                    Ok(next) => {
                        *self = next;
                        continue;
                    }
                    Err(step) => return Ok(step.into()),
                },
                Self::Body(rest, last) => {
                    if let Err(step) = wire.out.send(Text::Load(rest)) {
                        return Ok(step.into());
                    }
                    *last
                }
                Self::Echo(left, last) => {
                    let mut part = wire.input.bytes().len().min(*left);
                    let count = part;
                    let sent = wire.out.send(Text::Came(&mut wire.input, &mut part));
                    *left -= count - part;
                    if let Err(step) = sent {
                        return Ok(step.into());
                    }
                    if *left != 0 {
                        return Ok(io::Step::Read.into());
                    }
                    *last
                }
            };
            *self = Self::Head;
            if last {
                return Ok(io::Step::Close.into());
            }
        }
    }
}
