use crate::frame;
use dope::queue;
use dope_manifold::io::{self, layer};
use rustls::{client, kernel, server};

/// the records of a connection, whose side `D` is ours
///
/// ```compile_fail,E0277
/// fn away(records: shin::Records) {
///     std::thread::spawn(move || drop(records));
/// }
/// ```
pub struct Records<D = server::ServerConnectionData> {
    /// `None`: we have said that nothing more comes
    seal: Option<crate::Seal>,
    open: crate::Open,
    after: crate::After<D>,
    /// what the peer has to hear before the end
    alert: Option<rustls::AlertDescription>,
}

impl<D> Records<D> {
    fn new(
        (secrets, more): (rustls::ExtractedSecrets, kernel::KernelConnection<D>),
    ) -> Result<Self, rustls::Error> {
        let after = crate::After::new(more);
        Ok(Self {
            seal: Some(after.seal(secrets.tx)?),
            open: crate::Open::new(secrets.rx)?,
            after,
            alert: None,
        })
    }

    /// whether there is a key to seal with
    pub(crate) const fn is_open(&self) -> bool {
        self.seal.is_some()
    }

    /// seals a record of `size` bytes, whose text lies in front of `space` but for its `parts`
    #[inline]
    pub(crate) fn put<'p>(
        &mut self,
        mut space: queue::Space<'_>,
        size: usize,
        parts: impl Iterator<Item = (usize, &'p [u8])>,
    ) -> Result<(), queue::Full> {
        if space.spare() < size {
            return Err(queue::Full);
        }
        let number = loop {
            let seal = self.seal.as_mut().ok_or(queue::Full)?;
            match seal.next() {
                Ok(number) => break number,
                Err(last) => {
                    last.renew(front(&mut space, size)?);
                    self.seal = self.after.renew().ok();
                }
            }
        };
        number.seal(frame::TEXT, space.cut(size)?, parts);
        Ok(())
    }

    /// says that nothing more comes, or why
    fn end(&mut self, mut space: queue::Space<'_>, words: [u8; 2]) -> Result<(), queue::Full> {
        use crate::frame::AROUND;
        let Some(seal) = self.seal.take() else {
            return Ok(());
        };
        match space.cut(AROUND + words.len()) {
            Ok(place) => seal.end(words, place),
            Err(full) => {
                self.seal = Some(seal);
                return Err(full);
            }
        }
        Ok(())
    }

    /// what the peer hears of it goes out with `flush`
    #[cold]
    fn broken(&mut self, breach: crate::Breach) -> rustls::Error {
        let (alert, cause) = breach.open();
        self.alert = alert;
        cause
    }
}

/// a place for a KeyUpdate; the open record of `size` bytes moves behind it
#[cold]
fn front<'a>(space: &mut queue::Space<'a>, size: usize) -> Result<&'a mut [u8], queue::Full> {
    use crate::frame::RENEW;
    if space.spare() < RENEW + size {
        return Err(queue::Full);
    }
    space.lend().rest().copy_within(..size, RENEW);
    space.cut(RENEW)
}

impl layer::Maker<server::UnbufferedServerConnection> for Records {
    type Records = Self;

    fn make(conn: server::UnbufferedServerConnection) -> Result<Self, rustls::Error> {
        Self::new(conn.dangerous_into_kernel_connection()?)
    }
}

impl layer::Maker<client::UnbufferedClientConnection> for Records {
    type Records = Records<client::ClientConnectionData>;

    fn make(conn: client::UnbufferedClientConnection) -> Result<Self::Records, rustls::Error> {
        Records::new(conn.dangerous_into_kernel_connection()?)
    }
}

impl<D: crate::Side> layer::Records for Records<D> {
    type Error = rustls::Error;
    type Page = ();
    type Out<'t, 'w, 's, O, L>
        = crate::Go<'t, 's, O, L, D>
    where
        Self: 't,
        O: io::Out<'w, L> + 't,
        L: AsRef<[u8]> + Clone + 't;

    #[inline]
    fn next<O>(
        &mut self,
        wire: &mut io::Io<'_, '_, O>,
        text: &mut io::Joined,
        (): &mut (),
    ) -> Result<layer::Look, rustls::Error> {
        let at = text.end();
        let bytes = &mut wire.input.get_mut()[at..];
        let left = bytes.len();
        let opened = match self.open.next(bytes) {
            Ok(Some(opened)) => opened,
            Ok(None) => return Ok(layer::Look::None),
            Err(breach) => return Err(self.broken(breach)),
        };
        let size = opened.size;
        if opened.kind == frame::TEXT && !opened.text.is_empty() && self.after.is_whole() {
            self.after.text();
            text.join(&mut wire.input, opened.text, size);
        } else {
            use crate::after::Word;
            let mut came = wire.input.lend();
            came.take(at);
            let word = match self.after.hear(&wire.seen, came, opened) {
                Ok(word) => word,
                Err(breach) => return Err(self.broken(breach)),
            };
            text.pass(size);
            match word {
                Word::Nothing => {}
                Word::Over => return Ok(layer::Look::Over),
                Word::Key { open, asks } => {
                    self.open = open;
                    if asks && let Some(seal) = &mut self.seal {
                        seal.expire();
                    }
                }
            }
        }
        Ok(if size == left {
            layer::Look::Last
        } else {
            layer::Look::More
        })
    }

    #[inline]
    fn flush<'w, O, L>(
        &mut self,
        wire: &mut io::Io<'w, '_, O>,
    ) -> Result<layer::Said, rustls::Error>
    where
        O: io::Out<'w, L>,
    {
        const FATAL: u8 = 2;
        let Some(alert) = self.alert else {
            return Ok(layer::Said::Nothing);
        };
        if self.end(wire.out.space(), [FATAL, alert.into()]).is_err() {
            return Ok(layer::Said::Owed);
        }
        self.alert = None;
        Ok(layer::Said::Words)
    }

    fn close<'w, O, L>(&mut self, wire: &mut io::Io<'w, '_, O>) -> Result<(), io::Step>
    where
        O: io::Out<'w, L>,
    {
        const NOTIFY: [u8; 2] = [1, 0];
        if self.end(wire.out.space(), NOTIFY).is_err() {
            return Err(wire.out.tide().full());
        }
        Ok(())
    }

    #[inline]
    fn go<'t, 'w, 's, O, L>(
        &'t mut self,
        seen: &'t io::Seen<'t, 't>,
        out: &'t mut O,
        (): &'t mut (),
    ) -> Self::Out<'t, 'w, 's, O, L>
    where
        O: io::Out<'w, L>,
        L: AsRef<[u8]> + Clone + 't,
    {
        crate::Go::new(self, seen, out)
    }
}

const _: () = assert!(size_of::<Records>() <= 128);
