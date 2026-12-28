use crate::frame;
use dope::queue;
use dope_manifold::io::{self, layer};
use rustls::{client, kernel, server};
use std::num;

/// the records of a connection, whose side `D` is ours
///
/// ```compile_fail,E0277
/// fn away(records: shin::Records) {
///     std::thread::spawn(move || drop(records));
/// }
/// ```
pub struct Records<D = server::ServerConnectionData> {
    limit: num::NonZeroU16,
    /// `None`: we have said that nothing more comes
    seal: Option<crate::Seal>,
    open: crate::Open,
    after: crate::After<D>,
    /// what the peer has to hear before the end
    alert: Option<rustls::AlertDescription>,
}

impl<D> Records<D> {
    fn new(
        limit: num::NonZeroUsize,
        (secrets, more): (rustls::ExtractedSecrets, kernel::KernelConnection<D>),
    ) -> Result<Self, rustls::Error> {
        use crate::frame::PLAIN;
        if limit.get() > PLAIN {
            return Err(rustls::Error::BadMaxFragmentSize);
        }
        let after = crate::After::new(more);
        Ok(Self {
            limit: limit
                .try_into()
                .map_err(|_error| rustls::Error::BadMaxFragmentSize)?,
            seal: Some(after.seal(secrets.tx)?),
            open: crate::Open::new(secrets.rx)?,
            after,
            alert: None,
        })
    }

    #[inline]
    pub(crate) fn capacity(&self, space: &queue::Space<'_>, margin: usize) -> usize {
        let free = space.spare().saturating_sub(margin);
        free.min(self.limit.get().into())
    }

    /// Seals one record and returns the margin for the next.
    #[inline]
    pub(crate) fn put<'p>(
        &mut self,
        space: queue::Space<'_>,
        size: usize,
        parts: impl DoubleEndedIterator<Item = (usize, &'p [u8])> + Clone,
        mut pad: usize,
    ) -> Result<usize, rustls::Error> {
        use crate::frame::TEXT;
        let mut out = space.window();
        let Some(seal) = self.seal.as_mut() else {
            return Err(rustls::Error::EncryptError);
        };
        let full = |_full| rustls::Error::EncryptError;
        let (number, record) = match seal.next() {
            Ok(number) => (number, out.room(size).map_err(full)?),
            Err(last) => {
                use crate::frame::PAD;
                let both = out.room(frame::RENEW + size).map_err(full)?;
                front(both, parts.clone());
                let (update, record) = both.split_at_mut(frame::RENEW);
                pad = PAD - frame::RENEW;
                (last.renew(update, &mut self.after)?, record)
            }
        };
        number.seal(TEXT, record, parts)?;
        out.keep();
        Ok(pad)
    }

    /// says that nothing more comes, or why
    fn end(
        &mut self,
        space: queue::Space<'_>,
        words: [u8; 2],
    ) -> Result<layer::Said, rustls::Error> {
        let mut out = space.window();
        let Ok(place) = out.hold() else {
            return Ok(layer::Said::Owed);
        };
        let Some(seal) = self.seal.take() else {
            return Ok(layer::Said::Nothing);
        };
        seal.end(words, place)?;
        out.keep();
        Ok(layer::Said::Words)
    }

    /// what the peer hears of it goes out with `flush`
    #[cold]
    fn broken(&mut self, breach: crate::Breach) -> rustls::Error {
        let (alert, cause) = breach.open();
        self.alert = alert;
        cause
    }
}

/// Only the bytes written here move behind the KeyUpdate.
#[cold]
fn front<'p>(both: &mut [u8], parts: impl DoubleEndedIterator<Item = (usize, &'p [u8])>) {
    use crate::frame::{AROUND, HEAD};
    let mut end = both.len() - frame::RENEW - AROUND;
    let text = &mut both[HEAD..];
    for (at, part) in parts.rev() {
        let start = at + part.len();
        if start < end {
            text.copy_within(start..end, start + frame::RENEW);
        }
        end = at;
    }
    if end != 0 {
        text.copy_within(..end, frame::RENEW);
    }
}

impl layer::Maker<server::UnbufferedServerConnection> for Records {
    type Records = Self;

    fn make(
        conn: server::UnbufferedServerConnection,
        limit: num::NonZeroUsize,
    ) -> Result<Self, rustls::Error> {
        Self::new(limit, conn.dangerous_into_kernel_connection()?)
    }
}

impl layer::Maker<client::UnbufferedClientConnection> for Records {
    type Records = Records<client::ClientConnectionData>;

    fn make(
        conn: client::UnbufferedClientConnection,
        limit: num::NonZeroUsize,
    ) -> Result<Self::Records, rustls::Error> {
        Records::new(limit, conn.dangerous_into_kernel_connection()?)
    }
}

impl<D: crate::Side> layer::Records for Records<D> {
    type Error = rustls::Error;
    type Text = io::Joined;

    fn plain<'a>(text: &'a mut io::Joined, input: &'a mut io::Input<'_>) -> &'a mut [u8] {
        &mut input.get_mut()[..text.len()]
    }

    fn leave(text: &mut io::Joined, input: &mut io::Input<'_>, took: usize) {
        text.leave(input, took);
    }

    type Page<'w> = ();

    fn page(_: &io::Seen<'_, '_>) -> Result<(), rustls::Error> {
        Ok(())
    }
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
    ) -> Result<layer::Look, rustls::Error> {
        let bytes = &mut wire.input.get_mut()[text.end()..];
        let left = bytes.len();
        let opened = self.open.next(bytes);
        let Some(opened) = opened.map_err(|breach| self.broken(breach))? else {
            return Ok(layer::Look::None);
        };
        let size = opened.size;
        let plain = self.after.text(&opened);
        if plain.map_err(|cause| self.broken(cause))? {
            text.join(&mut wire.input, opened.text, size);
        } else {
            use crate::after::Word;
            let part = &bytes[opened.text];
            let word = self.after.hear(&wire.seen, opened.kind, part);
            let word = word.map_err(|breach| self.broken(breach))?;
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
        let said = self.end(wire.out.space(), [FATAL, alert.into()])?;
        if said != layer::Said::Owed {
            self.alert = None;
        }
        Ok(said)
    }

    fn close<'w, O, L>(&mut self, wire: &mut io::Io<'w, '_, O>) -> Result<layer::Said, Self::Error>
    where
        O: io::Out<'w, L>,
    {
        self.end(wire.out.space(), [1, 0])
    }

    #[inline]
    fn go<'t, 'w, 's, O, L>(
        &'t mut self,
        out: &'t mut O,
        (): &'t mut Self::Page<'_>,
    ) -> Self::Out<'t, 'w, 's, O, L>
    where
        O: io::Out<'w, L>,
        L: AsRef<[u8]> + Clone + 't,
    {
        crate::Go::new(self, out)
    }
}

const _: () = assert!(size_of::<Records>() <= 128);
