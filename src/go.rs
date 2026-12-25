use crate::frame;
use dope::queue;
use dope_manifold::io::{self, layer};
use o3::{data::bytes, store::vector};

/// from so many bytes on a part of a body is sealed out of the place where it lies
const LEAST: usize = 4 << 10;
/// it begins with a block of the cipher, what comes before that is copied
const BLOCK: usize = 16;

/// a part of the open record that lies elsewhere
struct Part<'s, L> {
    lent: io::Lent<'s, L>,
    at: u32,
    size: u32,
}

type Parts<'s, L> = vector::Borne<Part<'s, L>, u32, { frame::PLAIN / LEAST }, vector::Dropped>;

/// the output of the inner protocol for one turn, which leaves in records
pub struct Go<'a, 's, O, L, D> {
    from: &'a mut crate::Records<D>,
    seen: &'a io::Seen<'a, 'a>,
    out: &'a mut O,
    /// how much text the open record has
    text: u32,
    parts: Parts<'s, L>,
    is_fin: bool,
    /// there was no key for a record
    is_over: bool,
}

/// the room for text behind the header of the open record
#[inline]
fn within<'a>(space: queue::Space<'a>, text: &'a mut u32) -> queue::Space<'a> {
    use crate::frame::room;
    let most = room(space.spare());
    space.within(frame::HEAD, most as u32, text)
}

/// the next bytes of `text` fill `place`, which begins `at` bytes into the record
#[inline]
fn fill<'s, L: AsRef<[u8]> + Clone>(
    parts: &mut Parts<'s, L>,
    (place, at): (&mut [u8], u32),
    text: &mut io::Text<'_, 's, L>,
) {
    let size = place.len();
    let mut part = None;
    if size >= LEAST && !matches!(text, io::Text::Bytes(..)) {
        part = parts.vacant().ok();
    }
    let mut skip = size;
    if part.is_some() {
        skip = at.wrapping_neg() as usize % BLOCK;
    }
    place[..skip].copy_from_slice(&text.bytes()[..skip]);
    text.skip(skip);
    if let Some(part) = part
        && let Some(lent) = text.lend(size - skip)
    {
        part.insert(Part {
            lent,
            at: at + skip as u32,
            size: (size - skip) as u32,
        });
    }
}

impl<'a, O, L, D> Go<'a, '_, O, L, D> {
    #[inline]
    pub(crate) fn new(
        from: &'a mut crate::Records<D>,
        seen: &'a io::Seen<'a, 'a>,
        out: &'a mut O,
    ) -> Self {
        Self {
            from,
            seen,
            out,
            text: 0,
            parts: vector::Borne::blank(),
            is_fin: false,
            is_over: false,
        }
    }

    /// seals the open record, the next one is blank
    fn close<'w>(&mut self)
    where
        O: io::Out<'w, L>,
        L: AsRef<[u8]> + Clone,
    {
        use std::mem::take;
        let size = frame::AROUND + take(&mut self.text) as usize;
        let parts = self.parts.as_ref().iter();
        let parts = parts.map(|part| (part.at as usize, &part.lent.as_ref()[..part.size as usize]));
        self.is_over |= self.from.put(self.out.space(), size, parts).is_err();
        while let Ok(part) = self.parts.last() {
            part.take();
        }
    }

    /// records of their own for `text`, sealed out of the place where it lies
    fn straight<'w>(&mut self, text: &mut io::Text<'_, '_, L>) -> Result<(), io::Step>
    where
        O: io::Out<'w, L>,
        L: AsRef<[u8]> + Clone,
    {
        use crate::frame::fits;
        let left = text.bytes().len();
        let mut count = fits(self.out.space().spare(), left);
        if count < left && self.out.widen(self.seen).is_ok() {
            count = fits(self.out.space().spare(), left);
        }
        while count != 0 {
            use std::iter::once;
            let size = count.min(frame::PLAIN);
            let parts = once((0, &text.bytes()[..size]));
            let space = self.out.space();
            if self.from.put(space, frame::AROUND + size, parts).is_err() {
                self.is_over |= !self.from.is_open();
                return Err(io::Step::Room);
            }
            text.skip(size);
            count -= size;
        }
        if text.bytes().is_empty() {
            Ok(())
        } else {
            Err(self.out.tide().full())
        }
    }
}

impl<'w, 's, O, L, D> io::Out<'s, L> for Go<'_, 's, O, L, D>
where
    O: io::Out<'w, L>,
    L: AsRef<[u8]> + Clone,
{
    #[inline]
    fn space(&mut self) -> queue::Space<'_> {
        within(self.out.space(), &mut self.text)
    }

    #[inline]
    fn near(&mut self, _: usize) -> queue::Space<'_> {
        self.space()
    }

    #[inline]
    fn widen(&mut self, seen: &io::Seen<'_, '_>) -> Result<(), queue::Full> {
        self.out.widen(seen)
    }

    fn send(&mut self, mut text: io::Text<'_, 's, L>) -> Result<(), io::Step> {
        if text.bytes().is_empty() {
            return Ok(());
        }
        let at = self.text;
        if at != 0 {
            let space = within(self.out.space(), &mut self.text);
            if let Ok((&mut [], place)) = space.frame(text.bytes().len()) {
                fill(&mut self.parts, (place, at), &mut text);
                if text.bytes().is_empty() {
                    return Ok(());
                }
            }
            self.close();
        }
        self.straight(&mut text)
    }

    fn frame<const HEAD: usize>(
        &mut self,
        rest: &mut bytes::Rest<L>,
        most: usize,
    ) -> Result<(&mut [u8; HEAD], usize), queue::Full> {
        let at = self.text + HEAD as u32;
        let space = within(self.out.space(), &mut self.text);
        let (head, place) = space.frame(rest.as_ref().len().min(most))?;
        let count = place.len();
        fill(&mut self.parts, (place, at), &mut io::Text::Load(rest));
        Ok((head, count))
    }

    #[inline]
    fn tide(&mut self) -> io::Tide {
        match self.out.tide() {
            io::Tide::Clear if self.text != 0 => io::Tide::Busy,
            tide => tide,
        }
    }

    #[inline]
    fn fin(&mut self) {
        self.is_fin = true;
    }
}

impl<'w, 's, O, L, D> layer::Way<'s, L> for Go<'_, 's, O, L, D>
where
    O: io::Out<'w, L>,
    L: AsRef<[u8]> + Clone,
{
    type Error = rustls::Error;

    fn end(mut self) -> Result<layer::Went, rustls::Error> {
        let wrote = self.text != 0;
        if wrote {
            self.close();
        }
        if self.is_over {
            return Err(rustls::Error::EncryptError);
        }
        Ok(layer::Went {
            wrote,
            fin: self.is_fin,
        })
    }
}
