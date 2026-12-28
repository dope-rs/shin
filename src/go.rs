use crate::frame;
use dope::queue;
use dope_manifold::io::{self, layer};
use o3::{data::bytes, store::vector};

/// from so many bytes on a part of a body is sealed out of the place where it lies
const LEAST: usize = 4 << 10;
/// it begins with a block of the cipher, what comes before that is copied
const BLOCK: usize = 16;
const PARTS: usize = frame::PLAIN / LEAST;
const _: () = assert!(BLOCK <= LEAST && frame::PLAIN < (PARTS + 1) * LEAST);

/// a part of the open record that lies elsewhere
struct Part<'s, L> {
    lent: io::Lent<'s, L>,
    at: u32,
    size: u32,
}

type Parts<'s, L> = vector::Borne<Part<'s, L>, u32, PARTS, vector::Dropped>;

/// the output of the inner protocol for one turn, which leaves in records
pub struct Go<'a, 's, O, L, D> {
    from: &'a mut crate::Records<D>,
    out: &'a mut O,
    /// how much text the open record has
    text: u32,
    parts: Parts<'s, L>,
    is_fin: bool,
    /// failure returned to the layer when this turn ends
    error: Option<rustls::Error>,
}

/// the next bytes of `text` fill `place`, which begins `at` bytes into the record
#[inline]
fn fill<'s, L: AsRef<[u8]> + Clone>(
    parts: &mut Parts<'s, L>,
    (mut place, at): (&mut [u8], u32),
    text: &mut io::Text<'_, 's, L>,
) {
    if place.len() >= LEAST
        && !matches!(text, io::Text::Bytes(..))
        && let Ok(part) = parts.vacant()
    {
        let skip = at.wrapping_neg() as usize % BLOCK;
        let (head, rest) = place.split_at_mut(skip);
        head.copy_from_slice(&text.bytes()[..skip]);
        text.skip(skip);
        if let Some(lent) = text.lend(rest.len()) {
            let at = at + skip as u32;
            let size = rest.len() as u32;
            part.insert(Part { lent, at, size });
            return;
        }
        place = rest;
    }
    place.copy_from_slice(&text.bytes()[..place.len()]);
    text.skip(place.len());
}

impl<'a, O, L, D> Go<'a, '_, O, L, D> {
    #[inline]
    pub(crate) fn new(from: &'a mut crate::Records<D>, out: &'a mut O) -> Self {
        Self {
            from,
            out,
            text: 0,
            parts: vector::Borne::blank(),
            is_fin: false,
            error: None,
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
        if let Err(error) = self.from.put(self.out.space(), size, parts, frame::PAD) {
            self.error = Some(error);
        }
        self.parts.clear();
    }
}

impl<'w, 's, O, L, D> io::Out<'s, L> for Go<'_, 's, O, L, D>
where
    O: io::Out<'w, L>,
    L: AsRef<[u8]> + Clone,
{
    #[inline]
    fn space(&mut self) -> queue::Space<'_> {
        let space = self.out.space();
        let most = self.from.capacity(&space, frame::PAD);
        space.within(frame::HEAD, most as u32, &mut self.text)
    }

    fn send(&mut self, mut text: io::Text<'_, 's, L>) -> Result<(), io::Step> {
        if text.bytes().is_empty() {
            return Ok(());
        }
        let at = self.text;
        if at != 0 {
            let space = self.out.space();
            let most = self.from.capacity(&space, frame::PAD);
            let space = space.within(frame::HEAD, most as u32, &mut self.text);
            if let Ok((&mut [], place)) = space.frame(text.bytes().len()) {
                fill(&mut self.parts, (place, at), &mut text);
                if text.bytes().is_empty() {
                    return Ok(());
                }
            }
            self.close();
            if self.error.is_some() {
                return Err(io::Step::Room);
            }
        }
        let mut space = self.out.space();
        let mut pad = frame::PAD;
        loop {
            use std::iter::once;
            let bytes = text.bytes();
            let left = bytes.len();
            let size = self.from.capacity(&space, pad).min(left);
            if size == 0 {
                return Err(self.out.tide().full());
            }
            let parts = once((0, &bytes[..size]));
            pad = self
                .from
                .put(space.lend(), frame::AROUND + size, parts, pad)
                .map_err(|error| {
                    self.error = Some(error);
                    io::Step::Room
                })?;
            text.skip(size);
            if size == left {
                return Ok(());
            }
        }
    }

    fn frame<const HEAD: usize>(
        &mut self,
        rest: &mut bytes::Rest<L>,
        most: usize,
    ) -> Result<(&mut [u8; HEAD], usize), queue::Full> {
        use crate::frame::MARGIN;
        let space = self.out.space();
        let cap = self.from.capacity(&space, MARGIN);
        if cap < self.text as usize {
            return Err(queue::Full);
        }
        let at = self.text;
        let space = space.within(frame::HEAD, cap as u32, &mut self.text);
        let (head, place) = space.frame(rest.as_ref().len().min(most))?;
        let at = at + HEAD as u32;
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
        if let Some(error) = self.error {
            return Err(error);
        }
        Ok(layer::Went {
            wrote,
            fin: self.is_fin,
        })
    }
}
