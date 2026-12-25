use crate::{frame, sealed};
use aws_lc_rs::{aead, error};
use rustls::crypto::cipher;
use std::iter;

/// AES reads a text out of the places where its parts lie
enum Cipher {
    Gcm(sealed::gcm::Gcm),
    Cha(Box<aead::LessSafeKey>),
}

/// seals with one key, each of its numbers once
pub(crate) struct Seal {
    cipher: Cipher,
    iv: crate::Iv,
    /// from this number on it seals a KeyUpdate or an alert; nought: the peer has asked for a new key
    last: u64,
}

/// a number of a key, for one record
pub(crate) struct Number<'a> {
    cipher: &'a mut Cipher,
    nonce: [u8; aead::NONCE_LEN],
}

/// a key at its end, which has one number left
pub(crate) struct Last<'a>(&'a mut Seal);

#[cold]
fn broken() -> ! {
    use dope_sys::kernel::raw::Native;
    Native::invalid(format_args!("TLS record"))
}

fn gcm<const N: usize>(key: &cipher::AeadKey) -> Result<Cipher, rustls::Error> {
    let key = key
        .as_ref()
        .try_into()
        .map_err(|_size| crate::Seal::strange())?;
    let key = sealed::gcm::Gcm::new::<N>(key).map_err(|_memory| rustls::Error::EncryptError)?;
    Ok(Cipher::Gcm(key))
}

impl Cipher {
    fn new(
        secrets: &rustls::ConnectionTrafficSecrets,
    ) -> Result<(Self, &cipher::Iv), rustls::Error> {
        Ok(match secrets {
            rustls::ConnectionTrafficSecrets::Aes128Gcm { key, iv } => (gcm::<16>(key)?, iv),
            rustls::ConnectionTrafficSecrets::Aes256Gcm { key, iv } => (gcm::<32>(key)?, iv),
            rustls::ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                use aws_lc_rs::aead::{CHACHA20_POLY1305, UnboundKey};
                let key = UnboundKey::new(&CHACHA20_POLY1305, key.as_ref());
                let key = aead::LessSafeKey::new(key.map_err(|_size| crate::Seal::strange())?);
                (Self::Cha(key.into()), iv)
            }
            _ => return Err(crate::Seal::strange()),
        })
    }
}

impl Seal {
    /// there are no records of TLS 1.3 with this cipher
    #[cold]
    pub(crate) fn strange() -> rustls::Error {
        rustls::Error::General("no records of TLS 1.3 with this cipher".into())
    }

    /// a key for so many records
    pub(crate) fn new(
        limit: u64,
        (next, secrets): (u64, rustls::ConnectionTrafficSecrets),
    ) -> Result<Self, rustls::Error> {
        let (cipher, iv) = Cipher::new(&secrets)?;
        Ok(Self {
            cipher,
            iv: crate::Iv::new(next, iv),
            last: limit.saturating_sub(1),
        })
    }

    /// the peer waits for a new key
    pub(crate) const fn expire(&mut self) {
        self.last = 0;
    }

    /// a number for a record of text; `Last`: a KeyUpdate has to go in front of it
    #[inline]
    pub(crate) fn next(&mut self) -> Result<Number<'_>, Last<'_>> {
        if self.iv.next() < self.last {
            Ok(self.take())
        } else {
            Err(Last(self))
        }
    }

    #[inline]
    fn take(&mut self) -> Number<'_> {
        Number {
            nonce: self.iv.take(),
            cipher: &mut self.cipher,
        }
    }

    /// says that nothing more comes, or why; the key goes with it
    pub(crate) fn end(mut self, words: [u8; 2], place: &mut [u8]) {
        use crate::frame::ALERT;
        let number = self.take();
        number.seal(ALERT, place, iter::once((0, &words[..])));
    }
}

impl Last<'_> {
    /// tells the peer that the next record has another key, and asks for one of its own unless it has asked for ours
    pub(crate) fn renew(self, place: &mut [u8]) {
        use crate::frame::SHAKE;
        let words = [24, 0, 0, 1, u8::from(self.0.last != 0)];
        let number = self.0.take();
        number.seal(SHAKE, place, iter::once((0, &words[..])));
    }
}

impl Number<'_> {
    /// `place` is the whole record, its text in it but for the `parts`
    #[inline]
    pub(crate) fn seal<'p>(
        self,
        kind: u8,
        place: &mut [u8],
        parts: impl Iterator<Item = (usize, &'p [u8])>,
    ) {
        let Some((head, body)) = place.split_first_chunk_mut() else {
            broken()
        };
        *head = frame::head(body.len());
        let Some((text, tag)) = body.split_last_chunk_mut::<{ frame::TAG }>() else {
            broken()
        };
        if let Some(last) = text.last_mut() {
            *last = kind;
        }
        let done = match self.cipher {
            Cipher::Gcm(gcm) => gather(gcm, (&self.nonce, head), text, parts, tag),
            Cipher::Cha(key) => {
                use aws_lc_rs::aead::Nonce;
                for (at, part) in parts {
                    text[at..][..part.len()].copy_from_slice(part);
                }
                let nonce = Nonce::assume_unique_for_key(self.nonce);
                key.seal_in_place_scatter(nonce, aead::Aad::from(&*head), text, &[], tag)
            }
        };
        if done.is_err() {
            broken()
        }
    }
}

/// seals `text` where it lies, and its `parts` out of other places
#[inline]
fn gather<'p>(
    gcm: &mut sealed::gcm::Gcm,
    (nonce, label): (&[u8; aead::NONCE_LEN], &[u8; frame::HEAD]),
    text: &mut [u8],
    parts: impl Iterator<Item = (usize, &'p [u8])>,
    tag: &mut [u8; frame::TAG],
) -> Result<(), error::Unspecified> {
    let mut run = gcm.start(nonce, label)?;
    let mut rest = text;
    let mut done = 0;
    for (at, part) in parts {
        let (here, next) = rest.split_at_mut(at - done);
        let (place, next) = next.split_at_mut(part.len());
        run.here(here)?;
        run.over(part, place)?;
        done = at + part.len();
        rest = next;
    }
    run.here(rest)?;
    run.end(tag)
}
