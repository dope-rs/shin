use crate::frame;
use aws_lc_rs::aead;
use std::ops;

/// opens records with one key, in their order
pub(crate) struct Open {
    key: aead::LessSafeKey,
    iv: crate::Iv,
}

/// a record that has been opened where it lies
pub(crate) struct Opened {
    pub(crate) kind: u8,
    pub(crate) text: ops::Range<usize>,
    pub(crate) size: usize,
}

/// where the last byte that is not nought stands, behind it is padding
#[cold]
fn padded(text: &[u8]) -> Result<usize, crate::Breach> {
    let (_, blocks) = text.as_rchunks::<16>();
    let is_zero = |block: &&[u8; 16]| u128::from_ne_bytes(**block) == 0;
    let zeros = 16 * blocks.iter().rev().take_while(is_zero).count();
    let last = text[..text.len() - zeros]
        .iter()
        .rposition(|&byte| byte != 0);
    last.ok_or_else(|| {
        use rustls::PeerMisbehaved;
        crate::Breach::order(PeerMisbehaved::IllegalTlsInnerPlaintext)
    })
}

/// the size of what follows this header
#[inline]
fn judge(&[kind, _, _, high, low]: &[u8; frame::HEAD]) -> Result<usize, crate::Breach> {
    const LEAST: usize = 1 + frame::TAG;
    let size = usize::from(u16::from_be_bytes([high, low]));
    use crate::frame::{PLAIN, TEXT};
    if kind != TEXT {
        use rustls::InvalidMessage;
        return Err(crate::Breach::order(InvalidMessage::InvalidContentType));
    }
    if size > LEAST + PLAIN {
        return Err(crate::Breach::size());
    }
    if size < LEAST {
        return Err(crate::Breach::seal());
    }
    Ok(size)
}

impl Open {
    pub(crate) fn new(
        (next, secrets): (u64, rustls::ConnectionTrafficSecrets),
    ) -> Result<Self, rustls::Error> {
        use crate::Seal;
        use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM};
        let (suite, key, iv) = match &secrets {
            rustls::ConnectionTrafficSecrets::Aes128Gcm { key, iv } => (&AES_128_GCM, key, iv),
            rustls::ConnectionTrafficSecrets::Aes256Gcm { key, iv } => (&AES_256_GCM, key, iv),
            rustls::ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                use aws_lc_rs::aead::CHACHA20_POLY1305;
                (&CHACHA20_POLY1305, key, iv)
            }
            _ => return Err(Seal::strange()),
        };
        let key = aead::UnboundKey::new(suite, key.as_ref()).map_err(|_unfit| Seal::strange())?;
        Ok(Self {
            key: aead::LessSafeKey::new(key),
            iv: crate::Iv::new(next, iv),
        })
    }

    /// opens the first record of `bytes`; `None`: it has not come whole
    #[inline]
    pub(crate) fn next(&mut self, bytes: &mut [u8]) -> Result<Option<Opened>, crate::Breach> {
        let Some((head, rest)) = bytes.split_first_chunk_mut::<{ frame::HEAD }>() else {
            return Ok(None);
        };
        let size = judge(head)?;
        let body = rest.get_mut(..size);
        let Some((text, tag)) = body.and_then(|body| body.split_last_chunk_mut::<{ frame::TAG }>())
        else {
            return Ok(None);
        };
        use aws_lc_rs::aead::Nonce;
        let nonce = Nonce::assume_unique_for_key(self.iv.take());
        let label = aead::Aad::from(&*head);
        let opened = self.key.open_in_place_separate_tag(nonce, label, tag, text);
        opened.map_err(|_forged| crate::Breach::seal())?;
        let (kind, count) = match &*text {
            [text @ .., kind] if *kind != 0 => (*kind, text.len()),
            text => {
                let last = padded(text)?;
                (text[last], last)
            }
        };
        Ok(Some(Opened {
            kind,
            text: frame::HEAD..frame::HEAD + count,
            size: frame::HEAD + size,
        }))
    }
}
