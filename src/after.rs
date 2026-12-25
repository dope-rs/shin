use crate::open;
use dope_manifold::{conn, io};
use rustls::kernel;

/// what is left of the handshake: its later messages, and the next key of either direction
pub(crate) struct After<D> {
    more: Box<kernel::KernelConnection<D>>,
    /// a message that has not come whole
    kept: Option<Box<conn::Kept>>,
    /// messages and records without text since the last text
    voids: u8,
}

/// what a record without text means for those behind it
pub(crate) enum Word {
    Nothing,
    /// there are none
    Over,
    /// they have this key; `asks`: the peer waits for a new one of ours
    Key {
        open: crate::Open,
        asks: bool,
    },
}

impl<D> After<D> {
    pub(crate) fn new(more: kernel::KernelConnection<D>) -> Self {
        Self {
            more: more.into(),
            kept: None,
            voids: 0,
        }
    }

    /// our key, for as many records as its cipher allows
    pub(crate) fn seal(
        &self,
        secrets: (u64, rustls::ConnectionTrafficSecrets),
    ) -> Result<crate::Seal, rustls::Error> {
        let suite = self.more.negotiated_cipher_suite().tls13();
        let suite = suite.ok_or_else(crate::Seal::strange)?;
        crate::Seal::new(suite.common.confidentiality_limit, secrets)
    }

    /// our next key
    #[cold]
    pub(crate) fn renew(&mut self) -> Result<crate::Seal, rustls::Error> {
        let secrets = self.more.update_tx_secret()?;
        self.seal(secrets)
    }

    /// whether a text may come here, for no message is half
    #[inline]
    pub(crate) const fn is_whole(&self) -> bool {
        self.kept.is_none()
    }

    /// a text has come
    #[inline]
    pub(crate) const fn text(&mut self) {
        self.voids = 0;
    }

    /// a message or a record without text
    fn void(&mut self) -> Result<(), crate::Breach> {
        const MOST: u8 = 32;
        self.voids += 1;
        if self.voids > MOST {
            let cause = rustls::PeerMisbehaved::TooManyEmptyFragments;
            return Err(crate::Breach::order(cause));
        }
        Ok(())
    }

    /// every alert ends the connection, but for `user_canceled`
    fn alert(&mut self, words: &[u8]) -> Result<Word, crate::Breach> {
        const NOTIFY: u8 = 0;
        const CANCELED: u8 = 90;
        match *words {
            [_, NOTIFY] => Ok(Word::Over),
            [_, CANCELED] => self.void().map(|()| Word::Nothing),
            [_, alert] => Err(crate::Breach::told(alert)),
            _ => {
                let cause = rustls::InvalidMessage::UnexpectedMessage("alert");
                Err(crate::Breach::text(cause))
            }
        }
    }
}

impl<D: crate::Side> After<D> {
    /// a record without text
    #[cold]
    pub(crate) fn hear<'w>(
        &mut self,
        seen: &io::Seen<'_, '_>,
        mut came: io::Input<'w>,
        open::Opened { kind, text, size }: open::Opened,
    ) -> Result<Word, crate::Breach> {
        use crate::frame::{ALERT, SHAKE, TEXT};
        let words: &'w [u8] = &came.take(size).unwrap_or_default()[text];
        if !self.is_whole() && kind != SHAKE {
            let cause = rustls::PeerMisbehaved::MessageInterleavedWithHandshakeMessage;
            return Err(crate::Breach::order(cause));
        }
        match kind {
            TEXT => self.void().map(|()| Word::Nothing),
            ALERT | SHAKE if words.is_empty() => {
                let cause = rustls::InvalidMessage::InvalidEmptyPayload;
                Err(crate::Breach::order(cause))
            }
            ALERT => self.alert(words),
            SHAKE => self.shake(seen, &came, words),
            _ => {
                let cause = rustls::InvalidMessage::InvalidContentType;
                Err(crate::Breach::order(cause))
            }
        }
    }

    /// messages of the handshake that come after it
    fn shake<'w>(
        &mut self,
        seen: &io::Seen<'_, '_>,
        came: &io::Input<'w>,
        part: &'w [u8],
    ) -> Result<Word, crate::Breach> {
        let mut kept = self.kept.take().map_or_else(conn::Kept::new, |own| *own);
        kept.push(seen, came, part);
        let (gone, word) = self.obey(&kept)?;
        if gone == 0 {
            self.void()?;
        }
        kept.leave(gone);
        if !kept.is_empty() {
            self.kept = Some(Box::new(kept));
        }
        Ok(word)
    }

    /// does what the whole messages say; so many bytes of them, and what they mean
    fn obey(&mut self, words: &[u8]) -> Result<(usize, Word), crate::Breach> {
        let mut rest = words;
        while let Some((&[kind, high, a, b], behind)) = rest.split_first_chunk() {
            use rustls::HandshakeType;
            let kind = HandshakeType::from(kind);
            let most = match kind {
                HandshakeType::KeyUpdate => 1,
                HandshakeType::NewSessionTicket if D::TICKETS => u16::MAX,
                _ => {
                    let cause = rustls::InvalidMessage::UnexpectedMessage("handshake");
                    return Err(crate::Breach::order(cause));
                }
            };
            let size = u16::from_be_bytes([a, b]);
            if high != 0 || size > most {
                let cause = rustls::InvalidMessage::HandshakePayloadTooLarge;
                return Err(crate::Breach::text(cause));
            }
            let Some((body, behind)) = behind.split_at_checked(size.into()) else {
                break;
            };
            self.void()?;
            if kind == HandshakeType::KeyUpdate {
                return Ok((words.len(), self.update(body, behind)?));
            }
            D::ticket(&mut self.more, body).map_err(crate::Breach::text)?;
            rest = behind;
        }
        Ok((words.len() - rest.len(), Word::Nothing))
    }

    /// nothing stands behind a KeyUpdate in its record
    fn update(&mut self, body: &[u8], behind: &[u8]) -> Result<Word, crate::Breach> {
        const CAUSE: rustls::InvalidMessage = rustls::InvalidMessage::InvalidKeyUpdate;
        let asks = match body {
            [0] => false,
            [1] => true,
            [_] => return Err(crate::Breach::word(CAUSE)),
            _ => return Err(crate::Breach::text(CAUSE)),
        };
        if !behind.is_empty() {
            let cause = rustls::PeerMisbehaved::KeyEpochWithPendingFragment;
            return Err(crate::Breach::order(cause));
        }
        let secrets = self.more.update_rx_secret();
        let open = secrets.and_then(crate::Open::new);
        let open = open.map_err(crate::Breach::text)?;
        Ok(Word::Key { open, asks })
    }
}
