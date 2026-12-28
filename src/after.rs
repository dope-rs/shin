use crate::open;
use dope_manifold::{conn, io};
use rustls::{client, kernel, server};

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

    #[inline]
    pub(crate) fn text(&mut self, record: &open::Opened) -> Result<bool, crate::Breach> {
        if record.kind != crate::frame::SHAKE && self.kept.is_some() {
            let cause = rustls::PeerMisbehaved::MessageInterleavedWithHandshakeMessage;
            return Err(crate::Breach::order(cause));
        }
        let text = record.kind == crate::frame::TEXT && !record.text.is_empty();
        if text {
            self.voids = 0;
        }
        Ok(text)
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
}

impl<D: Side> After<D> {
    #[cold]
    pub(crate) fn hear(
        &mut self,
        seen: &io::Seen<'_, '_>,
        kind: u8,
        part: &[u8],
    ) -> Result<Word, crate::Breach> {
        use crate::frame::{ALERT, SHAKE, TEXT};
        const NOTIFY: u8 = 0;
        const CANCELED: u8 = 90;
        match (kind, part) {
            (TEXT, _) | (ALERT, [_, CANCELED]) => return self.void().map(|()| Word::Nothing),
            (ALERT | SHAKE, []) => {
                let cause = rustls::InvalidMessage::InvalidEmptyPayload;
                return Err(crate::Breach::order(cause));
            }
            (ALERT, [_, NOTIFY]) => return Ok(Word::Over),
            (ALERT, [_, alert]) => return Err(crate::Breach::told(*alert)),
            (ALERT, _) => {
                let cause = rustls::InvalidMessage::UnexpectedMessage("alert");
                return Err(crate::Breach::text(cause));
            }
            (SHAKE, _) => {}
            _ => {
                return Err(crate::Breach::order(
                    rustls::InvalidMessage::InvalidContentType,
                ));
            }
        }
        let full = |_error| {
            crate::Breach::text(rustls::Error::General("TLS handshake storage full".into()))
        };
        let mut kept = self.kept.take();
        let words = if let Some(held) = &mut kept {
            held.push(seen, part).map_err(full)?;
            &held[..]
        } else {
            part
        };
        let (gone, word) = self.obey(words)?;
        if gone == 0 {
            self.void()?;
        }
        if gone < words.len() {
            if let Some(held) = &mut kept {
                held.leave(gone);
            } else {
                let mut held = Box::new(conn::Kept::new());
                held.push(seen, &part[gone..]).map_err(full)?;
                kept = Some(held);
            }
            self.kept = kept;
        }
        Ok(word)
    }

    /// does what the whole messages say; so many bytes of them, and what they mean
    fn obey(&mut self, words: &[u8]) -> Result<(usize, Word), crate::Breach> {
        let mut rest = words;
        while let Some((&[kind, high, a, b], behind)) = rest.split_first_chunk() {
            use rustls::HandshakeType::{KeyUpdate, NewSessionTicket};
            let size = u32::from_be_bytes([0, high, a, b]) as usize;
            match rustls::HandshakeType::from(kind) {
                NewSessionTicket => {
                    let Some(next) = D::ticket(self, size, behind)? else {
                        break;
                    };
                    rest = next;
                    continue;
                }
                KeyUpdate => {}
                _ => return Err(order()),
            }
            let Some((body, behind)) = self.body::<1>(size, behind)? else {
                break;
            };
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
            let open = secrets
                .and_then(crate::Open::new)
                .map_err(crate::Breach::text)?;
            return Ok((words.len(), Word::Key { open, asks }));
        }
        Ok((words.len() - rest.len(), Word::Nothing))
    }

    fn body<'a, const MOST: usize>(
        &mut self,
        size: usize,
        bytes: &'a [u8],
    ) -> Part<(&'a [u8], &'a [u8])> {
        if size > MOST {
            return Err(crate::Breach::text(
                rustls::InvalidMessage::HandshakePayloadTooLarge,
            ));
        }
        let body = bytes.split_at_checked(size);
        if body.is_some() {
            self.void()?;
        }
        Ok(body)
    }
}

fn order() -> crate::Breach {
    crate::Breach::order(rustls::InvalidMessage::UnexpectedMessage("handshake"))
}

type Part<T> = Result<Option<T>, crate::Breach>;

pub(crate) trait Side: Sized {
    fn ticket<'a>(after: &mut After<Self>, size: usize, bytes: &'a [u8]) -> Part<&'a [u8]>;
}

impl Side for server::ServerConnectionData {
    fn ticket<'a>(_: &mut After<Self>, _: usize, _: &'a [u8]) -> Part<&'a [u8]> {
        Err(order())
    }
}

impl Side for client::ClientConnectionData {
    fn ticket<'a>(after: &mut After<Self>, size: usize, bytes: &'a [u8]) -> Part<&'a [u8]> {
        let Some((body, rest)) = after.body::<{ u16::MAX as usize }>(size, bytes)? else {
            return Ok(None);
        };
        after
            .more
            .handle_new_session_ticket(body)
            .map_err(crate::Breach::text)?;
        Ok(Some(rest))
    }
}
