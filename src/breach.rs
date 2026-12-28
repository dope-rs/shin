/// a rule that the peer has broken: the alert that it hears, if any, and the cause for whoever asks here
pub(crate) struct Breach(Box<(Option<rustls::AlertDescription>, rustls::Error)>);

impl Breach {
    #[cold]
    fn new(say: Option<rustls::AlertDescription>, cause: rustls::Error) -> Self {
        Self(Box::new((say, cause)))
    }

    pub(crate) fn open(self) -> (Option<rustls::AlertDescription>, rustls::Error) {
        *self.0
    }

    /// it has ended the connection itself and hears nothing
    pub(crate) fn told(alert: u8) -> Self {
        Self::new(None, rustls::Error::AlertReceived(alert.into()))
    }

    /// a record or a message that has no place here
    pub(crate) fn order(cause: impl Into<rustls::Error>) -> Self {
        Self::new(
            Some(rustls::AlertDescription::UnexpectedMessage),
            cause.into(),
        )
    }

    /// a message that cannot be read
    pub(crate) fn text(cause: impl Into<rustls::Error>) -> Self {
        Self::new(Some(rustls::AlertDescription::DecodeError), cause.into())
    }

    /// a word that is none
    pub(crate) fn word(cause: impl Into<rustls::Error>) -> Self {
        Self::new(
            Some(rustls::AlertDescription::IllegalParameter),
            cause.into(),
        )
    }

    /// more bytes than a record may have
    pub(crate) fn size() -> Self {
        let say = rustls::AlertDescription::RecordOverflow;
        Self::new(Some(say), rustls::Error::PeerSentOversizedRecord)
    }

    /// changed on its way, or sealed with another key
    pub(crate) fn seal() -> Self {
        Self::new(
            Some(rustls::AlertDescription::BadRecordMac),
            rustls::Error::DecryptError,
        )
    }
}
