use rustls::{client, kernel, server};

/// a side of a connection, by the name that rustls has for it
pub trait Side: Sized {
    /// whether it may be sent tickets
    const TICKETS: bool;

    fn ticket(more: &mut kernel::KernelConnection<Self>, words: &[u8])
    -> Result<(), rustls::Error>;
}

impl Side for server::ServerConnectionData {
    const TICKETS: bool = false;

    fn ticket(_: &mut kernel::KernelConnection<Self>, _: &[u8]) -> Result<(), rustls::Error> {
        use rustls::InvalidMessage;
        Err(InvalidMessage::UnexpectedMessage("NewSessionTicket").into())
    }
}

impl Side for client::ClientConnectionData {
    const TICKETS: bool = true;

    fn ticket(
        more: &mut kernel::KernelConnection<Self>,
        words: &[u8],
    ) -> Result<(), rustls::Error> {
        more.handle_new_session_ticket(words)
    }
}
