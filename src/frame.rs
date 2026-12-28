/// record types (RFC 8446, 5.1)
pub(crate) const ALERT: u8 = 21;
pub(crate) const SHAKE: u8 = 22;
pub(crate) const TEXT: u8 = 23;

pub(crate) const HEAD: usize = 5;
/// most text of a record
pub(crate) const PLAIN: usize = 1 << 14;
pub(crate) const TAG: usize = 16;
/// overhead of a record: its header, the type behind its text, the tag
pub(crate) const AROUND: usize = HEAD + 1 + TAG;
/// a KeyUpdate in its record
pub(crate) const RENEW: usize = AROUND + 5;

/// free behind the records of a turn, for an alert and a KeyUpdate; as much as `dope-tls` leaves
pub(crate) const REST: usize = 65;
pub(crate) const PAD: usize = REST + AROUND;
/// The frame writer leaves room for the largest TLS overhead.
pub(crate) const MARGIN: usize = REST + HEAD + 8 + TAG;

const _: () = assert!(RENEW + AROUND + 2 <= REST && PAD < MARGIN);
