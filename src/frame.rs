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
const REST: usize = 65;
/// in so little room no record is begun
const MARGIN: usize = 94;

const _: () = assert!(RENEW + AROUND + 2 <= REST && AROUND + REST < MARGIN);

/// most text of a record that is begun in `spare` free bytes
#[inline]
pub(crate) fn room(spare: usize) -> usize {
    spare.saturating_sub(MARGIN).min(PLAIN)
}

/// how much of `left` bytes goes into records of its own in `spare` free bytes
#[inline]
pub(crate) fn fits(mut spare: usize, left: usize) -> usize {
    let mut count = 0;
    while count < left && spare > MARGIN {
        let size = (AROUND + PLAIN.min(left - count)).min(spare - REST);
        count += size - AROUND;
        spare -= size;
    }
    count
}

/// the header of a record with `size` bytes behind it
#[inline]
pub(crate) const fn head(size: usize) -> [u8; HEAD] {
    let [high, low] = (size as u16).to_be_bytes();
    [TEXT, 3, 3, high, low]
}
