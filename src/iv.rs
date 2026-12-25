use aws_lc_rs::aead;
use rustls::crypto::cipher;

/// what the nonces of a key are made of, one for each record
pub(crate) struct Iv {
    base: zeroize::Zeroizing<(u32, u64)>,
    next: u64,
}

impl Iv {
    pub(crate) fn new(next: u64, iv: &cipher::Iv) -> Self {
        let mut base = zeroize::Zeroizing::new((0, 0));
        if let Some((high, low)) = iv.as_ref().split_first_chunk() {
            base.0 = u32::from_be_bytes(*high);
            let low = low.first_chunk().copied().unwrap_or_default();
            base.1 = u64::from_be_bytes(low);
        }
        Self { base, next }
    }

    /// the number that comes next
    #[inline]
    pub(crate) const fn next(&self) -> u64 {
        self.next
    }

    /// the next number as a nonce, given once
    #[inline]
    pub(crate) fn take(&mut self) -> [u8; aead::NONCE_LEN] {
        let (high, low) = *self.base;
        let mut nonce = [0; aead::NONCE_LEN];
        let (one, two) = nonce.split_at_mut(size_of::<u32>());
        one.copy_from_slice(&high.to_be_bytes());
        two.copy_from_slice(&(low ^ self.next).to_be_bytes());
        self.next += 1;
        nonce
    }
}
