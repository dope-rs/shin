use aws_lc_rs::{aead, error};
use std::ptr;

/// a key of AES-GCM that seals a record in pieces
pub(crate) struct Gcm(ptr::NonNull<aws_lc_sys::EVP_CIPHER_CTX>);

/// a record that is being sealed
pub(crate) struct Run<'a>(&'a mut Gcm);

/// what is set: a key with its cipher, or a nonce
enum Set<'a> {
    Short(&'a [u8; 16]),
    Long(&'a [u8; 32]),
    Nonce(&'a [u8; aead::NONCE_LEN]),
}

/// one call on a record
enum Step<'a> {
    Label(&'a [u8]),
    Here(&'a mut [u8]),
    Over(&'a [u8], &'a mut [u8]),
    Last,
}

fn status(result: std::ffi::c_int) -> Result<(), error::Unspecified> {
    match result {
        1 => Ok(()),
        _ => Err(error::Unspecified),
    }
}

impl Gcm {
    pub(crate) fn new<const N: usize>(key: &[u8; N]) -> Result<Self, error::Unspecified> {
        const { assert!(N == 16 || N == 32) }
        // SAFETY: takes nothing, returns null on failure
        let context = unsafe {
            use aws_lc_sys::EVP_CIPHER_CTX_new;
            EVP_CIPHER_CTX_new()
        };
        let context = ptr::NonNull::new(context).ok_or(error::Unspecified)?;
        let mut gcm = Self(context);
        let set = match (key.first_chunk(), key.first_chunk()) {
            (_, Some(key)) => Set::Long(key),
            (Some(key), None) => Set::Short(key),
            (None, None) => return Err(error::Unspecified),
        };
        gcm.set(set)?;
        Ok(gcm)
    }

    #[inline]
    fn set(&mut self, set: Set<'_>) -> Result<(), error::Unspecified> {
        let (context, none) = (self.0.as_ptr(), ptr::null_mut());
        let (key, nonce) = match set {
            Set::Short(key) => (key.as_ptr(), ptr::null()),
            Set::Long(key) => (key.as_ptr(), ptr::null()),
            Set::Nonce(nonce) => (ptr::null(), nonce.as_ptr()),
        };
        // SAFETY: key and nonce have the sizes of their cipher, null keeps the current setting
        status(unsafe {
            let cipher = match set {
                Set::Short(_) => aws_lc_sys::EVP_aes_128_gcm(),
                Set::Long(_) => aws_lc_sys::EVP_aes_256_gcm(),
                Set::Nonce(_) => ptr::null(),
            };
            aws_lc_sys::EVP_CipherInit_ex(context, cipher, none, key, nonce, 1)
        })
    }

    #[inline]
    pub(crate) fn start(
        &mut self,
        nonce: &[u8; aead::NONCE_LEN],
        label: &[u8],
    ) -> Result<Run<'_>, error::Unspecified> {
        self.set(Set::Nonce(nonce))?;
        let mut run = Run(self);
        run.pass(Step::Label(label))?;
        Ok(run)
    }
}

impl Drop for Gcm {
    fn drop(&mut self) {
        // SAFETY: allocated by `new`, freed once
        unsafe { aws_lc_sys::EVP_CIPHER_CTX_free(self.0.as_ptr()) }
    }
}

impl Run<'_> {
    #[inline]
    fn pass(&mut self, step: Step<'_>) -> Result<(), error::Unspecified> {
        let (text, size, place) = match step {
            Step::Label(text) => (text.as_ptr(), text.len(), ptr::null_mut()),
            Step::Here(text) => {
                let place = text.as_mut_ptr();
                (place.cast_const(), text.len(), place)
            }
            Step::Over(text, place) => {
                let place = place.get_mut(..text.len()).ok_or(error::Unspecified)?;
                (text.as_ptr(), text.len(), place.as_mut_ptr())
            }
            Step::Last => (ptr::null(), 0, ptr::null_mut()),
        };
        // SAFETY: a step has one slice, sealed in place, two disjoint slices of one size, or none
        match unsafe { aws_lc_sys::EVP_Cipher(self.0.0.as_ptr(), place, text, size) } {
            0.. => Ok(()),
            _ => Err(error::Unspecified),
        }
    }

    /// seals `text` where it lies
    #[inline]
    pub(crate) fn here(&mut self, text: &mut [u8]) -> Result<(), error::Unspecified> {
        if text.is_empty() {
            return Ok(());
        }
        self.pass(Step::Here(text))
    }

    /// seals `text` into `place`
    #[inline]
    pub(crate) fn over(&mut self, text: &[u8], place: &mut [u8]) -> Result<(), error::Unspecified> {
        self.pass(Step::Over(text, place))
    }

    #[inline]
    pub(crate) fn end(
        mut self,
        tag: &mut [u8; aead::MAX_TAG_LEN],
    ) -> Result<(), error::Unspecified> {
        const SIZE: std::ffi::c_int = aead::MAX_TAG_LEN as std::ffi::c_int;
        self.pass(Step::Last)?;
        let (context, tag) = (self.0.0.as_ptr(), tag.as_mut_ptr().cast());
        // SAFETY: writes `SIZE` bytes, the size of `tag`
        status(unsafe {
            use aws_lc_sys::{EVP_CIPHER_CTX_ctrl, EVP_CTRL_AEAD_GET_TAG};
            EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG, SIZE, tag)
        })
    }
}
