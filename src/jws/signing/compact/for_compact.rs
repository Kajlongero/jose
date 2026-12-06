use crate::header::HeaderBuilder;

use crate::header::targets::Sealed;

use crate::header::targets::HeaderTarget;

use super::compact_signing::CompactSigning;

/// The header of a compact JWS: after it, the payload, and nothing can be signed before it.
///
/// ```compile_fail,E0599
/// use kauthnz_jose::key::Key;
///
/// use kauthnz_jose::jws::Jws;
///
/// use kauthnz_jose::jwa::Hs256;
///
/// use kauthnz_jose::key::Secret;
///
/// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32]).unwrap();
///
/// let _ = Jws::signer().compact().headers().kid("k1").sign(&key);
/// ```
pub struct ForCompact(());

impl ForCompact {
    pub(crate) fn new() -> Self {
        Self(())
    }
}

impl Sealed for ForCompact {}

impl HeaderTarget for ForCompact {}

impl HeaderBuilder<ForCompact> {
    pub fn payload<P>(self, payload: P) -> CompactSigning
    where
        P: Into<Vec<u8>>,
    {
        CompactSigning::new(self.into_header(), payload.into())
    }
}
