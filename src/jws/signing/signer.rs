use super::signer_errors::SignerErrors;

use crate::jwa::TypedSigningAlgorithm;

/// What signs the signing input of a JWS (RFC 7515 §5.1): a key of this crate, or a signer of
/// your own. The alg is in its type, not in a value: the header gets `Self::Alg::ALG`, so nothing
/// can say one alg and sign with another.
pub trait Signer {
    /// The one alg it signs as.
    type Alg: TypedSigningAlgorithm;

    /// The signature of `signing_input`, as JWA defines it for `Self::Alg` (RFC 7518 §3).
    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors>;
}
