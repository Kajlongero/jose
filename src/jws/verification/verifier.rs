use crate::jwa::TypedSigningAlgorithm;

use super::sealed::Sealed;

use super::verifier_errors::VerifierErrors;

/// What checks the signature of a JWS (RFC 7515 §5.2): a key of this crate. The mirror of
/// [`Signer`](crate::jws::Signer): the alg is in its type, never taken from the token (RFC 8725
/// §3.1).
///
/// Sealed, unlike `Signer`: a verifier of your own could say yes to anything.
///
/// ```compile_fail,E0277
/// use kauthnz_jose::jwa::Hs256;
///
/// use kauthnz_jose::jws::Verifier;
///
/// use kauthnz_jose::jws::VerifierErrors;
///
/// struct SaysYes;
///
/// impl Verifier for SaysYes {
///     type Alg = Hs256;
///
///     fn verify(&self, _: &[u8], _: &[u8]) -> Result<(), VerifierErrors> {
///         Ok(())
///     }
/// }
/// ```
pub trait Verifier: Sealed {
    /// The one alg it verifies.
    type Alg: TypedSigningAlgorithm;

    /// Whether `signature`, as JWA defines it for `Self::Alg` (RFC 7518 §3), is the one of
    /// `signing_input`.
    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors>;
}
