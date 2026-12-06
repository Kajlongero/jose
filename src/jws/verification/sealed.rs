/// Lives apart from [`Verifier`](super::Verifier) because this module can't be named from outside
/// the crate: nobody else can add a verifier.
pub trait Sealed {}
