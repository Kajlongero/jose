use super::super::mode::ClosedSet;

/// The material a mode bound to an algorithm keeps: `Public<Es256>` a point of P-256,
/// `Private<Ed25519>` an Ed25519 key pair. Only the pairs that exist implement it, so a
/// [`Key`](super::Key) of any other does not compile.
///
/// `pub` in a module that can't be named from outside the crate, as `ClosedSet`: a public
/// `Key<M>` is bounded by it, and nobody else says what a mode holds.
pub trait Holds: ClosedSet {
    type Held;
}
