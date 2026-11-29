/// Lives apart from [`HeaderTarget`](super::HeaderTarget) because this module can't be named
/// from outside the crate: nobody else can add a target. The crate's own sides implement it
/// through `crate::shared::HeaderTargetSealed`.
pub trait Sealed {}
