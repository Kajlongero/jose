use crate::key::Key;

use crate::key::Holds;

use crate::jwk::key_types::Exports;

use crate::jwk::key_types::PrivateMembers;

/// What its material exports, so only a private or secret key: the material of a public one
/// exports nothing.
impl<M> Exports for Key<M>
where
    M: Holds,
    M::Held: Exports,
{
    fn private_members(&self) -> Option<PrivateMembers> {
        self.held().private_members()
    }
}
