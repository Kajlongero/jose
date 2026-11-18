use crate::key::Key;

use crate::key::Holds;

use crate::jwk::key_types::Publishes;

use crate::jwk::key_types::PublicMembers;

/// What its material publishes: a bound key writes the same members it was read from.
impl<M> Publishes for Key<M>
where
    M: Holds,
    M::Held: Publishes,
{
    fn public_members(&self) -> PublicMembers {
        self.held().public_members()
    }
}
