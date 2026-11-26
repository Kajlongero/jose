use crate::key::Key;

use std::borrow::Cow;

use crate::key::Holds;

use crate::jwk::thumbprint::Thumbprint;

/// What [`set_kid`](super::JwkBuilder::set_kid) takes: a `kid` given as it is, or what makes it
/// from the key being built, as [`Thumbprint::of`]. One door for both, the key not yet out of
/// the builder.
///
/// One impl per kind of string, not one over `Into<String>`: it would conflict with the one over
/// a function (E0119).
///
/// `pub` in a module that can't be named from outside the crate, as `HoldsAlg`: a public builder
/// is bound by it, and nobody else says what a `kid` may come from.
pub trait KidOf<M>
where
    M: Holds,
{
    fn kid_of(self, key: &Key<M>) -> String;
}

impl<M> KidOf<M> for &str
where
    M: Holds,
{
    fn kid_of(self, _key: &Key<M>) -> String {
        self.to_owned()
    }
}

impl<M> KidOf<M> for String
where
    M: Holds,
{
    fn kid_of(self, _key: &Key<M>) -> String {
        self
    }
}

impl<M> KidOf<M> for &String
where
    M: Holds,
{
    fn kid_of(self, _key: &Key<M>) -> String {
        self.clone()
    }
}

impl<M> KidOf<M> for Box<str>
where
    M: Holds,
{
    fn kid_of(self, _key: &Key<M>) -> String {
        self.into_string()
    }
}

impl<M> KidOf<M> for Cow<'_, str>
where
    M: Holds,
{
    fn kid_of(self, _key: &Key<M>) -> String {
        self.into_owned()
    }
}

/// Only a thumbprint: what makes a `kid` from the key is the key's own, not any string.
impl<M, F> KidOf<M> for F
where
    M: Holds,
    F: FnOnce(&Key<M>) -> Thumbprint,
{
    fn kid_of(self, key: &Key<M>) -> String {
        self(key).to_string()
    }
}
