use crate::jwt::Claims;

use crate::jws::Header;

use crate::jws::Verified;

/// A JWT whose signature your key checked and whose claims are what you expected: the header and
/// the claims are the ones it signed.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedJwt {
    header: Header<Verified>,

    claims: Claims<Verified>,
}

impl VerifiedJwt {
    pub(crate) fn new(header: Header<Verified>, claims: Claims<Verified>) -> Self {
        Self { header, claims }
    }

    pub fn header(&self) -> &Header<Verified> {
        &self.header
    }

    pub fn claims(&self) -> &Claims<Verified> {
        &self.claims
    }

    pub fn into_claims(self) -> Claims<Verified> {
        self.claims
    }
}
