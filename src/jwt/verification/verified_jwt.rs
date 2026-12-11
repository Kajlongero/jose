use crate::jws::Verified;

use crate::jws::VerifiedHeader;

use super::claims_set::Claims;

/// A JWT whose signature your key checked and whose claims are what you expected: the header and
/// the claims are the ones it signed.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedJwt {
    header: VerifiedHeader,

    claims: Claims<Verified>,
}

impl VerifiedJwt {
    pub(crate) fn new(header: VerifiedHeader, claims: Claims<Verified>) -> Self {
        Self { header, claims }
    }

    pub fn header(&self) -> &VerifiedHeader {
        &self.header
    }

    pub fn claims(&self) -> &Claims<Verified> {
        &self.claims
    }

    pub fn into_claims(self) -> Claims<Verified> {
        self.claims
    }
}
