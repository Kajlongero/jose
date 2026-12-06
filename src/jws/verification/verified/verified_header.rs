use serde_json::Map;

use serde_json::Value;

use crate::jwa::SigningAlgorithm;

use crate::jws::UnverifiedHeader;

/// The same parameters as [`UnverifiedHeader`], now authenticated: the ones the key signed. Only
/// `verify` makes one.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedHeader(UnverifiedHeader);

impl VerifiedHeader {
    pub(crate) fn new(header: UnverifiedHeader) -> Self {
        Self(header)
    }

    /// The one of the key that verified it.
    pub fn alg(&self) -> SigningAlgorithm {
        self.0.alg()
    }

    pub fn b64(&self) -> bool {
        self.0.b64()
    }

    pub fn crit(&self) -> &[String] {
        self.0.crit()
    }

    pub fn typ(&self) -> Option<&str> {
        self.0.typ()
    }

    pub fn cty(&self) -> Option<&str> {
        self.0.cty()
    }

    pub fn kid(&self) -> Option<&str> {
        self.0.kid()
    }

    pub fn jku(&self) -> Option<&str> {
        self.0.jku()
    }

    pub fn x5u(&self) -> Option<&str> {
        self.0.x5u()
    }

    /// Signed, but never validated as a chain.
    pub fn x5c(&self) -> Option<&[String]> {
        self.0.x5c()
    }

    pub fn x5t(&self) -> Option<&str> {
        self.0.x5t()
    }

    pub fn x5t_s256(&self) -> Option<&str> {
        self.0.x5t_s256()
    }

    /// Signed, but never the key it was verified with: that one was yours.
    pub fn jwk(&self) -> Option<&Map<String, Value>> {
        self.0.jwk()
    }

    pub fn extra(&self) -> &Map<String, Value> {
        self.0.extra()
    }
}
