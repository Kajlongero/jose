use crate::jwt::Jwt;

use crate::jwt::JwtBuilder;

use crate::header::HeaderBuilder;

use crate::header::ProtectedHeader;

use crate::header::targets::Sealed;

use crate::header::targets::HeaderTarget;

/// The side of a JWT being made: nothing exists yet, all of it is yours to decide.
#[derive(Debug)]
pub struct Signing(ProtectedHeader);

impl Jwt {
    /// A JWT to sign. Always a compact JWS (RFC 7519 §1), so there is no serialization to choose:
    /// the header first, then the claims, and the key signs last.
    pub fn signer() -> JwtBuilder<Signing> {
        JwtBuilder::new(Signing(ProtectedHeader::default()))
    }
}

impl JwtBuilder<Signing> {
    /// Its JOSE header (RFC 7519 §5): the parameters of a JWS, the `alg` the one of the key.
    pub fn headers(self) -> HeaderBuilder<Signing> {
        HeaderBuilder::new(self.into_side())
    }
}

impl Sealed for Signing {
    fn header_mut(&mut self) -> &mut ProtectedHeader {
        &mut self.0
    }
}

impl HeaderTarget for Signing {}
