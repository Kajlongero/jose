use crate::jws::Jws;

use crate::jwt::Jwt;

use crate::key::Key;

use crate::jwa::Hs256;

use crate::key::Secret;

use crate::jwt::JwtReadErrors;

use crate::jwt::ClaimsReadErrors;

/// The key every token here is signed with.
pub(super) fn key() -> Key<Secret<Hs256>> {
    Key::from_bytes(&[0x2a; 32]).unwrap()
}

/// A compact JWS signed with a real key, whose payload is `claims` as it is written.
pub(super) fn token_with(claims: &str) -> String {
    Jws::signer()
        .compact()
        .payload(claims)
        .sign(&key())
        .unwrap()
}

/// What reading the JWT of `claims` refuses in its claims set, if anything.
pub(super) fn refused(claims: &str) -> Option<ClaimsReadErrors> {
    match Jwt::verifier(&token_with(claims)) {
        Err(JwtReadErrors::Claims(error)) => Some(error),

        Err(error) => panic!("refused as a token, not by its claims: {error}"),

        Ok(_) => None,
    }
}
