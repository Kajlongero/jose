use crate::jws::Jws;

use crate::jwt::Jwt;

use crate::key::Key;

use crate::jwa::Hs256;

use crate::key::Secret;

use crate::jwt::Audience;

use crate::jws::VerifierErrors;

use crate::jws::VerificationErrors;

use crate::jwt::JwtVerificationErrors;

use crate::jwt::ClaimsExpectationErrors;

fn key() -> Key<Secret<Hs256>> {
    Key::from_bytes(&[0x2a; 32]).unwrap()
}

/// Of the same alg, and never the one that signed.
fn other_key() -> Key<Secret<Hs256>> {
    Key::from_bytes(&[0x2b; 32]).unwrap()
}

fn signed(claims: &str) -> String {
    Jws::signer()
        .compact()
        .payload(claims)
        .sign(&key())
        .unwrap()
}

/// What verifying refuses, expecting `urn:rs` as the audience.
fn refusal(token: &str, key: &Key<Secret<Hs256>>) -> Option<JwtVerificationErrors> {
    Jwt::verifier(token)
        .unwrap()
        .claims()
        .audience(Audience::single("urn:rs").unwrap())
        .headers()
        .verify(key)
        .err()
}

/// The claims are judged before the signature, so a token they refuse costs no cryptography, a
/// forged one included.
#[test]
fn the_claims_refuse_before_the_signature_is_checked() {
    assert_eq!(
        refusal(&signed(r#"{"aud":"urn:rs","exp":1}"#), &other_key()),
        Some(JwtVerificationErrors::Claims(
            ClaimsExpectationErrors::Expired
        ))
    );
}

/// An extension nobody understood may change what the claims mean, so `crit` is judged before
/// them (RFC 7515 §4.1.11).
#[test]
fn crit_is_judged_before_the_claims() {
    let token = Jws::signer()
        .compact()
        .headers()
        .critical_param("policy", "p")
        .payload(r#"{"aud":"urn:other"}"#)
        .sign(&key())
        .unwrap();

    assert_eq!(
        refusal(&token, &key()),
        Some(JwtVerificationErrors::Token(
            VerificationErrors::CritNotUnderstood
        ))
    );
}

/// Claims all as expected never stand in for the signature: another key of the same alg refuses
/// the token they come in.
#[test]
fn claims_as_expected_still_need_the_signature() {
    let token = signed(r#"{"aud":"urn:rs"}"#);

    assert_eq!(
        refusal(&token, &other_key()),
        Some(JwtVerificationErrors::Token(VerificationErrors::Verifier(
            VerifierErrors::InvalidSignature
        )))
    );
    assert_eq!(refusal(&token, &key()), None);
}
