//! Attacks on what is expected of the claims: a token issued for one recipient presented to
//! another (RFC 8725 §2.8).

use crate::jwt::Jwt;

use super::support::key;

use super::support::token_with;

use crate::jwt::JwtVerificationErrors;

use crate::jwt::ClaimsExpectationErrors;

/// The service that named no audience of its own is the one a token for another is replayed at:
/// an `aud` that came refuses the token there, whether the claims stage was gone through or
/// skipped (RFC 8725 §3.9).
#[test]
fn a_token_for_another_audience_is_refused_where_no_audience_was_named() {
    let token = token_with(r#"{"aud":"https://payments.example"}"#);

    let refused = Some(JwtVerificationErrors::Claims(
        ClaimsExpectationErrors::AudNotExpected,
    ));

    assert_eq!(
        Jwt::verifier(&token)
            .unwrap()
            .headers()
            .verify(&key())
            .err(),
        refused
    );
    assert_eq!(
        Jwt::verifier(&token)
            .unwrap()
            .claims()
            .headers()
            .verify(&key())
            .err(),
        refused
    );
}
