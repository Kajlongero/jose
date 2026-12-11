use serde_json::json;

use super::Claims;

use crate::jws::Unverified;

fn read(text: &str) -> Claims<Unverified> {
    Claims::read(text.as_bytes()).unwrap()
}

#[test]
fn each_registered_claim_lands_in_its_own() {
    let claims = read(
        r#"{"iss":"https://as.example","sub":"alice","aud":"rs","exp":5,"nbf":4,"iat":3,"jti":"id","tenant":"acme"}"#,
    );

    assert_eq!(
        claims.iss().map(|iss| iss.as_str()),
        Some("https://as.example")
    );
    assert_eq!(claims.sub().map(|sub| sub.as_str()), Some("alice"));
    assert_eq!(
        claims.aud().map(|aud| aud.values()),
        Some(&["rs".to_owned()][..])
    );
    assert_eq!(claims.exp().map(|exp| exp.as_secs()), Some(5));
    assert_eq!(claims.nbf().map(|nbf| nbf.as_secs()), Some(4));
    assert_eq!(claims.iat().map(|iat| iat.as_secs()), Some(3));
    assert_eq!(claims.jti().map(|jti| jti.as_str()), Some("id"));
    assert_eq!(
        claims.extra(),
        json!({ "tenant": "acme" }).as_object().unwrap()
    );
}

#[test]
fn an_extra_claim_that_is_null_is_no_claim_and_a_null_inside_one_is_kept() {
    let claims = read(r#"{"cnf":null,"act":{"sub":null}}"#);

    assert_eq!(
        claims.extra(),
        json!({ "act": { "sub": null } }).as_object().unwrap()
    );
}
