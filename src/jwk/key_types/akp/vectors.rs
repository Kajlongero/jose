//! The three keys of RFC 9964 A.1, of ML-DSA-44, -65 and -87, each with a seed of 32 zero bytes
//! and a `kid` that is its thumbprint (§6). Read as a JWK, whole: a refusal here is a bug of the
//! reading.

use crate::jwk::Jwk;

use crate::key::Key;

use crate::base64url;

use serde_json::json;

use crate::key::Holds;

use serde_json::Value;

use crate::key::Public;

use crate::jwa::MlDsa44;

use crate::jwa::MlDsa65;

use crate::jwa::MlDsa87;

use crate::key::Private;

use crate::jwk::FitErrors;

use crate::jwk::JwkErrors;

use crate::jwk::Thumbprint;

use crate::jwk::key::JwkHolds;

use crate::jwk::mode::HoldsAlg;

use ml_dsa::EncodedVerifyingKey;

use crate::jwk::fit::ModeOperations;

use crate::jwk::key_types::Publishes;

use crate::key::material::MlDsaPrivateKey;

use super::super::private_members::Exports;

const RFC_9964_KEYS: &str = include_str!("../../../../testdata/akp/rfc9964_ml_dsa_keys.json");

fn member<'a>(key: &'a Value, name: &str) -> &'a str {
    key.get(name).and_then(Value::as_str).unwrap()
}

fn keys() -> Vec<Value> {
    let Value::Array(keys) = serde_json::from_str(RFC_9964_KEYS).unwrap() else {
        panic!("not an array");
    };

    assert_eq!(keys.len(), 3);

    keys
}

/// The public JWK of A.1, as it prints it.
fn public_jwk(key: &Value) -> Value {
    json!({
        "kty": "AKP",
        "alg": member(key, "alg"),
        "kid": member(key, "kid"),
        "pub": member(key, "pub"),
    })
}

fn with(mut jwk: Value, name: &str, value: Value) -> Value {
    if let Value::Object(members) = &mut jwk {
        members.insert(name.to_owned(), value);
    }

    jwk
}

fn without(mut jwk: Value, name: &str) -> Value {
    if let Value::Object(members) = &mut jwk {
        members.remove(name);
    }

    jwk
}

fn private_jwk(key: &Value) -> Value {
    with(public_jwk(key), "priv", json!(member(key, "priv")))
}

fn read(key: &Value) -> (Jwk<Public>, Jwk<Private>) {
    let source = member(key, "source");

    let public = match Jwk::read_public(public_jwk(key).to_string().as_bytes()) {
        Ok(public) => public,

        Err(error) => panic!("{source}: {error:?}"),
    };

    let private = match Jwk::read_private(private_jwk(key).to_string().as_bytes()) {
        Ok(private) => private,

        Err(error) => panic!("{source}: {error:?}"),
    };

    (public, private)
}

/// What this crate writes for a key bound by its type: the members it exports and, built with
/// its thumbprint as `kid`, that thumbprint and its private JWK.
struct Written {
    exported: Vec<(String, String)>,

    thumbprint: String,

    json: String,
}

fn built<M>(key: Key<M>) -> Written
where
    M: Holds + HoldsAlg + ModeOperations + JwkHolds<Held = Key<M>>,
    <M as Holds>::Held: Publishes + Exports,
{
    let exported = key
        .private_members()
        .unwrap()
        .iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();

    let jwk = Jwk::from_key(key).set_kid(Thumbprint::of).build().unwrap();

    Written {
        exported,
        thumbprint: jwk.thumbprint().to_string(),
        json: jwk.into_private_json().unwrap().as_str().to_owned(),
    }
}

/// The key of A.1 bound to its algorithm by its type, from its seed: its identity is the one of
/// the type, not the `alg` of a JWK.
fn bound(key: &Value) -> Written {
    let public = base64url::decode(member(key, "pub")).unwrap();

    let seed: [u8; 32] = base64url::decode(member(key, "priv"))
        .unwrap()
        .try_into()
        .unwrap();

    match member(key, "alg") {
        "ML-DSA-44" => built(Key::<Private<MlDsa44>>::from_held(
            MlDsaPrivateKey::from_bytes(
                <&EncodedVerifyingKey<ml_dsa::MlDsa44>>::try_from(public.as_slice()).unwrap(),
                &seed,
            )
            .unwrap(),
        )),

        "ML-DSA-65" => built(Key::<Private<MlDsa65>>::from_held(
            MlDsaPrivateKey::from_bytes(
                <&EncodedVerifyingKey<ml_dsa::MlDsa65>>::try_from(public.as_slice()).unwrap(),
                &seed,
            )
            .unwrap(),
        )),

        _ => built(Key::<Private<MlDsa87>>::from_held(
            MlDsaPrivateKey::from_bytes(
                <&EncodedVerifyingKey<ml_dsa::MlDsa87>>::try_from(public.as_slice()).unwrap(),
                &seed,
            )
            .unwrap(),
        )),
    }
}

/// Unbound, the members of the key and the `alg` it declared, which its bytes don't say.
#[test]
fn every_key_of_rfc_9964_is_read_and_written_back_as_it_came() {
    for key in &keys() {
        let source = member(key, "source");

        let (public, private) = read(key);

        let written = format!(
            r#"{{"alg":"{}","kid":"{}","kty":"AKP","pub":"{}"}}"#,
            member(key, "alg"),
            member(key, "kid"),
            member(key, "pub")
        );

        assert_eq!(public.to_public_json(), written, "{source}");

        assert_eq!(private.to_public_json(), written, "{source}");
    }
}

/// RFC 9964 §6: the thumbprint of an AKP key hashes `alg`, `kty` and `pub`, and A.1 prints it as
/// the `kid` of each key. The same unbound, from the `alg` it declared, and bound, from its type.
#[test]
fn the_thumbprint_of_each_key_of_rfc_9964_is_its_kid() {
    for key in &keys() {
        let (public, private) = read(key);

        let kid = member(key, "kid");

        assert_eq!(public.thumbprint().to_string(), kid);

        assert_eq!(private.thumbprint().to_string(), kid);

        assert_eq!(bound(key).thumbprint, kid);
    }
}

/// Bound, each key of A.1 exports the members the RFC prints, `alg` among them; given its
/// thumbprint as `kid`, it is written as the JWK the RFC prints, with the `use` of its algorithm.
#[test]
fn each_key_of_rfc_9964_bound_is_written_as_the_rfc_prints_it() {
    for key in &keys() {
        let written = bound(key);

        let members: Vec<(String, String)> = [
            ("alg", member(key, "alg")),
            ("kty", "AKP"),
            ("priv", member(key, "priv")),
            ("pub", member(key, "pub")),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .into();

        assert_eq!(written.exported, members, "{}", member(key, "source"));

        let printed = format!(
            r#"{{"alg":"{}","kid":"{}","kty":"AKP","priv":"{}","pub":"{}","use":"sig"}}"#,
            member(key, "alg"),
            member(key, "kid"),
            member(key, "priv"),
            member(key, "pub")
        );

        assert_eq!(written.json, printed, "{}", member(key, "source"));
    }
}

/// RFC 9964 §3: every AKP key declares its `alg`. Refused when read, in both modes, though its
/// length leaves one algorithm.
#[test]
fn an_akp_jwk_without_alg_is_refused_when_read() {
    for key in &keys() {
        let missing = Some(JwkErrors::Fit(FitErrors::MissingAlg));

        assert_eq!(
            Jwk::read_public(without(public_jwk(key), "alg").to_string().as_bytes()).err(),
            missing
        );

        assert_eq!(
            Jwk::read_private(without(private_jwk(key), "alg").to_string().as_bytes()).err(),
            missing
        );
    }
}

/// The `alg` of an AKP JWK has to be one whose public keys have the length of its `pub` (RFC
/// 9964 §5): another one is refused when read, and so is a `pub` of a length no algorithm has.
#[test]
fn an_akp_jwk_whose_pub_is_not_of_its_alg_is_refused_when_read() {
    let [ml_dsa_44, ..] = <[Value; 3]>::try_from(keys()).unwrap();

    let other_alg = with(public_jwk(&ml_dsa_44), "alg", json!("ML-DSA-65"));

    assert_eq!(
        Jwk::read_public(other_alg.to_string().as_bytes()).err(),
        Some(JwkErrors::Fit(FitErrors::AlgAndKey))
    );

    let mut longer = base64url::decode(member(&ml_dsa_44, "pub")).unwrap();

    longer.push(0);

    let no_alg_has_it = with(
        public_jwk(&ml_dsa_44),
        "pub",
        json!(base64url::encode(&longer)),
    );

    assert_eq!(
        Jwk::read_public(no_alg_has_it.to_string().as_bytes()).err(),
        Some(JwkErrors::Fit(FitErrors::NoAlgorithm))
    );
}
