use crate::jws::Jws;

use crate::key::Key;

use crate::base64url;

use serde_json::Value;

use crate::key::Public;

use crate::jwa::MlDsa44;

use crate::jwa::MlDsa65;

use crate::jwa::MlDsa87;

use crate::key::Private;

use ml_dsa::MlDsaParams;

use super::verifier::Verifier;

use ml_dsa::EncodedVerifyingKey;

use crate::key::material::MlDsaPublicKey;

use crate::key::material::MlDsaPrivateKey;

use super::verifier_errors::VerifierErrors;

/// RFC 9964 A.1: for each alg, a key whose seed is 32 zero bytes and a compact JWS it signed.
const RFC_9964_KEYS: &str = include_str!("../../../testdata/akp/rfc9964_ml_dsa_keys.json");

const REFUSED: Result<(), VerifierErrors> = Err(VerifierErrors::InvalidSignature);

/// A member of the key of RFC 9964 A.1 for `alg`, as the RFC prints it.
fn rfc_9964_member(alg: &str, name: &str) -> String {
    let Value::Array(keys) = serde_json::from_str(RFC_9964_KEYS).unwrap() else {
        panic!("not an array");
    };

    let key = keys
        .iter()
        .find(|key| key.get("alg").and_then(Value::as_str) == Some(alg))
        .unwrap();

    key.get(name).and_then(Value::as_str).unwrap().to_owned()
}

fn rfc_9964_public<P>(alg: &str) -> MlDsaPublicKey<P>
where
    P: MlDsaParams,
{
    let public = base64url::decode(&rfc_9964_member(alg, "pub")).unwrap();

    MlDsaPublicKey::from_bytes(<&EncodedVerifyingKey<P>>::try_from(public.as_slice()).unwrap())
}

fn rfc_9964_seed(alg: &str) -> [u8; 32] {
    base64url::decode(&rfc_9964_member(alg, "priv"))
        .unwrap()
        .try_into()
        .unwrap()
}

/// The signing input of the JWS of RFC 9964 A.1 for `alg`, and its signature.
fn rfc_9964_jws(alg: &str) -> (String, Vec<u8>) {
    let jws = rfc_9964_member(alg, "jws");

    let (input, signature) = jws.rsplit_once('.').unwrap();

    (input.to_owned(), base64url::decode(signature).unwrap())
}

fn rfc_9964_ml_dsa_44() -> Key<Public<MlDsa44>> {
    Key::from_held(rfc_9964_public("ML-DSA-44"))
}

fn rfc_9964_ml_dsa_65() -> Key<Public<MlDsa65>> {
    Key::from_held(rfc_9964_public("ML-DSA-65"))
}

fn rfc_9964_ml_dsa_87() -> Key<Public<MlDsa87>> {
    Key::from_held(rfc_9964_public("ML-DSA-87"))
}

/// Read as a compact JWS: its header names `alg`, and a `kid` that is data.
fn verifies_the_jws_of_rfc_9964<V>(key: &V, alg: &str)
where
    V: Verifier,
{
    let jws = rfc_9964_member(alg, "jws");

    assert!(
        Jws::verifier(&jws).compact().unwrap().verify(key).is_ok(),
        "{alg}"
    );
}

/// The JWS of A.1 changed: a byte of its signing input, a bit of `c̃` at the start of the
/// signature and one of `z` in its middle, checked by another key of the set, and signatures a
/// byte short, a byte long or empty.
fn refuses_what_its_key_did_not_sign<V>(key: &V, other: &V, alg: &str)
where
    V: Verifier,
{
    let (input, signature) = rfc_9964_jws(alg);

    let input = input.as_bytes();

    let mut input_changed = input.to_vec();

    input_changed[0] ^= 1;

    let mut c_changed = signature.clone();

    c_changed[0] ^= 1;

    let mut z_changed = signature.clone();

    z_changed[signature.len() / 2] ^= 1;

    assert_eq!(key.verify(input, &signature), Ok(()), "{alg}");

    assert_eq!(key.verify(&input_changed, &signature), REFUSED, "{alg}");

    assert_eq!(key.verify(input, &c_changed), REFUSED, "{alg}");

    assert_eq!(key.verify(input, &z_changed), REFUSED, "{alg}");

    assert_eq!(other.verify(input, &signature), REFUSED, "{alg}");

    assert_eq!(
        key.verify(input, &signature[..signature.len() - 1]),
        REFUSED,
        "{alg}"
    );

    assert_eq!(
        key.verify(input, &[signature.as_slice(), &[0]].concat()),
        REFUSED,
        "{alg}"
    );

    assert_eq!(key.verify(input, &[]), REFUSED, "{alg}");
}

/// The hint closes the signature: `omega` bytes of indices, then where each of the `k` rows of
/// the set ends among them (FIPS 204 Table 1). The signature of A.1 rewritten so that a lax
/// reader gets the same hint, and so a second signature that verifies: a byte after the last
/// index that is not zero, and the last index written twice, its row one longer.
fn refuses_a_hint_written_another_way<V>(key: &V, alg: &str, omega: usize, k: usize)
where
    V: Verifier,
{
    let (input, signature) = rfc_9964_jws(alg);

    let indices = signature.len() - k - omega;

    let last_end = usize::from(signature[signature.len() - 1]);

    let row_start = usize::from(signature[signature.len() - 2]);

    assert!(row_start < last_end && last_end < omega, "{alg}");

    let mut padding_written = signature.clone();

    padding_written[indices + omega - 1] = 1;

    let mut index_repeated = signature.clone();

    index_repeated[indices + last_end] = signature[indices + last_end - 1];

    index_repeated[signature.len() - 1] += 1;

    assert_eq!(key.verify(input.as_bytes(), &signature), Ok(()), "{alg}");

    for rewritten in [padding_written, index_repeated] {
        assert_eq!(key.verify(input.as_bytes(), &rewritten), REFUSED, "{alg}");
    }
}

#[test]
fn ml_dsa_44_65_and_87_verify_the_jws_of_rfc_9964_appendix_a_1() {
    verifies_the_jws_of_rfc_9964(&rfc_9964_ml_dsa_44(), "ML-DSA-44");

    verifies_the_jws_of_rfc_9964(&rfc_9964_ml_dsa_65(), "ML-DSA-65");

    verifies_the_jws_of_rfc_9964(&rfc_9964_ml_dsa_87(), "ML-DSA-87");
}

#[test]
fn ml_dsa_refuses_what_its_key_did_not_sign() {
    refuses_what_its_key_did_not_sign(
        &rfc_9964_ml_dsa_44(),
        &Key::<Private<MlDsa44>>::from_held(MlDsaPrivateKey::from_seed(&[7u8; 32])).public(),
        "ML-DSA-44",
    );

    refuses_what_its_key_did_not_sign(
        &rfc_9964_ml_dsa_65(),
        &Key::<Private<MlDsa65>>::from_held(MlDsaPrivateKey::from_seed(&[7u8; 32])).public(),
        "ML-DSA-65",
    );

    refuses_what_its_key_did_not_sign(
        &rfc_9964_ml_dsa_87(),
        &Key::<Private<MlDsa87>>::from_held(MlDsaPrivateKey::from_seed(&[7u8; 32])).public(),
        "ML-DSA-87",
    );
}

#[test]
fn ml_dsa_refuses_a_hint_written_another_way() {
    refuses_a_hint_written_another_way(&rfc_9964_ml_dsa_44(), "ML-DSA-44", 80, 4);

    refuses_a_hint_written_another_way(&rfc_9964_ml_dsa_65(), "ML-DSA-65", 55, 6);

    refuses_a_hint_written_another_way(&rfc_9964_ml_dsa_87(), "ML-DSA-87", 75, 8);
}

/// RFC 9964 §5: the context is empty. The key of A.1 signing its input under another context is
/// refused; under the empty one, it verifies.
#[test]
fn ml_dsa_refuses_a_signature_under_a_context() {
    let (input, _) = rfc_9964_jws("ML-DSA-44");

    let private = MlDsaPrivateKey::<ml_dsa::MlDsa44>::from_seed(&rfc_9964_seed("ML-DSA-44"));

    let key = rfc_9964_ml_dsa_44();

    for (context, expected) in [(&b""[..], Ok(())), (b"JOSE", REFUSED), (&[0u8], REFUSED)] {
        let signature = private
            .expanded_key()
            .sign_deterministic(input.as_bytes(), context)
            .unwrap()
            .encode();

        assert_eq!(
            key.verify(input.as_bytes(), &signature),
            expected,
            "{context:?}"
        );
    }
}
