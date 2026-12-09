use crate::key::Key;

use crate::base64url;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::jws::Signer;

use crate::key::Private;

use crate::jws::Verifier;

use super::support::Mode;

use super::support::es256;

/// For each mode, the token `key` signs and the same one with the signature `other` makes of its
/// own: both verify, and the signatures differ.
fn verifies_with_either<S, V, F>(key: &S, public: &V, other: F)
where
    S: Signer,
    V: Verifier,
    F: Fn(&[u8]) -> Vec<u8>,
{
    for mode in Mode::ALL {
        let token = mode.sign(key);

        let (input, signature) = token.rsplit_once('.').unwrap();

        let signature = base64url::decode(signature).unwrap();

        let second = other(&signature);

        assert_ne!(second, signature, "{mode:?}");

        let second = format!("{input}.{}", base64url::encode(&second));

        assert!(mode.verifies(&token, public), "{mode:?}");

        assert!(mode.verifies(&second, public), "{mode:?}");
    }
}

/// RFC 7518 §3.4 asks nothing of `S` but its width, and ECDSA takes `S` and `n − S` alike: the
/// backend does not ask for a low `S` on any of the three curves (`NORMALIZE_S` is false), and
/// refusing a high one would refuse the signatures of the libraries that write it. Kept as it
/// is: every token signed is two, so its signature does not identify it, as a `jti` does (RFC
/// 7519 §4.1.7). The key of RFC 7515 A.3.1 for P-256 and a generated one for the others.
#[test]
fn n_minus_s_is_a_second_token_that_verifies() {
    let es256 = es256();

    verifies_with_either(&es256, &es256.public(), |signature| {
        let (r, s) = p256::ecdsa::Signature::from_slice(signature)
            .unwrap()
            .split_scalars();

        p256::ecdsa::Signature::from_scalars(r, -s)
            .unwrap()
            .to_bytes()
            .to_vec()
    });

    let es384 = Key::<Private<Es384>>::generate().unwrap();

    verifies_with_either(&es384, &es384.public(), |signature| {
        let (r, s) = p384::ecdsa::Signature::from_slice(signature)
            .unwrap()
            .split_scalars();

        p384::ecdsa::Signature::from_scalars(r, -s)
            .unwrap()
            .to_bytes()
            .to_vec()
    });

    let es512 = Key::<Private<Es512>>::generate().unwrap();

    verifies_with_either(&es512, &es512.public(), |signature| {
        let (r, s) = p521::ecdsa::Signature::from_slice(signature)
            .unwrap()
            .split_scalars();

        p521::ecdsa::Signature::from_scalars(r, -s)
            .unwrap()
            .to_bytes()
            .to_vec()
    });
}
