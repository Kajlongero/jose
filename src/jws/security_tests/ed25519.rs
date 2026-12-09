use sha2::Sha512;

use crate::base64url;

use sha2::Digest as _;

use crypto_bigint::U512;

use super::support::Mode;

use super::support::unhex;

use crypto_bigint::NonZero;

use super::support::ed25519;

use ed25519_dalek::Signature;

use ed25519_dalek::SigningKey;

use std::collections::HashSet;

use ed25519_dalek::VerifyingKey;

use ed25519_dalek::Verifier as _;

use super::support::RFC_8037_A_1_SEED;

/// `L`, the order of the group (RFC 8032 §5.1), as wide as the hashes reduced by it.
const ORDER: NonZero<U512> = NonZero::<U512>::new_unwrap(U512::from_be_hex(
    "00000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
));

/// The eight points of small order, each in its only canonical encoding: the identity, the point
/// of order 2, the two of order 4 and the four of order 8.
const SMALL_ORDER: [&str; 8] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
];

/// The public key of RFC 8037 A.1, as the backend holds it.
fn rfc_8037_a_1() -> VerifyingKey {
    let seed: [u8; 32] = base64url::decode(RFC_8037_A_1_SEED)
        .unwrap()
        .try_into()
        .unwrap();

    SigningKey::from_bytes(&seed).verifying_key()
}

/// What the holder of the key of RFC 8037 A.1 can sign for `input` with `point` as `R`: `r = 0`
/// in place of a nonce, so `S = k·a` and `[S]B = [k]A`.
fn signed_with_r(point: &[u8; 32], input: &[u8]) -> [u8; 64] {
    let seed = base64url::decode(RFC_8037_A_1_SEED).unwrap();

    // The secret scalar, the first half of the hash of the seed, clamped (RFC 8032 §5.1.5).
    let mut a = [0u8; 64];

    a[..32].copy_from_slice(&Sha512::digest(&seed)[..32]);

    a[0] &= 248;

    a[31] &= 127;

    a[31] |= 64;

    let k = Sha512::new()
        .chain_update(point)
        .chain_update(rfc_8037_a_1().as_bytes())
        .chain_update(input)
        .finalize();

    let s = U512::from_le_slice(k.as_slice())
        .rem(&ORDER)
        .wrapping_mul(&U512::from_le_slice(&a))
        .rem(&ORDER);

    let mut signature = [0u8; 64];

    signature[..32].copy_from_slice(point);

    signature[32..].copy_from_slice(&s.to_le_bytes().as_ref()[..32]);

    signature
}

/// RFC 8032 §5.1.7: an `S` not below `L` is refused before any equation. `S + jL` for each `j`
/// that still fits in 32 bytes is the same `S` once reduced, so a verifier that reduced it would
/// take each as one more signature of the same token (§8.4).
#[test]
fn an_s_not_below_the_order_is_refused_though_it_is_the_same_once_reduced() {
    let key = ed25519();

    let public = key.public();

    for mode in Mode::ALL {
        let token = mode.sign(&key);

        assert!(mode.verifies(&token, &public), "{mode:?}");

        let (input, signature) = token.rsplit_once('.').unwrap();

        let signature = base64url::decode(signature).unwrap();

        let (r, s) = signature.split_at(32);

        let mut larger = U512::from_le_slice(&[s, &[0; 32]].concat());

        let mut forms = 0;

        loop {
            larger = larger.wrapping_add(ORDER.as_ref());

            let bytes = larger.to_le_bytes();

            let (low, high) = bytes.as_ref().split_at(32);

            if high.iter().any(|byte| *byte != 0) {
                break;
            }

            forms += 1;

            let forged = format!("{input}.{}", base64url::encode(&[r, low].concat()));

            assert!(!mode.verifies(&forged, &public), "{mode:?} S + {forms}L");
        }

        // `S < L` and `15L < 2^256`: at least fourteen always fit.
        assert!(forms >= 14, "{mode:?} {forms}");
    }
}

/// A strict verifier refuses an `R` of small order, which only the holder of the key can sign
/// with. With the identity, `[S]B = R + [k]A` holds as RFC 8032 §5.1.7 writes it, and a verifier
/// that is not strict takes it; with each of the other seven, `[8][S]B = [8]R + [8][k]A` holds,
/// the equation with the cofactor that §5.1.7 also allows. Two verifiers of the same key would
/// disagree on the same token.
#[test]
fn an_r_of_small_order_is_refused_though_its_equation_holds() {
    let key = ed25519();

    let token = Mode::Compact.sign(&key);

    let (input, _) = token.rsplit_once('.').unwrap();

    let identity: [u8; 32] = unhex(SMALL_ORDER[0]).try_into().unwrap();

    let lenient = signed_with_r(&identity, input.as_bytes());

    assert!(
        rfc_8037_a_1()
            .verify(input.as_bytes(), &Signature::from_bytes(&lenient))
            .is_ok()
    );

    assert_eq!(SMALL_ORDER.iter().collect::<HashSet<_>>().len(), 8);

    for hex in SMALL_ORDER {
        let point: [u8; 32] = unhex(hex).try_into().unwrap();

        let decoded = VerifyingKey::from_bytes(&point).unwrap();

        assert!(decoded.is_weak(), "{hex}");

        assert_eq!(decoded.to_edwards().compress().to_bytes(), point, "{hex}");

        let signature = signed_with_r(&point, input.as_bytes());

        let forged = format!("{input}.{}", base64url::encode(&signature));

        assert!(!Mode::Compact.verifies(&forged, &key.public()), "{hex}");
    }
}
