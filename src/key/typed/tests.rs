use crate::jwa::Es256;

use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use crate::jwa::Ed25519;

use super::Key;

use super::KeyErrors;

use super::super::mode::Secret;

use super::super::material::OctKeyErrors;

use super::super::mode::Public;

use super::super::mode::Private;

use super::super::material::PublicSide;

use super::super::material::EcCurvePrivateKey;

use super::super::material::Ed25519PrivateKey;

/// The seed of RFC 8037 §A.1.
const SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

fn ed25519() -> Key<Private<Ed25519>> {
    Key::from_held(Ed25519PrivateKey::from_seed(&SEED))
}

#[test]
fn the_public_key_of_a_key_is_the_public_side_of_its_material() {
    let key = ed25519();

    let public: Key<Public<Ed25519>> = key.public();

    assert_eq!(public.held(), &key.held().public());
}

#[test]
fn a_duplicate_is_the_same_key() {
    let key = ed25519();

    assert_eq!(key.duplicate().public(), key.public());
}

#[test]
fn a_public_key_is_cloned_and_compared() {
    let public = ed25519().public();

    assert_eq!(public.clone(), public);

    assert_ne!(
        public,
        Key::<Private<Ed25519>>::from_held(Ed25519PrivateKey::from_seed(&[7; 32])).public()
    );
}

#[test]
fn each_algorithm_is_its_own_key() {
    let p256 = p256::SecretKey::from_slice(&[0x11; 32]).unwrap();

    let key: Key<Private<Es256>> = Key::from_held(EcCurvePrivateKey::from_secret(p256));

    assert_eq!(key.public().held(), &key.held().public());
}

#[test]
fn a_secret_keeps_the_bytes_it_came_with() {
    let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32]).unwrap();

    assert_eq!(key.held().secret(), [0x2a; 32]);
}

#[test]
fn an_empty_secret_is_refused_before_its_algorithm_is_asked() {
    assert_eq!(
        Key::<Secret<Hs256>>::from_bytes(&[]).err(),
        Some(KeyErrors::OctKey(OctKeyErrors::Empty))
    );
}

#[test]
fn a_secret_is_at_least_the_output_of_its_hash() {
    assert_eq!(
        Key::<Secret<Hs256>>::from_bytes(&[0x2a; 31]).err(),
        Some(KeyErrors::SecretTooShort)
    );

    assert!(Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32]).is_ok());

    assert_eq!(
        Key::<Secret<Hs384>>::from_bytes(&[0x2a; 47]).err(),
        Some(KeyErrors::SecretTooShort)
    );

    assert!(Key::<Secret<Hs384>>::from_bytes(&[0x2a; 48]).is_ok());

    assert_eq!(
        Key::<Secret<Hs512>>::from_bytes(&[0x2a; 63]).err(),
        Some(KeyErrors::SecretTooShort)
    );

    assert!(Key::<Secret<Hs512>>::from_bytes(&[0x2a; 64]).is_ok());
}

#[test]
fn a_secret_longer_than_its_hash_is_a_key() {
    assert!(Key::<Secret<Hs256>>::from_bytes(&[0x2a; 200]).is_ok());
}
