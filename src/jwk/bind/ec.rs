use p256::NistP256;

use p384::NistP384;

use p521::NistP521;

use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::key::Public;

use crate::key::Private;

use crate::jwk::key_types::EcPublicKey;

use crate::jwk::key_types::AnyPublicKey;

use crate::jwk::key_types::EcPrivateKey;

use crate::jwk::key_types::AnyPrivateKey;

use crate::key::material::EcCurvePublicKey;

use crate::key::material::EcCurvePrivateKey;

use super::bound::Bound;

impl Bound for Public<Es256> {
    type From = AnyPublicKey;

    fn take(material: AnyPublicKey) -> Option<EcCurvePublicKey<NistP256>> {
        match material {
            AnyPublicKey::Ec(EcPublicKey::P256(key)) => Some(key),

            _ => None,
        }
    }
}

impl Bound for Private<Es256> {
    type From = AnyPrivateKey;

    fn take(material: AnyPrivateKey) -> Option<EcCurvePrivateKey<NistP256>> {
        match material {
            AnyPrivateKey::Ec(EcPrivateKey::P256(key)) => Some(key),

            _ => None,
        }
    }
}

impl Bound for Public<Es384> {
    type From = AnyPublicKey;

    fn take(material: AnyPublicKey) -> Option<EcCurvePublicKey<NistP384>> {
        match material {
            AnyPublicKey::Ec(EcPublicKey::P384(key)) => Some(key),

            _ => None,
        }
    }
}

impl Bound for Private<Es384> {
    type From = AnyPrivateKey;

    fn take(material: AnyPrivateKey) -> Option<EcCurvePrivateKey<NistP384>> {
        match material {
            AnyPrivateKey::Ec(EcPrivateKey::P384(key)) => Some(key),

            _ => None,
        }
    }
}

impl Bound for Public<Es512> {
    type From = AnyPublicKey;

    fn take(material: AnyPublicKey) -> Option<EcCurvePublicKey<NistP521>> {
        match material {
            AnyPublicKey::Ec(EcPublicKey::P521(key)) => Some(key),

            _ => None,
        }
    }
}

impl Bound for Private<Es512> {
    type From = AnyPrivateKey;

    fn take(material: AnyPrivateKey) -> Option<EcCurvePrivateKey<NistP521>> {
        match material {
            AnyPrivateKey::Ec(EcPrivateKey::P521(key)) => Some(key),

            _ => None,
        }
    }
}
