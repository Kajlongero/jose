use zeroize::Zeroizing;

use crate::jwa::KeyType;

use super::PrivateMembers;

use super::super::public_members::PublicMembers;

/// RFC 8037 A.1.
const RFC8037_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

const RFC8037_D: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";

fn rfc8037_public() -> PublicMembers {
    PublicMembers::new(KeyType::Okp)
        .with("crv", "Ed25519".to_owned())
        .with("x", RFC8037_X.to_owned())
}

#[test]
fn a_key_with_no_public_side_starts_with_its_kty_only() {
    let members = PrivateMembers::new(KeyType::Oct);

    assert_eq!(members.iter().collect::<Vec<_>>(), [("kty", "oct")]);
}

#[test]
fn the_public_members_are_kept_and_the_private_ones_take_their_place_by_name() {
    let members =
        PrivateMembers::of(rfc8037_public()).with("d", Zeroizing::new(RFC8037_D.to_owned()));

    assert_eq!(
        members.iter().collect::<Vec<_>>(),
        [
            ("crv", "Ed25519"),
            ("d", RFC8037_D),
            ("kty", "OKP"),
            ("x", RFC8037_X),
        ]
    );
}

#[test]
fn the_public_members_are_moved_not_copied() {
    let public = rfc8037_public();

    let before: Vec<*const u8> = public.iter().map(|(_, value)| value.as_ptr()).collect();

    let members = PrivateMembers::of(public);

    let after: Vec<*const u8> = members.iter().map(|(_, value)| value.as_ptr()).collect();

    assert_eq!(before, after);
}
