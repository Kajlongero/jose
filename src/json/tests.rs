use std::collections::BTreeMap;

use super::Member;

use super::write_object;

use super::write_members;

#[test]
fn an_empty_object_is_two_braces() {
    assert_eq!(write_object::<&str>(&BTreeMap::new()), "{}");
}

#[test]
fn the_members_are_written_in_the_order_of_their_names() {
    let members = BTreeMap::from([("y", "4"), ("kty", "EC"), ("crv", "P-256"), ("x", "3")]);

    assert_eq!(
        write_object(&members),
        r#"{"crv":"P-256","kty":"EC","x":"3","y":"4"}"#
    );
}

#[test]
fn a_name_and_a_value_are_written_as_json_strings() {
    let members = BTreeMap::from([(r#"n"a\me"#, r#"a"b\c"#.to_owned())]);

    assert_eq!(write_object(&members), r#"{"n\"a\\me":"a\"b\\c"}"#);
}

#[test]
fn a_control_character_is_escaped() {
    let members = BTreeMap::from([("k", "a\nb\u{0}")]);

    assert_eq!(write_object(&members), r#"{"k":"a\nb\u0000"}"#);
}

#[test]
fn an_array_member_is_written_in_the_order_given_between_strings() {
    let members = BTreeMap::from([
        ("kty", Member::Text("EC")),
        ("key_ops", Member::List(vec!["verify", "sign"])),
        ("crv", Member::Text("P-256")),
    ]);

    assert_eq!(
        write_members(&members),
        r#"{"crv":"P-256","key_ops":["verify","sign"],"kty":"EC"}"#
    );
}

#[test]
fn an_empty_array_member_is_two_brackets() {
    let members = BTreeMap::from([("key_ops", Member::List(Vec::new()))]);

    assert_eq!(write_members(&members), r#"{"key_ops":[]}"#);
}

#[test]
fn each_element_of_an_array_member_is_escaped() {
    let members = BTreeMap::from([("k", Member::List(vec![r#"a"b"#, "c\nd"]))]);

    assert_eq!(write_members(&members), r#"{"k":["a\"b","c\nd"]}"#);
}
