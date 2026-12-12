use std::collections::BTreeMap;

use serde_json::Value;

use super::member::Member;

/// A JSON object of string members, in the order of the map, without whitespace. Each name and
/// value is escaped as a JSON string here and nowhere else.
///
/// A `BTreeMap` so the order is the map's and not the caller's: `&str` orders by bytes, which in
/// UTF-8 is the order of the code points. Written by hand so nothing in between can reorder or
/// space it.
pub(crate) fn write_object<V>(members: &BTreeMap<&str, V>) -> String
where
    V: AsRef<str>,
{
    let mut json = String::from("{");

    for (position, (name, value)) in members.iter().enumerate() {
        if position > 0 {
            json.push(',');
        }

        json.push_str(&Value::from(*name).to_string());

        json.push(':');

        json.push_str(&Value::from(value.as_ref()).to_string());
    }

    json.push('}');

    json
}

/// As [`write_object`], with members that may also be arrays of strings, each element escaped
/// as a JSON string, in the order given, without whitespace, booleans, written bare, or objects of
/// strings, written by [`write_object`].
pub(crate) fn write_members(members: &BTreeMap<&str, Member<'_>>) -> String {
    let mut json = String::from("{");

    for (position, (name, value)) in members.iter().enumerate() {
        if position > 0 {
            json.push(',');
        }

        json.push_str(&Value::from(*name).to_string());

        json.push(':');

        match value {
            Member::Bool(flag) => json.push_str(&flag.to_string()),

            Member::Text(text) => json.push_str(&Value::from(*text).to_string()),

            Member::List(items) => {
                json.push('[');

                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        json.push(',');
                    }

                    json.push_str(&Value::from(*item).to_string());
                }

                json.push(']');
            }

            Member::Object(members) => json.push_str(&write_object(members)),
        }
    }

    json.push('}');

    json
}
