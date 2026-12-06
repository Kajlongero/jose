/// The value of one member of an object written by [`write_members`]: a string, an array of
/// strings, as `key_ops` is, or a boolean, as `b64` is.
///
/// [`write_members`]: super::write_members
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Member<'a> {
    Bool(bool),

    Text(&'a str),

    List(Vec<&'a str>),
}
