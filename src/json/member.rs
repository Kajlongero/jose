/// The value of one member of an object written by [`write_members`]: a string, or an array of
/// strings, as `key_ops` is.
///
/// [`write_members`]: super::write_members
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Member<'a> {
    Text(&'a str),

    List(Vec<&'a str>),
}
