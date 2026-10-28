//! Compiler module IDs are independent of archive diagnostic names.
use std::borrow::Cow;

#[derive(Clone, Copy)]
pub enum Port {
    Gnu,
    Elf,
    Macho,
}

/// Decode the loader's unique member name using its known archive boundary.
pub fn parts(name: &str, archive_len: usize) -> Option<(&str, &str, u64)> {
    let archive = name.get(..archive_len)?;
    let rest = name
        .get(archive_len..)?
        .strip_prefix("(at ")?
        .strip_suffix(')')?;
    let (offset, member) = rest.split_once(':')?;
    Some((archive, member, offset.parse().ok()?))
}

pub fn display(archive: &str, member: &str) -> String {
    format!("{archive}({member})")
}

pub fn format(archive: &str, member: &str, offset: u64, port: Port) -> String {
    let member = member.rsplit(['/', '\\']).next().unwrap_or(member);
    match port {
        Port::Gnu => display(archive, member),
        Port::Elf => format!("{archive}({member} at {offset})"),
        Port::Macho => format!("{archive}({member}){offset}"),
    }
}

/// Wasm keeps its unique names in the extraction/replay tables; only the
/// compiler boundary translates them into the port's externally visible IDs.
pub fn encoded_name(name: &str, port: Port) -> Cow<'_, str> {
    let (prefix, suffix) = crate::display_name_parts(name);
    if !suffix.is_empty()
        && let Some((archive, member, offset)) = parts(name, prefix.len() - 1)
    {
        return Cow::Owned(format(archive, member, offset, port));
    }
    Cow::Borrowed(name)
}

#[cfg(test)]
mod tests {
    use super::{Port, display, format, parts};
    #[test]
    fn physical_identity_does_not_change_diagnostic_member_paths() {
        let archive = "lib(at 7:old).a";
        let name = format!("{archive}(at 88:dir/日本(at 9:x).o)");
        let (path, member, offset) = parts(&name, archive.len()).unwrap();
        assert_eq!(display(path, member), "lib(at 7:old).a(dir/日本(at 9:x).o)");
        assert_eq!(
            format(path, member, offset, Port::Elf),
            "lib(at 7:old).a(日本(at 9:x).o at 88)"
        );
        assert_eq!(
            format(path, member, offset, Port::Macho),
            "lib(at 7:old).a(日本(at 9:x).o)88"
        );
    }
}
