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
    let suffix = name.get(archive_len..)?;
    if let Some(rest) = suffix.strip_prefix("(at ").and_then(|s| s.strip_suffix(')')) {
        let (offset, member) = rest.split_once(':')?;
        return Some((archive, member, offset.parse().ok()?));
    }
    if archive_len != 0
        && let Some(native) = bald_input_origin::native::get(name)
        && let Some((boundary, offset)) = native.lto_member
    {
        let archive = name.get(..boundary)?;
        let member = name.get(boundary..)?.strip_prefix('(')?.strip_suffix(')')?;
        return Some((archive, member, offset as u64));
    }
    None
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
        assert_eq!(format(path, member, offset, Port::Elf), "lib(at 7:old).a(日本(at 9:x).o at 88)");
        assert_eq!(format(path, member, offset, Port::Macho), "lib(at 7:old).a(日本(at 9:x).o)88");
    }
}

/// Backend files must never acquire a directory inside the member parentheses.
/// Original names remain on the units for provenance and archive exclusions.
pub fn module_name(
    name: &str,
    archive_name_len: u32,
    offset: Option<std::num::NonZeroU64>,
    lld: bool,
) -> std::borrow::Cow<'_, str> {
    let prefix = archive_name_len as usize;
    if prefix == 0 {
        return std::borrow::Cow::Borrowed(name);
    }
    let Some(member) =
        name.get(prefix..).and_then(|tail| tail.strip_prefix('(')).and_then(|tail| tail.strip_suffix(')'))
    else {
        return std::borrow::Cow::Borrowed(name);
    };
    if lld && let Some(offset) = offset {
        return std::borrow::Cow::Owned(format(&name[..prefix], member, offset.get(), Port::Elf));
    }
    let basename = member.rsplit(['/', '\\']).next().unwrap_or(member);
    if basename == member {
        return std::borrow::Cow::Borrowed(name);
    }
    std::borrow::Cow::Owned(format!("{}({basename})", &name[..prefix]))
}
