//! Native-byte counterpart of LLVM pdbMakeAbsolute's lexical path rules.
pub(super) fn is_absolute(path: &[u8]) -> bool {
    path.is_empty()
        || path.starts_with(b"/")
        || path.starts_with(b"\\\\")
        || path.get(1) == Some(&b':') && path.get(2).is_some_and(|&b| matches!(b, b'/' | b'\\'))
}

pub(super) fn absolute(base: &str, path: &str) -> String {
    let path = bald_input_file_name::restore(path.as_bytes());
    if is_absolute(&path) {
        return bald_input_file_name::encode(&path).into_owned();
    }
    let base = bald_input_file_name::restore(base.as_bytes());
    let separator = if base.starts_with(b"/") { b'/' } else { b'\\' };
    let mut joined = base.to_vec();
    joined.push(b'/');
    joined.extend_from_slice(&path);
    let is_separator = |b: &u8| matches!(b, b'/' | b'\\');
    let unc = joined.len() > 2
        && is_separator(&joined[0])
        && is_separator(&joined[1])
        && !is_separator(&joined[2]);
    let (server, rest) = if unc {
        let end = joined[2..]
            .iter()
            .position(is_separator)
            .map_or(joined.len(), |at| at + 2);
        (&joined[2..end], &joined[end..])
    } else {
        (&[][..], joined.as_slice())
    };
    let mut parts: Vec<&[u8]> = if unc { vec![b""] } else { Vec::new() };
    for part in rest.split(is_separator) {
        if part == b"." || part.is_empty() && !parts.is_empty() {
            continue;
        }
        if part == b".."
            && parts
                .last()
                .is_some_and(|p| !p.is_empty() && *p != b".." && !p.ends_with(b":"))
        {
            parts.pop();
        } else if part != b".."
            || !parts
                .last()
                .is_some_and(|p| p.is_empty() || p.ends_with(b":"))
        {
            parts.push(part);
        }
    }
    let mut out = Vec::new();
    if unc {
        out.extend_from_slice(&[separator, separator]);
        out.extend_from_slice(server);
    }
    for (at, part) in parts.iter().enumerate() {
        if at != 0 {
            out.push(separator);
        }
        out.extend_from_slice(part);
    }
    if parts.len() == 1 && (parts[0].is_empty() || parts[0].ends_with(b":")) {
        out.push(separator);
    }
    bald_input_file_name::encode(&out).into_owned()
}

pub(super) fn command_line<'a>(
    args: impl Iterator<Item = &'a str>,
    keep: impl Fn(&&str) -> bool,
) -> String {
    let mut args = args.peekable();
    if args.peek().copied() != Some(bald_native_argv::HEADER) {
        return bald_pdb_linker::command_line(&args.filter(keep).collect::<Vec<_>>());
    }
    let mut args: Vec<_> = args.collect();
    let mut native = bald_native_argv::Parse::prepare(&mut args);
    let mut options = Vec::new();
    for arg in args {
        if native.file(arg).ok().flatten().is_some() {
            continue;
        }
        if let Some((kind, value)) = native.path_option(arg).ok().flatten() {
            use bald_native_argv::PathOption;
            match kind {
                PathOption::DefaultLibrary => options.push(format!("/defaultlib:{value}")),
                PathOption::Rpath => options.extend(["--rpath".to_owned(), value]),
                PathOption::RpathLink => options.extend(["--rpath-link".to_owned(), value]),
                PathOption::OsoPrefix => options.extend(["-oso_prefix".to_owned(), value]),
            }
        } else if keep(&arg) {
            options.push(arg.to_owned());
        }
    }
    // lld's PDB quote() doubles quotes inside a quoted word; apply it to
    // native bytes before retaining the whole command in the string model.
    let mut command = Vec::new();
    for option in options {
        let bytes = bald_input_file_name::restore(option.as_bytes());
        if !command.is_empty() {
            command.push(b' ');
        }
        let quoted = bytes.iter().any(|&b| matches!(b, b' ' | b'"'));
        if quoted {
            command.push(b'"');
        }
        for &byte in bytes.iter() {
            command.push(byte);
            if quoted && byte == b'"' {
                command.push(byte);
            }
        }
        if quoted {
            command.push(b'"');
        }
    }
    bald_input_file_name::encode(&command).into_owned()
}
