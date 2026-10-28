//! GNU .drectve commands lower through the module-definition model.
use anyhow::Result;
use bald_coff::CoffObject;
use bald_pe_definition::parse_module_definition;
use bald_pe_definition_types::ModuleDefinition;
use bald_pe_export_request::{ExportRequest, parse_export};

fn commands(data: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut offset = 0;
    std::iter::from_fn(move || {
        loop {
            while offset < data.len() && (data[offset].is_ascii_whitespace() || data[offset] == 0) {
                offset += 1;
            }
            if offset == data.len() {
                return None;
            }
            let start = offset;
            offset += 1;
            while offset < data.len()
                && data[offset] != 0
                && data[offset] != b'\n'
                && !(data[offset] == b'-' && data[offset - 1].is_ascii_whitespace())
            {
                offset += 1;
            }
            let end = offset;
            if data.get(offset) == Some(&0) {
                offset += 1;
            }
            if data[start] != b'-' {
                continue;
            }
            let text = &data[start + 1..end];
            let key_end = text
                .iter()
                .position(|b| !b.is_ascii_alphabetic())
                .unwrap_or(text.len());
            if !matches!(text.get(key_end), Some(b':' | b' ')) {
                continue;
            }
            return Some((&text[..key_end], text[key_end + 1..].trim_ascii()));
        }
    })
}

/// GNU's parser retains exports emitted before a corrupt attribute tail.
pub fn exports(object: &CoffObject<'_>) -> Result<Vec<ExportRequest>> {
    let mut result = Vec::new();
    let mut sources = object
        .directive_sources()
        .filter(|d| !d.value.0.is_empty())
        .peekable();
    while let Some(source) = sources.next() {
        if !source.value.0.eq_ignore_ascii_case(b"export") {
            continue;
        }
        if !source.gnu_export {
            if let Some(value) = source.value.1.as_deref() {
                result.push(parse_export(value, &object.name)?);
            }
            continue;
        }
        let mut raw = source.raw_tail;
        if let Some(next) = sources
            .peek()
            .filter(|next| next.source_section == source.source_section)
        {
            let offset = next
                .raw_tail
                .as_ptr()
                .addr()
                .wrapping_sub(raw.as_ptr().addr());
            if offset < raw.len() {
                raw = &raw[..offset];
            }
        }
        if let Some(value) = raw
            .strip_prefix(b"-export:")
            .or_else(|| raw.strip_prefix(b"-export "))
            && let Some(Ok(request)) =
                bald_pe_definition::simple_gnu_export(&object.name, value.trim_ascii())
        {
            result.push(request);
            continue;
        }
        for (_, value) in commands(raw).filter(|(key, _)| *key == b"export") {
            if let Some(Ok(request)) = bald_pe_definition::simple_gnu_export(&object.name, value) {
                result.push(request);
                continue;
            }
            let parse = |value: &[u8]| {
                parse_module_definition(
                    &object.name,
                    &[b"EXPORTS\n".as_slice(), value, b"\n"].concat(),
                    true,
                )
            };
            let mut end = value.len();
            loop {
                match parse(&value[..end]) {
                    Ok(definition) => {
                        result.extend(definition.exports);
                        break;
                    }
                    Err(error) if bald_pe_definition::invalid_export_ordinal(&error) => {
                        return Err(error);
                    }
                    Err(_) => {}
                }
                // The GNU parser commits complete exports/attributes before its
                // first syntax error. Reuse the DEF parser on token prefixes;
                // only malformed directives take this cold recovery path.
                let Some(previous) = (0..end).rev().find(|&at| {
                    value[at].is_ascii_whitespace() || matches!(value[at], b',' | b'@' | b'=')
                }) else {
                    break;
                };
                end = previous;
            }
        }
    }
    Ok(result)
}

/// BFD's final COFF pass applies sizes independently of the DEF parser.
/// Its reader starts immediately after the option name, uses strtoul and
/// narrows through C int; omitting a commit preserves the previous header.
pub fn settings<'a>(objects: impl IntoIterator<Item = &'a CoffObject<'a>>) -> ModuleDefinition {
    let mut settings = ModuleDefinition::default();
    for object in objects {
        for bytes in object.raw_directives() {
            let mut at = 0;
            while at < bytes.len() {
                let Some(next) = memchr::memchr(b'-', &bytes[at..]) else {
                    break;
                };
                at += next;
                let (target, prefix) = if bytes[at..].starts_with(b"-stack") {
                    (&mut settings.stack, 6)
                } else if bytes[at..].starts_with(b"-heap") {
                    (&mut settings.heap, 5)
                } else if bytes[at..].starts_with(b"-attr") {
                    // BFD consumes two space-delimited fields and changes
                    // input flags too late to affect output permissions.
                    at = skip_name(bytes, skip_name(bytes, at + 5));
                    continue;
                } else {
                    at += 1;
                    continue;
                };
                at += prefix;
                let (reserve, consumed) = size_number(&bytes[at..]);
                at += consumed;
                let mut commit = target.and_then(|(_, commit)| commit);
                if bytes.get(at) == Some(&b',') {
                    let (value, consumed) = size_number(&bytes[at + 1..]);
                    commit = Some(value);
                    at += 1 + consumed;
                }
                *target = Some((reserve, commit));
            }
        }
    }
    settings
}

fn size_number(bytes: &[u8]) -> (u64, usize) {
    let ascii = bytes
        .iter()
        .position(|byte| !byte.is_ascii())
        .unwrap_or(bytes.len());
    let text = std::str::from_utf8(&bytes[..ascii]).expect("ASCII prefix");
    let (value, rest) = bald_args_spelling::numbers::strtoul(text);
    (value.unwrap_or(0) as i32 as u64, text.len() - rest.len())
}

fn skip_name(bytes: &[u8], mut at: usize) -> usize {
    while bytes.get(at) == Some(&b' ') {
        at += 1;
    }
    while bytes.get(at).is_some_and(|byte| !matches!(byte, b' ' | 0)) {
        at += 1;
    }
    (at + 1).min(bytes.len())
}
