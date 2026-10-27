// GNU SCRIPT-state NAME classes; file lists and wildcard patterns use other modes.
#[inline]
pub fn first(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'/' | b'.' | b'\\' | b'$' | b'~')
}
#[inline]
pub fn rest(byte: u8) -> bool {
    first(byte)
        || byte.is_ascii_digit()
        || matches!(byte, b'-' | b'+' | b':' | b'[' | b']' | b',' | b'=')
}

#[inline]
pub fn operator_or_number(name: &[u8]) -> bool {
    if matches!(name, b"~" | b"/=") {
        return true;
    }
    if name.first() != Some(&b'$') {
        return false;
    }
    dollar_number(name)
}
#[cold]
#[inline(never)]
fn dollar_number(name: &[u8]) -> bool {
    let mut end = 1;
    while name.get(end).is_some_and(u8::is_ascii_hexdigit) {
        end += 1;
    }
    if end == 1 {
        return false;
    }
    if name
        .get(end)
        .is_some_and(|b| matches!(b, b'K' | b'k' | b'M' | b'm'))
    {
        end += 1;
    }
    end == name.len()
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum AfterName {
    Script,
    Expression,
    Wild,
}
pub const SCRIPT: u8 = AfterName::Script as u8;
pub const EXPRESSION: u8 = AfterName::Expression as u8;
pub const WILD: u8 = AfterName::Wild as u8;
#[inline]
pub fn invalid(source: &[u8], after: AfterName) -> bool {
    match after {
        AfterName::Script => invalid_in::<SCRIPT>(source),
        AfterName::Expression => invalid_in::<EXPRESSION>(source),
        AfterName::Wild => invalid_in::<WILD>(source),
    }
}
#[inline]
pub fn invalid_in<const AFTER: u8>(source: &[u8]) -> bool {
    let Some(&byte) = source.first() else {
        return false;
    };
    if first(byte)
        || byte.is_ascii_digit()
        || matches!(
            byte,
            b'(' | b')'
                | b'{'
                | b'}'
                | b';'
                | b','
                | b':'
                | b'='
                | b'!'
                | b'+'
                | b'-'
                | b'>'
                | b'"'
        )
    {
        return false;
    }
    if match AFTER {
        EXPRESSION => matches!(byte, b'*' | b'?' | b'&' | b'|' | b'<' | b'^' | b'%'),
        WILD => matches!(byte, b'*' | b'?' | b'[' | b']' | b'^'),
        _ => false,
    } {
        return false;
    }
    !((matches!(byte, b'*' | b'&' | b'|' | b'^') && source.get(1) == Some(&b'='))
        || source.starts_with(b"<<="))
}

// Exact SCRIPT-state keyword ties. WILD-only words are ordinary names here.
#[inline]
pub fn keyword(name: &[u8]) -> bool {
    match name.first() {
        Some(b'o') => matches!(name, b"o" | b"org"),
        Some(b'l') => matches!(name, b"l" | b"len"),
        Some(b'A'..=b'Z') => upper_keyword(name),
        _ => false,
    }
}
#[cold]
#[inline(never)]
fn upper_keyword(name: &[u8]) -> bool {
    matches!(
        name,
        b"MEMORY"
            | b"REGION_ALIAS"
            | b"LD_FEATURE"
            | b"ORIGIN"
            | b"VERSION"
            | b"BLOCK"
            | b"BIND"
            | b"LENGTH"
            | b"ALIGN"
            | b"DATA_SEGMENT_ALIGN"
            | b"DATA_SEGMENT_RELRO_END"
            | b"DATA_SEGMENT_END"
            | b"ADDR"
            | b"LOADADDR"
            | b"ALIGNOF"
            | b"ABSOLUTE"
            | b"MAX"
            | b"MIN"
            | b"LOG2CEIL"
            | b"ASSERT"
            | b"ENTRY"
            | b"EXTERN"
            | b"NEXT"
            | b"SIZEOF_HEADERS"
            | b"SEGMENT_START"
            | b"MAP"
            | b"SIZEOF"
            | b"TARGET"
            | b"SEARCH_DIR"
            | b"OUTPUT"
            | b"INPUT"
            | b"GROUP"
            | b"DEFINED"
            | b"FORCE_COMMON_ALLOCATION"
            | b"FORCE_GROUP_ALLOCATION"
            | b"INHIBIT_COMMON_ALLOCATION"
            | b"SECTIONS"
            | b"INSERT"
            | b"AFTER"
            | b"BEFORE"
            | b"STARTUP"
            | b"OUTPUT_FORMAT"
            | b"OUTPUT_ARCH"
            | b"HLL"
            | b"SYSLIB"
            | b"FLOAT"
            | b"NOFLOAT"
            | b"NOCROSSREFS"
            | b"NOCROSSREFS_TO"
            | b"OVERLAY"
            | b"ONLY_IF_RO"
            | b"ONLY_IF_RW"
            | b"SPECIAL"
            | b"INCLUDE"
            | b"PHDRS"
            | b"AT"
            | b"ALIGN_WITH_INPUT"
            | b"SUBALIGN"
            | b"HIDDEN"
            | b"PROVIDE"
            | b"PROVIDE_HIDDEN"
            | b"CONSTANT"
    )
}

#[inline]
pub fn lld_script(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'_' | b'.'
                | b'$'
                | b'/'
                | b'\\'
                | b'~'
                | b'='
                | b'+'
                | b'['
                | b']'
                | b'*'
                | b'?'
                | b'-'
                | b'!'
                | b'^'
                | b':'
        )
}

pub fn lld_assignment_len(source: &[u8]) -> usize {
    if source.starts_with(b"<<=") || source.starts_with(b">>=") {
        return 3;
    }
    if source.get(1) == Some(&b'=')
        && source.first().is_some_and(|byte| {
            matches!(byte, b'+' | b'-' | b'*' | b'/' | b'!' | b'&' | b'^' | b'|')
        })
    {
        2
    } else {
        0
    }
}

/// Formatting is only needed after an actual ignored byte, never for a NAME.
#[cold]
#[inline(never)]
pub fn ignored_warning(byte: u8) -> String {
    if byte.is_ascii_graphic() {
        format!(
            "ignoring invalid character `{}` in script",
            char::from(byte)
        )
    } else {
        format!("ignoring invalid character `\\{byte:03o}` in script")
    }
}
