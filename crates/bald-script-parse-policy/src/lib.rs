use bald_script_operators::BinOp;

/// The `SHF_` names `INPUT_SECTION_FLAGS` can test.
pub fn section_flag(name: &str) -> Option<u64> {
    Some(match name {
        "SHF_WRITE" => 0x1,
        "SHF_ALLOC" => 0x2,
        "SHF_EXECINSTR" => 0x4,
        "SHF_MERGE" => 0x10,
        "SHF_STRINGS" => 0x20,
        "SHF_INFO_LINK" => 0x40,
        "SHF_LINK_ORDER" => 0x80,
        "SHF_OS_NONCONFORMING" => 0x100,
        "SHF_GROUP" => 0x200,
        "SHF_TLS" => 0x400,
        "SHF_COMPRESSED" => 0x800,
        "SHF_EXCLUDE" => 0x8000_0000,
        _ => return None,
    })
}

/// The segment types PHDRS can name, plus the `N` and `0xN` numeric forms
/// the gABI leaves open.
pub fn phdr_type(name: &str) -> Option<u32> {
    Some(match name {
        "PT_NULL" => 0,
        "PT_LOAD" => 1,
        "PT_DYNAMIC" => 2,
        "PT_INTERP" => 3,
        "PT_NOTE" => 4,
        "PT_SHLIB" => 5,
        "PT_PHDR" => 6,
        "PT_TLS" => 7,
        "PT_GNU_EH_FRAME" => 0x6474_e550,
        "PT_GNU_STACK" => 0x6474_e551,
        "PT_GNU_RELRO" => 0x6474_e552,
        "PT_GNU_PROPERTY" => 0x6474_e553,
        n => {
            let (text, radix) = match n.strip_prefix("0x").or_else(|| n.strip_prefix("0X")) {
                Some(hex) => (hex, 16),
                None => (n, 10),
            };
            u32::from_str_radix(text, radix).ok()?
        }
    })
}

/// ELF section types accepted by the GNU output-section TYPE attribute.
pub fn section_type(name: &str) -> Option<u32> {
    Some(match name {
        "SHT_NULL" => 0,
        "SHT_PROGBITS" => 1,
        "SHT_SYMTAB" => 2,
        "SHT_STRTAB" => 3,
        "SHT_RELA" => 4,
        "SHT_HASH" => 5,
        "SHT_DYNAMIC" => 6,
        "SHT_NOTE" => 7,
        "SHT_NOBITS" => 8,
        "SHT_REL" => 9,
        "SHT_SHLIB" => 10,
        "SHT_DYNSYM" => 11,
        "SHT_INIT_ARRAY" => 14,
        "SHT_FINI_ARRAY" => 15,
        "SHT_PREINIT_ARRAY" => 16,
        "SHT_GROUP" => 17,
        "SHT_SYMTAB_SHNDX" => 18,
        "SHT_RELR" => 19,
        _ => return None,
    })
}

/// The keywords that wrap patterns to put what they match in order.
pub fn is_sort_keyword(word: impl AsRef<[u8]>) -> bool {
    matches!(
        word.as_ref(),
        b"SORT"
            | b"SORT_BY_NAME"
            | b"SORT_BY_ALIGNMENT"
            | b"SORT_BY_INIT_PRIORITY"
            | b"SORT_NONE"
            | b"REVERSE"
    )
}
/// The bytes `ASCIZ` writes for a string: GNU ld understands `\n`, `\r`,
/// `\t` and octal bytes (two digits when starting with 4–7); other escapes
/// stands for itself.
pub fn unescape(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let b = text[i];
        if b == 0 {
            break;
        }
        i += 1;
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let Some(&c) = text.get(i) else { break };
        if c == 0 {
            break;
        }
        i += 1;
        out.push(match c {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'0'..=b'7' => {
                let mut value = u32::from(c - b'0');
                for _ in 0..if c <= b'3' { 2 } else { 1 } {
                    match text.get(i) {
                        Some(&d @ b'0'..=b'7') => {
                            value = value * 8 + u32::from(d - b'0');
                            i += 1;
                        }
                        _ => break,
                    }
                }
                value as u8
            }
            other => other,
        });
    }
    out
}

/// LLVM recognizes these names as function tokens even without `(`.
pub fn expression_function(name: &str) -> bool {
    matches!(
        name,
        "ALIGN"
            | "ORIGIN"
            | "LENGTH"
            | "SIZEOF"
            | "ADDR"
            | "LOADADDR"
            | "ALIGNOF"
            | "DEFINED"
            | "MAX"
            | "MIN"
            | "ABSOLUTE"
            | "LOG2CEIL"
            | "CONSTANT"
            | "SEGMENT_START"
            | "ASSERT"
            | "DATA_SEGMENT_ALIGN"
            | "DATA_SEGMENT_RELRO_END"
            | "DATA_SEGMENT_END"
    )
}

pub fn expression_keyword(name: &str) -> bool {
    matches!(
        name,
        "NOLOAD" | "COPY" | "INFO" | "DSECT" | "TYPE" | "READONLY"
    )
}

pub fn binary_operator(
    s: &[u8],
    discard: impl FnOnce(&[u8]) -> bool,
) -> Option<(BinOp, u8, usize)> {
    // Two-character operators first: `<<` must not read as `<`.
    let two: &[(&[u8], BinOp, u8)] = &[
        (b"||", BinOp::OrOr, 1),
        (b"&&", BinOp::AndAnd, 2),
        (b"==", BinOp::Eq, 6),
        (b"!=", BinOp::Ne, 6),
        (b"<=", BinOp::Le, 7),
        (b">=", BinOp::Ge, 7),
        (b"<<", BinOp::Shl, 8),
        (b">>", BinOp::Shr, 8),
    ];
    for &(t, op, p) in two {
        if s.starts_with(t) {
            return Some((op, p, 2));
        }
    }
    // `>>=`/`<<=`/`+=` are assignments, not operators: an expression
    // never continues into one.
    if s.len() >= 2 && matches!(s[0], b'+' | b'-' | b'*' | b'/' | b'&' | b'|') && s[1] == b'=' {
        return None;
    }
    let (op, precedence) = match *s.first()? {
        b'|' => (BinOp::Or, 3),
        b'^' => (BinOp::Xor, 4),
        b'&' => (BinOp::And, 5),
        b'<' => (BinOp::Lt, 7),
        b'>' => (BinOp::Gt, 7),
        b'+' => (BinOp::Add, 9),
        b'-' => (BinOp::Sub, 9),
        b'*' => (BinOp::Mul, 10),
        b'/' if discard(s) => return None,
        b'/' => (BinOp::Div, 10),
        b'%' => (BinOp::Mod, 10),
        _ => return None,
    };
    Some((op, precedence, 1))
}

/// GNU MEMORY lookahead recognizes unseparated integer tokens before NAME.
pub fn numeric_region_lookahead(source: &[u8]) -> bool {
    if !matches!(source.first(), Some(b'a'..=b'f' | b'A'..=b'F' | b'$')) {
        return false;
    }
    let end = source
        .iter()
        .take_while(|&&byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'/' | b'\\' | b'$' | b'~')
        })
        .count();
    let token = &source[..end];
    // Classify the complete token without decoding a value: an overflowing
    // numeric prefix still loses to a longer NAME such as `ffffffffffhRAM`.
    if let Some(digits) = token.strip_prefix(b"$") {
        let digits = match digits.last() {
            Some(b'K' | b'k' | b'M' | b'm') => &digits[..digits.len() - 1],
            _ => digits,
        };
        return !digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit);
    }
    token.len() > 1
        && matches!(
            token.last(),
            Some(b'h' | b'H' | b'x' | b'X' | b'o' | b'O' | b'b' | b'B' | b'd' | b'D')
        )
        && token[..token.len() - 1].iter().all(u8::is_ascii_hexdigit)
}

pub fn expression_reserved(name: &str) -> bool {
    expression_function(name)
        || matches!(
            name,
            "NEXT"
                | "BLOCK"
                | "BIND"
                | "AT"
                | "PROVIDE"
                | "HIDDEN"
                | "CONSTANT"
                | "OVERLAY"
                | "NOCROSSREFS"
                | "ONLY_IF_RO"
                | "SPECIAL"
                | "INCLUDE"
                | "SUBALIGN"
                | "ALIGN_WITH_INPUT"
                | "ORIGIN"
                | "LENGTH"
        )
}
