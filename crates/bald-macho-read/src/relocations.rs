//! Mach-O relocation shape validation shared by input parsers.
//! Attribute rules follow LLVM lld/MachO/Arch/{ARM64,X86_64}.cpp.
use anyhow::Result;
use bald_error::implementation::message;
use bald_macho_types::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED, RelocationInfo,
    X86_64_RELOC_SUBTRACTOR,
};

// The top byte encodes type, extern, width and PC-relative bits. A complete
// shape table keeps valid-input checking to one byte lookup; names and error
// formatting stay out of the per-relocation path.
#[derive(Clone, Copy)]
struct Attributes {
    pcrel: i8,
    external: bool,
    widths: u8,
    name: &'static str,
}
const fn attr(pcrel: i8, external: bool, widths: u8, name: &'static str) -> Attributes {
    Attributes {
        pcrel,
        external,
        widths,
        name,
    }
}
const UNKNOWN: Attributes = attr(-1, false, 15, "unknown");
// Width masks have one bit per encoded length (1, 2, 4, 8 bytes).
const ARM_ATTRIBUTES: [Attributes; 16] = [
    attr(0, false, 15, "UNSIGNED"),
    attr(0, true, 12, "SUBTRACTOR"),
    attr(1, true, 4, "BRANCH26"),
    attr(1, true, 4, "PAGE21"),
    attr(0, true, 4, "PAGEOFF12"),
    attr(1, true, 4, "GOT_LOAD_PAGE21"),
    attr(0, true, 4, "GOT_LOAD_PAGEOFF12"),
    attr(1, true, 4, "POINTER_TO_GOT"),
    attr(1, true, 4, "TLVP_LOAD_PAGE21"),
    attr(0, true, 4, "TLVP_LOAD_PAGEOFF12"),
    attr(0, false, 15, "ADDEND"),
    attr(0, false, 8, "AUTHENTICATED_POINTER"),
    UNKNOWN,
    UNKNOWN,
    UNKNOWN,
    UNKNOWN,
];
const X86_ATTRIBUTES: [Attributes; 16] = [
    attr(0, false, 15, "UNSIGNED"),
    attr(1, false, 4, "SIGNED"),
    attr(1, false, 4, "BRANCH"),
    attr(1, true, 4, "GOT_LOAD"),
    attr(1, true, 4, "GOT"),
    attr(0, true, 15, "SUBTRACTOR"),
    attr(1, false, 4, "SIGNED_1"),
    attr(1, false, 4, "SIGNED_2"),
    attr(1, false, 4, "SIGNED_4"),
    attr(1, true, 4, "TLV"),
    UNKNOWN,
    UNKNOWN,
    UNKNOWN,
    UNKNOWN,
    UNKNOWN,
    UNKNOWN,
];
const fn shapes(arm64: bool) -> [u8; 256] {
    let attributes = if arm64 {
        &ARM_ATTRIBUTES
    } else {
        &X86_ATTRIBUTES
    };
    let mut table = [0; 256];
    let mut bits = 0;
    while bits < 256 {
        let kind = bits >> 4;
        let length = (bits >> 1) & 3;
        let attr = attributes[kind];
        table[bits] = if attr.pcrel >= 0
            && ((bits & 1) as i8 != attr.pcrel
                || attr.external && bits & 8 == 0
                || attr.widths & (1 << length) == 0)
        {
            255
        } else if arm64 && kind == ARM64_RELOC_ADDEND as usize {
            0
        } else {
            1 << length
        };
        bits += 1;
    }
    table
}
const ARM_SHAPES: [u8; 256] = shapes(true);
const X86_SHAPES: [u8; 256] = shapes(false);

#[inline]
pub fn relocation_write_width(is_arm64: bool, relocation: RelocationInfo) -> Result<u64> {
    let table = if is_arm64 { &ARM_SHAPES } else { &X86_SHAPES };
    let width = table[(relocation.r_info >> 24) as usize];
    if width == 255 {
        invalid_shape(is_arm64, relocation)
    } else {
        Ok(u64::from(width))
    }
}

#[cold]
#[inline(never)]
fn invalid_shape(is_arm64: bool, relocation: RelocationInfo) -> Result<u64> {
    let kind = relocation.r_type();
    let attributes = if is_arm64 {
        &ARM_ATTRIBUTES
    } else {
        &X86_ATTRIBUTES
    };
    let attr = attributes[kind as usize];
    let name = attr.name;
    if relocation.pcrel() != (attr.pcrel != 0) {
        return Err(message(format!(
            "{name} relocation must {}be PC-relative",
            if attr.pcrel != 0 { "" } else { "not " }
        )));
    }
    if attr.external && !relocation.is_extern() {
        return Err(message(format!("{name} relocation must be extern")));
    }
    let declared = relocation.field_width();
    if is_arm64 && kind == ARM64_RELOC_SUBTRACTOR {
        return Err(bald_error::unsupported(format!(
            "ARM64 SUBTRACTOR width {declared} is unsupported"
        )));
    }
    let required = 1 << attr.widths.trailing_zeros();
    Err(message(format!(
        "relocation type {kind} declares a {declared}-byte field but requires {required} bytes"
    )))
}

#[inline]
pub fn validate_relocation_pair(
    name: &str,
    is_arm64: bool,
    relocs: &[RelocationInfo],
    index: usize,
) -> Result<()> {
    let relocation = relocs[index];
    let kind = relocation.r_type();
    let addend = is_arm64 && kind == ARM64_RELOC_ADDEND;
    let subtractor = kind
        == if is_arm64 {
            ARM64_RELOC_SUBTRACTOR
        } else {
            X86_64_RELOC_SUBTRACTOR
        };
    if !addend && !subtractor {
        return Ok(());
    }
    let Some(next) = relocs.get(index + 1) else {
        return invalid_pair(name, index, true);
    };
    let valid_type = if addend {
        next.r_type() != ARM64_RELOC_ADDEND
    } else {
        next.r_type() == ARM64_RELOC_UNSIGNED
    };
    if !valid_type
        || next.r_address != relocation.r_address
        || subtractor && next.length() != relocation.length()
    {
        return invalid_pair(name, index, false);
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn invalid_pair(name: &str, index: usize, missing: bool) -> Result<()> {
    if missing {
        return Err(message(format!(
            "{name}: paired relocation at index {index} has no following relocation"
        )));
    }
    Err(message(format!(
        "{name}: invalid paired relocation at index {index}"
    )))
}
