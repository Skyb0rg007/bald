//! Mach-O relocation shape validation shared by input parsers.
//! Attribute rules follow LLVM lld/MachO/Arch/{ARM64,X86_64}.cpp.
use anyhow::{Result, bail};
use bald_macho_types::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_BRANCH26,
    ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_PAGE21,
    ARM64_RELOC_PAGEOFF12, ARM64_RELOC_POINTER_TO_GOT, ARM64_RELOC_SUBTRACTOR,
    ARM64_RELOC_TLVP_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGEOFF12, ARM64_RELOC_UNSIGNED,
    RelocationInfo, X86_64_RELOC_BRANCH, X86_64_RELOC_GOT, X86_64_RELOC_GOT_LOAD,
    X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4,
    X86_64_RELOC_SUBTRACTOR, X86_64_RELOC_TLV, X86_64_RELOC_UNSIGNED,
};

pub fn relocation_write_width(is_arm64: bool, relocation: RelocationInfo) -> Result<u64> {
    let kind = relocation.r_type();
    let (pcrel, external, name) = if is_arm64 {
        match kind {
            ARM64_RELOC_UNSIGNED => (false, false, "UNSIGNED"),
            ARM64_RELOC_SUBTRACTOR => (false, true, "SUBTRACTOR"),
            ARM64_RELOC_BRANCH26 => (true, true, "BRANCH26"),
            ARM64_RELOC_PAGE21 => (true, true, "PAGE21"),
            ARM64_RELOC_PAGEOFF12 => (false, true, "PAGEOFF12"),
            ARM64_RELOC_GOT_LOAD_PAGE21 => (true, true, "GOT_LOAD_PAGE21"),
            ARM64_RELOC_GOT_LOAD_PAGEOFF12 => (false, true, "GOT_LOAD_PAGEOFF12"),
            ARM64_RELOC_POINTER_TO_GOT => (true, true, "POINTER_TO_GOT"),
            ARM64_RELOC_TLVP_LOAD_PAGE21 => (true, true, "TLVP_LOAD_PAGE21"),
            ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => (false, true, "TLVP_LOAD_PAGEOFF12"),
            ARM64_RELOC_ADDEND => (false, false, "ADDEND"),
            ARM64_RELOC_AUTHENTICATED_POINTER => (false, false, "AUTHENTICATED_POINTER"),
            _ => return Ok(relocation.field_width() as u64),
        }
    } else {
        match kind {
            X86_64_RELOC_UNSIGNED => (false, false, "UNSIGNED"),
            X86_64_RELOC_SUBTRACTOR => (false, true, "SUBTRACTOR"),
            X86_64_RELOC_SIGNED => (true, false, "SIGNED"),
            X86_64_RELOC_SIGNED_1 => (true, false, "SIGNED_1"),
            X86_64_RELOC_SIGNED_2 => (true, false, "SIGNED_2"),
            X86_64_RELOC_SIGNED_4 => (true, false, "SIGNED_4"),
            X86_64_RELOC_BRANCH => (true, false, "BRANCH"),
            X86_64_RELOC_GOT_LOAD => (true, true, "GOT_LOAD"),
            X86_64_RELOC_GOT => (true, true, "GOT"),
            X86_64_RELOC_TLV => (true, true, "TLV"),
            _ => return Ok(relocation.field_width() as u64),
        }
    };
    if relocation.pcrel() != pcrel {
        bail!(
            "{name} relocation must {}be PC-relative",
            if pcrel { "" } else { "not " }
        );
    }
    if external && !relocation.is_extern() {
        bail!("{name} relocation must be extern");
    }
    // The two-bit Mach-O length field encodes exactly 1, 2, 4, or 8 bytes.
    let declared = relocation.field_width() as u64;
    let required = if is_arm64 {
        match relocation.r_type() {
            ARM64_RELOC_ADDEND => return Ok(0),
            ARM64_RELOC_AUTHENTICATED_POINTER => 8,
            ARM64_RELOC_BRANCH26
            | ARM64_RELOC_PAGE21
            | ARM64_RELOC_PAGEOFF12
            | ARM64_RELOC_GOT_LOAD_PAGE21
            | ARM64_RELOC_GOT_LOAD_PAGEOFF12
            | ARM64_RELOC_TLVP_LOAD_PAGE21
            | ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => 4,
            ARM64_RELOC_POINTER_TO_GOT => 4,
            ARM64_RELOC_SUBTRACTOR if matches!(declared, 4 | 8) => declared,
            ARM64_RELOC_SUBTRACTOR => {
                return Err(bald_error::unsupported(format!(
                    "ARM64 SUBTRACTOR width {declared} is unsupported"
                )));
            }
            _ => declared,
        }
    } else {
        match relocation.r_type() {
            X86_64_RELOC_BRANCH
            | X86_64_RELOC_SIGNED
            | X86_64_RELOC_SIGNED_1
            | X86_64_RELOC_SIGNED_2
            | X86_64_RELOC_SIGNED_4
            | X86_64_RELOC_GOT
            | X86_64_RELOC_GOT_LOAD
            | X86_64_RELOC_TLV => 4,
            _ => declared,
        }
    };
    if declared != required {
        bail!(
            "relocation type {} declares a {declared}-byte field but requires {required} bytes",
            relocation.r_type()
        );
    }
    Ok(required)
}

pub fn validate_relocation_pair(
    name: &str,
    is_arm64: bool,
    relocs: &[RelocationInfo],
    index: usize,
) -> Result<()> {
    let relocation = relocs[index];
    let addend = is_arm64 && relocation.r_type() == ARM64_RELOC_ADDEND;
    let subtractor = if is_arm64 {
        relocation.r_type() == ARM64_RELOC_SUBTRACTOR
    } else {
        relocation.r_type() == bald_macho_types::X86_64_RELOC_SUBTRACTOR
    };
    if !addend && !subtractor {
        return Ok(());
    }
    let Some(next) = relocs.get(index + 1) else {
        bail!("{name}: paired relocation at index {index} has no following relocation");
    };
    let valid_type = if addend {
        next.r_type() != ARM64_RELOC_ADDEND
    } else if is_arm64 {
        next.r_type() == ARM64_RELOC_UNSIGNED
    } else {
        next.r_type() == bald_macho_types::X86_64_RELOC_UNSIGNED
    };
    if !valid_type
        || next.r_address != relocation.r_address
        || (subtractor && next.field_width() != relocation.field_width())
    {
        bail!("{name}: invalid paired relocation at index {index}");
    }
    Ok(())
}
