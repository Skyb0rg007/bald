//! GNU ld's PE header defaults for a GNU-style (MinGW) link on x86.

use bald_args_pe::PeArgs;
use bald_args_pe::explicit::{
    IMAGE_MAJOR, IMAGE_MINOR, OS_MAJOR, OS_MINOR, STACK_RESERVE, SUBSYSTEM_MAJOR, SUBSYSTEM_MINOR,
};

/// The header settings the link starts from, before a `.def` file's.
pub struct Header {
    pub os_version: (u16, u16),
    pub image_version: (u16, u16),
    pub subsystem_version: (u16, u16),
    pub stack_reserve: u64,
    /// Further COFF Characteristics bits.
    pub characteristics: u16,
}

/// The command line's settings, with GNU ld's defaults for the ones a
/// GNU-style x86 link left unset: OS 4.0, subsystem 5.2 (x86-64) or 4.0
/// (i386), image 0.0 (x86-64) or 1.0 (i386), a 2 MiB stack, and the
/// line-numbers-stripped flag, with the debug-stripped flag when the image
/// keeps no debug section (bfd's coffcode.h `!hasdebug`) and the
/// local-symbols-stripped flag for `-s`. lld-link-style links and ARM64,
/// which only lld-based toolchains target, keep lld's.
pub fn header(
    pe_args: &PeArgs,
    machine: u16,
    objects: &[bald_coff::CoffObject<'_>],
    strip_all: bool,
    ld_lld: bool,
) -> Header {
    let mut header = Header {
        os_version: pe_args.os_version,
        image_version: pe_args.image_version,
        subsystem_version: pe_args.subsystem_version,
        stack_reserve: pe_args.stack_reserve,
        characteristics: 0,
    };
    let i386 = machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    if pe_args.lld_link || ld_lld || !(i386 || machine == bald_coff_types::IMAGE_FILE_MACHINE_AMD64)
    {
        return header;
    }
    let unset = |bit: u8| pe_args.gnu_explicit & bit == 0;
    let set = |field: &mut u16, bit: u8, value: u16| {
        if unset(bit) {
            *field = value;
        }
    };
    set(&mut header.os_version.0, OS_MAJOR, 4);
    set(&mut header.os_version.1, OS_MINOR, 0);
    set(&mut header.image_version.0, IMAGE_MAJOR, u16::from(i386));
    set(&mut header.image_version.1, IMAGE_MINOR, 0);
    set(
        &mut header.subsystem_version.0,
        SUBSYSTEM_MAJOR,
        if i386 { 4 } else { 5 },
    );
    set(
        &mut header.subsystem_version.1,
        SUBSYSTEM_MINOR,
        if i386 { 0 } else { 2 },
    );
    if unset(STACK_RESERVE) {
        header.stack_reserve = 0x20_0000;
    }
    header.characteristics = 0x0004; // IMAGE_FILE_LINE_NUMS_STRIPPED
    if !has_debug_sections(objects) {
        header.characteristics |= 0x0200; // IMAGE_FILE_DEBUG_STRIPPED
    }
    if strip_all {
        header.characteristics |= 0x0008; // IMAGE_FILE_LOCAL_SYMS_STRIPPED
    }
    header
}

/// Whether the image keeps a debug section, as bfd's SEC_DEBUGGING has it:
/// a nonempty `.debug*`, `.zdebug*` or `.stab*` section (stripping already
/// dropped the DWARF ones).
pub fn has_debug_sections(objects: &[bald_coff::CoffObject<'_>]) -> bool {
    objects.iter().any(|object| {
        object.sections.iter().enumerate().any(|(index, section)| {
            let name = object.section_name_at(index);
            section.size_of_raw_data != 0
                && if name.starts_with(b".debug") {
                    object.is_kept_dwarf(index)
                } else {
                    (name.starts_with(b".zdebug") || name.starts_with(b".stab"))
                        && !object.is_droppable_section(index)
                }
        })
    })
}
