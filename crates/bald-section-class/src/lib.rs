//! One byte of header facts per input section, for section walks that would
//! otherwise read each header (and often its name) only to skip it.

use bald_elf_abi::Shdr;

pub mod features;
pub mod names;

/// Header facts section walks filter on, one byte per section, so a walk
/// skips relocation and group sections without reading their headers.
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct SectionClass(u8);

impl SectionClass {
    const ALLOC: u8 = 1;
    const COPIED: u8 = 2;
    const NAMED: u8 = 4;
    const MERGE: u8 = 8;
    const GC_NAMED: u8 = 16;
    const GC_PINNED: u8 = 32;
    const EH_FRAME: u8 = 64;
    const SFRAME: u8 = 128;

    #[inline]
    pub fn of(shdr: &Shdr) -> Self {
        use bald_elf_types::{
            SHF_ALLOC, SHF_MERGE, SHT_CREL, SHT_GROUP, SHT_LLVM_ADDRSIG, SHT_NOBITS, SHT_NULL,
            SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
        };
        let mut class = 0;
        if shdr.sh_flags & SHF_ALLOC != 0 {
            class |= Self::ALLOC;
        }
        if shdr.sh_flags & SHF_MERGE != 0 {
            class |= Self::MERGE;
        }
        // Ordinary payload needs neither metadata classification nor note policy.
        if shdr.sh_type == SHT_PROGBITS {
            return Self(class | Self::COPIED | Self::NAMED);
        }
        let metadata = matches!(
            shdr.sh_type,
            SHT_NULL | SHT_SYMTAB | SHT_STRTAB | SHT_REL | SHT_RELA | SHT_CREL | SHT_GROUP
        ) || matches!(shdr.sh_type, SHT_SYMTAB_SHNDX | SHT_LLVM_ADDRSIG);
        if !metadata && shdr.sh_type != SHT_NOBITS {
            class |= Self::COPIED;
        }
        if !metadata {
            class |= Self::NAMED;
        }
        if shdr.sh_type == bald_elf_types::SHT_NOTE {
            std::hint::cold_path();
            // Without GC_NAMED, GC_PINNED records an intrinsic ungrouped note.
            if shdr.sh_flags & bald_elf_types::SHF_GROUP == 0 {
                class |= Self::GC_PINNED;
            }
        }
        Self(class)
    }

    /// GNU stabs tables are payload. Only objects needing a rewritten view
    /// call this cold pass; ordinary section classification stays unchanged.
    #[cold]
    pub fn mark_stabstr(classes: &mut [Self], headers: &[Shdr], names: &[u8]) -> u64 {
        let mut bytes = 0u64;
        for (class, header) in classes.iter_mut().zip(headers) {
            if header.sh_type == bald_elf_types::SHT_STRTAB
                && names
                    .get(header.sh_name as usize..)
                    .is_some_and(|name| name.starts_with(b".stabstr\0"))
            {
                class.0 |= Self::COPIED | Self::NAMED;
                bytes = bytes.saturating_add(header.sh_size);
            }
        }
        bytes
    }

    /// GNU stabs strings are owned debug payload, unlike linker string tables.
    #[inline]
    pub fn for_input(shdr: &Shdr, names: &[u8], lld: bool) -> Self {
        let mut class = Self::of(shdr);
        if stabs_strings(shdr, names, lld) {
            class.0 |= Self::NAMED | Self::COPIED;
        }
        class
    }

    #[inline]
    pub fn alloc(self) -> bool {
        self.0 & Self::ALLOC != 0
    }

    /// A graph source: allocated data/code or an intrinsic note. No new byte.
    #[inline]
    pub fn gc_source(self) -> bool {
        self.alloc() || self.0 & (Self::GC_NAMED | Self::GC_PINNED) == Self::GC_PINNED
    }

    /// Header capacity predicate; note roots are filtered per output personality.
    #[inline]
    pub fn gc_candidate(self, header: &Shdr) -> bool {
        self.alloc() || gc_source_header(header)
    }
    #[inline]
    pub fn gc_graph(self) -> bool {
        self.gc_source()
    }

    /// Contributes file bytes to an output: not NOBITS or linker metadata.
    #[inline]
    pub fn copied(self) -> bool {
        self.0 & Self::COPIED != 0
    }

    /// Not a symbol, string, relocation, group or addrsig table.
    #[inline]
    pub fn named(self) -> bool {
        self.0 & Self::NAMED != 0
    }

    #[inline]
    pub fn merge(self) -> bool {
        self.0 & Self::MERGE != 0
    }

    /// Record section GC's name facts for an allocated section or note root.
    #[inline]
    pub fn with_gc_name(self, name: &[u8], shdr: &Shdr) -> Self {
        if !self.alloc() && self.gc_source() {
            return self;
        }
        let mut class = self.0 | Self::GC_NAMED;
        if is_pinned(name, shdr) {
            class |= Self::GC_PINNED;
        }
        if name == b".eh_frame" || name.starts_with(b".eh_frame.") {
            class |= Self::EH_FRAME;
        }
        if name == b".sframe" {
            class |= Self::SFRAME;
        }
        Self(class)
    }

    /// (pinned, `.eh_frame`, `.sframe`) when the parse recorded them
    /// (`with_gc_name`).
    #[inline]
    pub fn gc_name(self) -> Option<(bool, bool, bool)> {
        (self.0 & Self::GC_NAMED != 0 || !self.alloc() && self.gc_source()).then_some((
            self.0 & Self::GC_PINNED != 0,
            self.0 & Self::EH_FRAME != 0,
            self.0 & Self::SFRAME != 0,
        ))
    }
}

pub const SHF_GNU_RETAIN: u64 = 1 << 21;

/// Sections that are always roots (or must never be collected).
#[inline]
pub fn is_pinned(name: &[u8], shdr: &Shdr) -> bool {
    use bald_elf_types::{SHF_GROUP, SHT_FINI_ARRAY, SHT_INIT_ARRAY, SHT_NOTE, SHT_PREINIT_ARRAY};
    if shdr.sh_flags & SHF_GNU_RETAIN != 0 {
        return true;
    }
    // By type, whatever the name, as GNU ld (an ungrouped note) and ld.lld
    // (notes and the constructor arrays) keep them: `.mynote`, `.myinit`.
    match shdr.sh_type {
        SHT_NOTE if shdr.sh_flags & SHF_GROUP == 0 => return true,
        SHT_INIT_ARRAY | SHT_FINI_ARRAY | SHT_PREINIT_ARRAY => return true,
        _ => {}
    }
    // Nearly every name fails this check (function-sections links ask it
    // for hundreds of thousands of .text.* / .rodata.* / .debug_* names),
    // so dispatch on the second byte: the common names fall out after one
    // or two byte compares instead of nine prefix scans.
    let one = |p: &[u8]| name == p || (name.starts_with(p) && name.get(p.len()) == Some(&b'.'));
    if name.first() != Some(&b'.') {
        return false;
    }
    match name.get(1) {
        Some(b'i') => one(b".init") || one(b".init_array"),
        Some(b'f') => one(b".fini") || one(b".fini_array"),
        Some(b'p') => one(b".preinit_array"),
        Some(b'c') => name.starts_with(b".ctors"),
        Some(b'd') => name.starts_with(b".dtors"),
        Some(b'n') => false,
        Some(b't') => one(b".tm_clone_table"),
        Some(b's') => name == b".stapsdt.base",
        // GNU ld's KEEP (*(.jcr)); ld.lld keeps it too.
        Some(b'j') => name == b".jcr",
        _ => false,
    }
}

/// Whether a link of this flavour keeps a section GC pinned: one pinned by
/// its name or type if `is_pinned_for` says so, one a CIE pins (the
/// personality pointer) always.
pub fn keeps_pin(name: &[u8], shdr: &Shdr, lld: bool, replacing: bool) -> bool {
    if replacing && !lld && is_pinned(name, shdr) {
        return shdr.sh_flags & SHF_GNU_RETAIN != 0
            || shdr.sh_type == bald_elf_types::SHT_NOTE
                && shdr.sh_flags & (bald_elf_types::SHF_GROUP | bald_elf_types::SHF_LINK_ORDER)
                    == 0;
    }
    !is_pinned(name, shdr) || is_pinned_for(name, shdr, lld)
}

/// A replacing GNU script supplies its own KEEP roots; flags and notes stay intrinsic.
pub fn keeps_pin_with_script(name: &[u8], shdr: &Shdr, lld: bool, builtin: bool) -> bool {
    if lld || builtin {
        return keeps_pin(name, shdr, lld, !builtin);
    }
    !is_pinned(name, shdr)
        || shdr.sh_flags & SHF_GNU_RETAIN != 0
        || shdr.sh_type == bald_elf_types::SHT_NOTE
            && shdr.sh_flags & (bald_elf_types::SHF_GROUP | bald_elf_types::SHF_LINK_ORDER) == 0
}

/// The cached classifier is a personality-independent candidate set. Apply
/// the selected linker's KEEP rules only to those few candidates at marking.
pub fn is_pinned_for(name: &[u8], shdr: &Shdr, lld: bool) -> bool {
    if shdr.sh_flags & bald_elf_types::SHF_EXCLUDE != 0 {
        return false;
    }
    use bald_elf_types::{
        SHF_ALLOC, SHF_GROUP, SHF_LINK_ORDER, SHT_FINI_ARRAY, SHT_INIT_ARRAY, SHT_NOTE,
        SHT_PREINIT_ARRAY,
    };
    if shdr.sh_flags & SHF_GNU_RETAIN != 0
        || (shdr.sh_type == SHT_NOTE
            && shdr.sh_flags & (SHF_GROUP | SHF_LINK_ORDER) == 0
            && (!lld || shdr.sh_flags & SHF_ALLOC != 0))
        || (lld
            && matches!(
                shdr.sh_type,
                SHT_INIT_ARRAY | SHT_FINI_ARRAY | SHT_PREINIT_ARRAY
            ))
    {
        return true;
    }
    let one = |p: &[u8]| name == p || (name.starts_with(p) && name.get(p.len()) == Some(&b'.'));
    // Intrinsic note candidates that follow another section reach this
    // fallback too; dispatch once instead of comparing every KEEP name.
    match name.get(1) {
        Some(b'i') => name == b".init" || one(b".init_array"),
        Some(b'f') => name == b".fini" || (!lld && one(b".fini_array")),
        Some(b'j') => name == b".jcr",
        Some(b'c') => name.starts_with(b".ctors") && (lld || one(b".ctors")),
        Some(b'd') => name.starts_with(b".dtors") && (lld || one(b".dtors")),
        Some(b'p') => !lld && name == b".preinit_array",
        _ => false,
    }
}

/// Header counterpart of the compact graph-source classifier.
#[inline]
pub fn gc_source_header(header: &Shdr) -> bool {
    header.sh_flags & (bald_elf_types::SHF_ALLOC | bald_elf_types::SHF_LINK_ORDER) != 0
        || header.sh_type == bald_elf_types::SHT_NOTE
            && header.sh_flags & bald_elf_types::SHF_GROUP == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shdr(flags: u64) -> Shdr {
        let mut shdr: Shdr = bytemuck::Zeroable::zeroed();
        shdr.sh_type = bald_elf_types::SHT_PROGBITS;
        shdr.sh_flags = flags;
        shdr
    }

    #[test]
    fn replacing_gnu_script_retains_intrinsic_roots_only() {
        for (name, lld_keeps) in [
            (b".ctors".as_slice(), true),
            (b".init".as_slice(), true),
            // LLD retains constructor arrays by type; this PROGBITS name alone is not a root.
            (b".fini_array".as_slice(), false),
        ] {
            let header = shdr(bald_elf_types::SHF_ALLOC);
            assert!(!keeps_pin_with_script(name, &header, false, false));
            assert!(keeps_pin_with_script(name, &header, false, true));
            assert_eq!(keeps_pin_with_script(name, &header, true, false), lld_keeps);
            assert!(keeps_pin_with_script(
                name,
                &shdr(SHF_GNU_RETAIN),
                false,
                false
            ));
        }
        // A CIE personality edge is in pre.pinned but is not an implicit root.
        assert!(keeps_pin_with_script(
            b".text.personality",
            &shdr(2),
            false,
            false
        ));
        let mut array = shdr(2);
        array.sh_type = bald_elf_types::SHT_INIT_ARRAY;
        assert!(!keeps_pin_with_script(b".custom", &array, false, false));
        assert!(keeps_pin_with_script(b".custom", &array, true, false));
        array.sh_type = bald_elf_types::SHT_NOTE;
        assert!(keeps_pin_with_script(b".custom", &array, false, false));
    }

    #[test]
    fn classes_record_merge_and_pinning() {
        use bald_elf_types::{SHF_ALLOC, SHF_MERGE};
        assert!(SectionClass::of(&shdr(SHF_ALLOC | SHF_MERGE)).merge());
        assert!(SectionClass::of(&shdr(SHF_MERGE)).merge());
        assert!(!SectionClass::of(&shdr(SHF_ALLOC)).merge());
        let alloc = shdr(SHF_ALLOC);
        assert!(is_pinned(b".init_array.00099", &alloc));
        assert!(!is_pinned(b".init_arrayx", &alloc));
        assert!(is_pinned(b".jcr", &alloc));
        assert!(!is_pinned(b".jcr.x", &alloc));
        assert!(is_pinned(b".text.f", &shdr(SHF_ALLOC | SHF_GNU_RETAIN)));
        let typed = |sh_type, flags| {
            let mut header = shdr(flags);
            header.sh_type = sh_type;
            header
        };
        use bald_elf_types::{SHF_GROUP, SHT_INIT_ARRAY, SHT_NOTE};
        assert!(is_pinned(b".mynote", &typed(SHT_NOTE, SHF_ALLOC)));
        assert!(!is_pinned(
            b".mynote",
            &typed(SHT_NOTE, SHF_ALLOC | SHF_GROUP)
        ));
        assert!(is_pinned(b".myinit", &typed(SHT_INIT_ARRAY, SHF_ALLOC)));
        let class = SectionClass::of(&alloc);
        assert_eq!(class.gc_name(), None);
        assert_eq!(
            class.with_gc_name(b".init", &alloc).gc_name(),
            Some((true, false, false))
        );
        assert_eq!(
            class.with_gc_name(b".eh_frame.x", &alloc).gc_name(),
            Some((false, true, false))
        );
        assert_eq!(
            class.with_gc_name(b".eh_frame_hdr", &alloc).gc_name(),
            Some((false, false, false))
        );
        assert_eq!(
            class.with_gc_name(b".sframe", &alloc).gc_name(),
            Some((false, false, true))
        );
    }
}

/// Exact-name exception to the structural SHT_STRTAB filter. Keep it on the
/// string-table arm so ordinary PROGBITS sections never read their name here.
#[inline]
pub fn stabs_strings(header: &Shdr, names: &[u8], lld: bool) -> bool {
    header.sh_type == bald_elf_types::SHT_STRTAB
        && !lld
        && names
            .get(header.sh_name as usize..)
            .is_some_and(|tail| tail.starts_with(b".stabstr\0"))
}

#[cfg(test)]
mod stabs_payload {
    use super::SectionClass;
    use bald_elf_abi::Shdr;
    use bald_elf_types::SHT_STRTAB;
    use bytemuck::Zeroable;

    #[test]
    fn only_gnu_object_owned_stabstr_is_payload() {
        let header = Shdr {
            sh_type: SHT_STRTAB,
            sh_name: 1,
            ..Shdr::zeroed()
        };
        for (name, exact) in [
            (b"\0.stabstr\0".as_slice(), true),
            (b"\0.stabstr.extra\0", false),
            (b"\0.strtab\0", false),
        ] {
            for lld in [false, true] {
                let class = SectionClass::for_input(&header, name, lld);
                assert_eq!(class.named(), exact && !lld);
                assert_eq!(class.copied(), exact && !lld);
            }
        }
    }
}
