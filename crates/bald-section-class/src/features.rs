//! Object-wide facts collected while the parser already visits section names.

use bald_elf_abi::Shdr;
use bald_elf_types::{
    SHF_ALLOC, SHF_EXCLUDE, SHF_EXECINSTR, SHF_LINK_ORDER, SHT_NOTE, SHT_PROGBITS,
};

use crate::SectionClass;

const GNU: u8 = 1;
const LLD: u8 = 2;
const SPLIT_STACK: u8 = 4;
const LINKONCE: u8 = 8;
const NAME_GROUPS: u8 = 7;
const HAS_ROOT_NAME: u8 = 8;
/// An unallocated `.note.GNU-stack`, and whether one is executable.
const STACK_NOTE: u16 = 1 << 8;
const STACK_EXEC: u16 = 1 << 9;
/// LLVM's `.llvm.call-graph-profile`, which the default call-graph sort
/// reads; a link with none anywhere skips the pass.
const CG_PROFILE: u16 = 1 << 10;
const LIBC_ATEXIT: u16 = 1 << 11;
const ORDERED_RELOCATIONS: u16 = 1 << 12;

/// Parse-local facts. Only completion publishes them into SectionFeatures.
#[derive(Clone, Copy, Default)]
pub struct NameFacts(u8);

impl NameFacts {
    #[inline]
    pub fn observe(&mut self, header: &Shdr, name: &[u8]) {
        let group = name_group(name);
        self.0 |= group;
        if group != 0 && header.sh_flags & (SHF_ALLOC | SHF_LINK_ORDER) == SHF_ALLOC {
            self.0 |= HAS_ROOT_NAME;
            if name.starts_with(b"__libc_atexit\0") {
                self.0 |= 16;
            }
        }
    }
}

/// Three alphabet ranges conservatively group identifier prefixes. A hit
/// still needs an exact name match; unknown synthetic objects never reject.
#[inline]
fn name_group(name: &[u8]) -> u8 {
    match name.first() {
        Some(b'a'..=b'i' | b'A'..=b'I' | b'_') => 1,
        Some(b'j'..=b'r' | b'J'..=b'R') => 2,
        Some(b's'..=b'z' | b'S'..=b'Z') => 4,
        _ => 0,
    }
}

/// A conservative summary of sections requiring special final-link checks,
/// and the object's GNU stack note. Header copies that only change PROGBITS
/// to NOBITS preserve these facts.
#[derive(Clone, Copy, Default)]
pub struct SectionFeatures(u16);

impl SectionFeatures {
    /// Published only after the input reader's allocated-table validation.
    #[inline]
    pub fn note_ordered_relocations(&mut self, ordered: bool) {
        self.0 |= u16::from(ordered) << 12;
    }

    #[inline]
    pub fn relocations_are_ordered(self) -> bool {
        self.0 & ORDERED_RELOCATIONS != 0
    }

    pub fn has_gnu_mbind(self) -> bool {
        self.0 & (1 << 15) != 0
    }

    pub fn with_just_symbols(mut self) -> Self {
        self.0 |= 1 << 14;
        self
    }
    pub fn just_symbols(self) -> bool {
        self.0 & (1 << 14) != 0
    }
    pub fn with_large_common(mut self, present: bool) -> Self {
        self.0 |= u16::from(present) << 13;
        self
    }
    pub fn has_large_common(self) -> bool {
        self.0 & (1 << 13) != 0
    }

    /// `tail` starts at sh_name and includes the remaining string table.
    #[inline]
    pub fn observe(&mut self, header: &Shdr, tail: &[u8]) {
        self.0 |= excluded_modes(header, tail);
        self.0 |= u16::from(header.sh_flags & 0x0100_0000 != 0) << 15;
        if tail.starts_with(b".note.GNU-split-stack\0") {
            self.0 |= u16::from(SPLIT_STACK);
        }
        if tail.starts_with(b".gnu.linkonce.") {
            self.0 |= u16::from(LINKONCE);
        }
    }

    /// Call only after observing every header, including lazy-name types.
    pub fn finish_names(&mut self, names: NameFacts) {
        // Four high bits encode unknown (0), known empty (8), or one of
        // seven nonempty prefix masks with a root-presence bit. Empty with
        // roots is impossible, leaving its code available for known empty.
        let facts = names.0 & 15;
        if names.0 & 16 != 0 {
            self.0 |= LIBC_ATEXIT;
        }
        let facts = if facts == 0 { HAS_ROOT_NAME } else { facts };
        self.0 = (self.0 & !0xf0) | (u16::from(facts) << 4);
    }

    fn name_facts(self) -> u8 {
        ((self.0 >> 4) & 15) as u8
    }

    /// The header walk met an `SHT_LLVM_CALL_GRAPH_PROFILE` section.
    #[inline]
    pub fn note_cg_profile(&mut self) {
        self.0 |= CG_PROFILE;
    }

    #[inline]
    pub fn has_libc_atexit(self) -> bool {
        self.0 & LIBC_ATEXIT != 0
    }

    pub fn has_cg_profile(self) -> bool {
        self.0 & CG_PROFILE != 0
    }

    /// The object's `.note.GNU-stack`: `None` without one, else whether it
    /// asks for an executable stack.
    #[inline]
    pub fn stack_note(self) -> Option<bool> {
        (self.0 & STACK_NOTE != 0).then_some(self.0 & STACK_EXEC != 0)
    }

    #[inline]
    pub fn may_have_identifier(self, name: &[u8]) -> bool {
        let facts = self.name_facts();
        facts == 0 || facts & name_group(name) != 0
    }

    /// Allocated identifier sections without SHF_LINK_ORDER can be implicit
    /// marker roots. Prefix collisions may admit extra work, never omit it.
    #[inline]
    pub fn may_have_root_identifier(self, name: &[u8]) -> bool {
        let facts = self.name_facts();
        facts == 0 || (facts & HAS_ROOT_NAME != 0 && facts & NAME_GROUPS & name_group(name) != 0)
    }

    #[inline]
    pub fn has_split_stack(self) -> bool {
        self.0 & u16::from(SPLIT_STACK) != 0
    }

    #[inline]
    pub fn has_linkonce(self) -> bool {
        self.0 & u16::from(LINKONCE) != 0
    }

    #[inline]
    pub fn has_excluded(self, lld: bool) -> bool {
        self.0 & u16::from(if lld { LLD } else { GNU }) != 0
    }
}

// Two bytes, holding the call-graph flag ObjectFile once kept beside it.
const _: [(); 2] = [(); std::mem::size_of::<SectionFeatures>()];

/// Whether this section can define a symbol that the final link drops.
/// Split-DWARF sections define none. Allocated SHF_EXCLUDE sections always
/// qualify, including otherwise structural section types.
#[inline]
pub fn excluded(header: &Shdr, tail: &[u8], lld: bool) -> bool {
    excluded_modes(header, tail) & u16::from(if lld { LLD } else { GNU }) != 0
}

/// The exclusion modes of a section, plus the stack-note bits for an
/// unallocated `.note.GNU-stack`, found on the path unallocated sections
/// already take so allocated ones pay nothing for it.
#[inline]
fn excluded_modes(header: &Shdr, tail: &[u8]) -> u16 {
    let both = u16::from(GNU | LLD);
    if header.sh_flags & SHF_ALLOC != 0 {
        return if header.sh_flags & SHF_EXCLUDE != 0 {
            both
        } else {
            0
        };
    }
    if !SectionClass::of(header).named() {
        return 0;
    }
    if header.sh_flags & SHF_EXCLUDE != 0 {
        return if tail.starts_with(b".debug_") || tail.starts_with(b".zdebug_") {
            0
        } else {
            both
        };
    }
    if tail.starts_with(b".gnu.lto_") {
        return both;
    }
    if let Some(rest) = tail.strip_prefix(b".note.GNU-stack")
        && rest.first().is_none_or(|&byte| byte == 0)
    {
        // GNU ld reads the note by name; assemblers write it as data.
        let note = match (header.sh_type, header.sh_flags & SHF_EXECINSTR != 0) {
            (SHT_PROGBITS | SHT_NOTE, true) => STACK_NOTE | STACK_EXEC,
            (SHT_PROGBITS | SHT_NOTE, false) => STACK_NOTE,
            _ => 0,
        };
        return note | if header.sh_size != 0 { both } else { 0 };
    }
    if tail.starts_with(b".gnu.warning.") {
        u16::from(GNU)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::{NameFacts, SectionFeatures, excluded};
    use bald_elf_abi::Shdr;
    use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE, SHF_LINK_ORDER, SHT_PROGBITS, SHT_RELA};
    use bytemuck::Zeroable;

    #[test]
    fn summary_matches_section_checks_in_both_personalities() {
        for kind in [SHT_PROGBITS, SHT_RELA] {
            for flags in [0, SHF_ALLOC, SHF_EXCLUDE, SHF_ALLOC | SHF_EXCLUDE] {
                for size in [0, 1] {
                    for name in [
                        b".text\0".as_slice(),
                        b".gnu.lto_x\0.text",
                        b".gnu\0.lto_x",
                        b".gnu.warning.f\0.text",
                        b".note.GNU-stack\0.text",
                        b".note.GNU-stack",
                        b".note.GNU-stack.extra\0",
                        b".note.GNU\0-stack",
                        b".debug_info\0",
                        b".zdebug_info\0",
                        b".note.GNU-split-stack\0",
                        b".note.GNU-split-stack.extra\0",
                    ] {
                        let header = Shdr {
                            sh_type: kind,
                            sh_flags: flags,
                            sh_size: size,
                            ..Shdr::zeroed()
                        };
                        let mut summary = SectionFeatures::default();
                        summary.observe(&header, name);
                        for lld in [false, true] {
                            assert_eq!(summary.has_excluded(lld), excluded(&header, name, lld));
                        }
                        assert_eq!(
                            summary.has_split_stack(),
                            name == b".note.GNU-split-stack\0"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn special_names_respect_flags_type_size_and_personality() {
        let mut header = Shdr {
            sh_type: SHT_PROGBITS,
            sh_size: 1,
            ..Shdr::zeroed()
        };
        assert!(excluded(&header, b".gnu.lto_x\0", true));
        assert!(!excluded(&header, b".gnu\0.lto_x", false));
        assert!(excluded(&header, b".gnu.warning.f\0", false));
        assert!(!excluded(&header, b".gnu.warning.f\0", true));
        assert!(excluded(&header, b".note.GNU-stack\0.text", true));
        assert!(!excluded(&header, b".note.GNU-stack.extra\0", false));
        header.sh_size = 0;
        assert!(!excluded(&header, b".note.GNU-stack\0", false));
        header.sh_flags = SHF_EXCLUDE;
        assert!(!excluded(&header, b".debug_info\0", false));
        assert!(excluded(&header, b".text\0", true));
        header.sh_type = SHT_RELA;
        assert!(!excluded(&header, b".text\0", true));
        header.sh_flags |= SHF_ALLOC;
        assert!(excluded(&header, b".debug_info\0", true));
        header.sh_flags = SHF_ALLOC;
        assert!(!excluded(&header, b".gnu.lto_x\0", true));
    }

    #[test]
    fn prefix_groups_never_reject_a_present_name_or_an_unknown_object() {
        let header = Shdr {
            sh_type: SHT_RELA,
            ..Shdr::zeroed()
        };
        for byte in 0..=u8::MAX {
            let name = [byte, 0];
            let mut facts = SectionFeatures::default();
            assert!(facts.may_have_identifier(&name));
            let mut names = NameFacts::default();
            names.observe(&header, &name); // Include lazy and non-allocated names.
            facts.finish_names(names);
            assert_eq!(
                facts.may_have_identifier(&name),
                byte.is_ascii_alphabetic() || byte == b'_'
            );
        }
        let mut facts = SectionFeatures::default();
        let mut names = NameFacts::default();
        names.observe(&header, b"xylophone\0");
        assert!(facts.may_have_identifier(b"parrot")); // Incomplete remains conservative.
        facts.finish_names(names);
        assert!(!facts.may_have_identifier(b"parrot"));
        assert!(!facts.may_have_identifier(b"lemon"));
        assert!(facts.may_have_identifier(b"zebra")); // Allowed collision.
        names.observe(&header, b"parrot\0");
        facts.finish_names(names);
        assert!(facts.may_have_identifier(b"Parrot"));
        let mut empty = SectionFeatures::default();
        empty.finish_names(NameFacts::default());
        assert!(!empty.may_have_identifier(b"_empty"));
    }

    #[test]
    fn completed_prefix_and_root_masks_preserve_existing_flags() {
        let names = [b"apple".as_slice(), b"mango", b"zebra"];
        for mask in 0..8u8 {
            for roots in 0..8u8 {
                if roots & !mask != 0 {
                    continue;
                }
                let mut summary = SectionFeatures::default();
                let mut facts = NameFacts::default();
                let mut header = Shdr {
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_ALLOC | SHF_EXCLUDE,
                    ..Shdr::zeroed()
                };
                summary.observe(&header, b".gnu.linkonce.x\0");
                summary.observe(&header, b".note.GNU-split-stack\0");
                for (i, name) in names.iter().enumerate() {
                    if mask & (1 << i) == 0 {
                        continue;
                    }
                    header.sh_flags = SHF_ALLOC
                        | if roots & (1 << i) == 0 {
                            SHF_LINK_ORDER
                        } else {
                            0
                        };
                    facts.observe(&header, name);
                }
                summary.finish_names(facts);
                assert!(summary.has_split_stack() && summary.has_linkonce());
                assert!(summary.has_excluded(false) && summary.has_excluded(true));
                for (i, name) in names.iter().enumerate() {
                    assert_eq!(summary.may_have_identifier(name), mask & (1 << i) != 0);
                    assert_eq!(
                        summary.may_have_root_identifier(name),
                        roots != 0 && mask & (1 << i) != 0
                    );
                }
            }
        }
        let mut nonalloc = NameFacts::default();
        nonalloc.observe(
            &Shdr {
                sh_type: SHT_RELA,
                ..Shdr::zeroed()
            },
            b"apple",
        );
        let mut summary = SectionFeatures::default();
        assert!(summary.may_have_root_identifier(b"apple"));
        summary.finish_names(nonalloc);
        assert!(summary.may_have_identifier(b"apple"));
        assert!(!summary.may_have_root_identifier(b"apple"));
    }

    #[test]
    fn stack_note_is_an_unallocated_data_section_of_the_exact_name() {
        use bald_elf_types::{SHF_EXECINSTR, SHT_NOBITS};
        let note = |kind, flags, name: &[u8]| {
            let header = Shdr {
                sh_type: kind,
                sh_flags: flags,
                ..Shdr::zeroed()
            };
            let mut summary = SectionFeatures::default();
            summary.observe(&header, name);
            summary.stack_note()
        };
        assert_eq!(
            note(SHT_PROGBITS, 0, b".note.GNU-stack\0.text"),
            Some(false)
        );
        assert_eq!(
            note(SHT_PROGBITS, SHF_EXECINSTR, b".note.GNU-stack\0"),
            Some(true)
        );
        assert_eq!(note(SHT_PROGBITS, 0, b".note.GNU-stack.x\0"), None);
        assert_eq!(note(SHT_PROGBITS, SHF_ALLOC, b".note.GNU-stack\0"), None);
        assert_eq!(note(SHT_NOBITS, 0, b".note.GNU-stack\0"), None);
        assert_eq!(note(SHT_PROGBITS, 0, b".note.GNU-split-stack\0"), None);
        let mut summary = SectionFeatures::default();
        assert!(!summary.has_cg_profile());
        summary.note_cg_profile();
        summary.finish_names(NameFacts::default());
        assert!(summary.has_cg_profile() && summary.stack_note().is_none());
    }
}

#[cfg(test)]
mod flag_independence {
    use super::{NameFacts, SectionFeatures};
    use bald_elf_abi::Shdr;
    use bald_elf_types::SHF_ALLOC;

    #[test]
    fn common_ordering_and_atexit_facts_are_independent() {
        let mut header: Shdr = bytemuck::Zeroable::zeroed();
        header.sh_flags = SHF_ALLOC;
        for mask in 0..16 {
            let mut names = NameFacts::default();
            if mask & 1 != 0 {
                names.observe(&header, b"__libc_atexit\0");
            }
            let mut features = SectionFeatures::default().with_large_common(mask & 2 != 0);
            features.note_ordered_relocations(mask & 4 != 0);
            if mask & 8 != 0 {
                features = features.with_just_symbols();
            }
            features.finish_names(names);
            assert_eq!(features.just_symbols(), mask & 8 != 0, "mask={mask}");
            assert_eq!(features.has_libc_atexit(), mask & 1 != 0, "mask={mask}");
            assert_eq!(features.has_large_common(), mask & 2 != 0, "mask={mask}");
            assert_eq!(
                features.relocations_are_ordered(),
                mask & 4 != 0,
                "mask={mask}"
            );
        }
    }
}

/// Name-derived facts share the byte that formerly held only the GNU ABI flag.
#[derive(Clone, Copy)]
pub struct NameFlags(u8);
impl NameFlags {
    pub fn new(gnu: bool) -> Self {
        Self(u8::from(gnu))
    }
    pub fn gnu(self) -> bool {
        self.0 & 1 != 0
    }
    pub fn with_gnu_warnings(mut self, warnings: bool) -> Self {
        self.0 = (self.0 & !8) | (u8::from(warnings) << 3);
        self
    }
    pub fn gnu_warnings(self) -> bool {
        self.0 & 8 != 0
    }
    pub fn text_groups(self) -> bool {
        self.0 & 2 != 0
    }
    #[inline(always)]
    pub fn observe(&mut self, header: &Shdr, table: &[u8], length: Option<usize>) {
        if header.sh_flags & SHF_EXECINSTR == 0 {
            return;
        }
        let Some(length) = length.filter(|&length| length >= 9) else {
            return;
        };
        let Some(name) = table
            .get(header.sh_name as usize..)
            .and_then(|tail| tail.get(..length))
        else {
            return;
        };
        // Every special family has one of these first suffix bytes, or
        // ends in `_unlikely`. Ordinary function names avoid the probes.
        if !matches!(name.get(6), Some(b'u' | b'e' | b's' | b'h')) && name.last() != Some(&b'y') {
            return;
        }
        if name.starts_with(b".text.")
            && (match name.get(6) {
                Some(b'u') => name.starts_with(b".text.unlikely"),
                Some(b'e') => name.starts_with(b".text.exit"),
                Some(b's') => {
                    name.starts_with(b".text.startup") || name.starts_with(b".text.sorted.")
                }
                Some(b'h') => name.starts_with(b".text.hot"),
                _ => false,
            } || name.ends_with(b"_unlikely"))
        {
            self.0 |= 2 | (u8::from(name.starts_with(b".text.sorted.")) << 2);
        }
    }
    pub fn sorted_text(self) -> bool {
        self.0 & 4 != 0
    }
}

#[cfg(test)]
mod text_name_flags {
    use super::NameFlags;
    use bald_elf_abi::Shdr;
    use bald_elf_types::SHF_EXECINSTR;
    use bytemuck::Zeroable;

    #[test]
    fn groups_and_later_sorted_names_preserve_abi_flag() {
        let header = Shdr {
            sh_flags: SHF_EXECINSTR,
            ..Shdr::zeroed()
        };
        for name in [
            b".text.unlikely.f".as_slice(),
            b".text.exit.f",
            b".text.startup.f",
            b".text.hot.f",
            b".text.sorted.01",
            b".text.a_unlikely",
        ] {
            for gnu in [false, true] {
                let mut flags = NameFlags::new(gnu).with_gnu_warnings(true);
                flags.observe(&header, name, Some(name.len()));
                assert!(flags.text_groups());
                assert_eq!(flags.gnu(), gnu);
                assert!(flags.gnu_warnings());
                assert_eq!(flags.sorted_text(), name.starts_with(b".text.sorted."));
                flags.observe(&header, b".text.sorted.02", Some(15));
                assert!(flags.sorted_text());
                assert_eq!(flags.gnu(), gnu);
                assert!(flags.gnu_warnings());
            }
        }
        for name in [
            b".text".as_slice(),
            b".text.f99",
            b".text.unrelated",
            b".data.hot",
        ] {
            let mut flags = NameFlags::new(true);
            flags.observe(&header, name, Some(name.len()));
            assert!(!flags.text_groups());
        }
    }
}
