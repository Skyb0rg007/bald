//! Object-wide facts collected while the parser already visits section names.

use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE};

use crate::SectionClass;

const GNU: u8 = 1;
const LLD: u8 = 2;
const SPLIT_STACK: u8 = 4;
const LINKONCE: u8 = 8;
const NAME_COMPLETE: u8 = 128;

/// Three alphabet ranges conservatively group identifier prefixes. A hit
/// still needs an exact name match; unknown synthetic objects never reject.
#[inline]
fn name_group(name: &[u8]) -> u8 {
    match name.first() {
        Some(b'a'..=b'i' | b'A'..=b'I' | b'_') => 16,
        Some(b'j'..=b'r' | b'J'..=b'R') => 32,
        Some(b's'..=b'z' | b'S'..=b'Z') => 64,
        _ => 0,
    }
}

/// A conservative summary of sections requiring special final-link checks.
/// Header copies that only change PROGBITS to NOBITS preserve these facts.
#[derive(Clone, Copy, Default)]
pub struct SectionFeatures(u8);

impl SectionFeatures {
    /// `tail` starts at sh_name and includes the remaining string table.
    #[inline]
    pub fn observe(&mut self, header: &Shdr, tail: &[u8]) {
        self.0 |= name_group(tail);
        self.0 |= excluded_modes(header, tail);
        if tail.starts_with(b".note.GNU-split-stack\0") {
            self.0 |= SPLIT_STACK;
        }
        if tail.starts_with(b".gnu.linkonce.") {
            self.0 |= LINKONCE;
        }
    }

    /// Call only after observing every header, including lazy-name types.
    pub fn finish_names(&mut self) {
        self.0 |= NAME_COMPLETE;
    }

    #[inline]
    pub fn may_have_identifier(self, name: &[u8]) -> bool {
        self.0 & NAME_COMPLETE == 0 || self.0 & name_group(name) != 0
    }

    #[inline]
    pub fn has_split_stack(self) -> bool {
        self.0 & SPLIT_STACK != 0
    }

    #[inline]
    pub fn has_linkonce(self) -> bool {
        self.0 & LINKONCE != 0
    }

    #[inline]
    pub fn has_excluded(self, lld: bool) -> bool {
        self.0 & if lld { LLD } else { GNU } != 0
    }
}

const _: [(); 1] = [(); std::mem::size_of::<SectionFeatures>()];

/// Whether this section can define a symbol that the final link drops.
/// Split-DWARF sections define none. Allocated SHF_EXCLUDE sections always
/// qualify, including otherwise structural section types.
#[inline]
pub fn excluded(header: &Shdr, tail: &[u8], lld: bool) -> bool {
    excluded_modes(header, tail) & if lld { LLD } else { GNU } != 0
}

#[inline]
fn excluded_modes(header: &Shdr, tail: &[u8]) -> u8 {
    if header.sh_flags & SHF_ALLOC != 0 {
        return if header.sh_flags & SHF_EXCLUDE != 0 {
            GNU | LLD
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
            GNU | LLD
        };
    }
    if tail.starts_with(b".gnu.lto_")
        || (header.sh_size != 0
            && tail
                .strip_prefix(b".note.GNU-stack")
                .is_some_and(|rest| rest.first().is_none_or(|&byte| byte == 0)))
    {
        GNU | LLD
    } else if tail.starts_with(b".gnu.warning.") {
        GNU
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::{SectionFeatures, excluded};
    use bald_elf_abi::Shdr;
    use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE, SHT_PROGBITS, SHT_RELA};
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
            facts.observe(&header, &name); // Include lazy and non-allocated names.
            facts.finish_names();
            assert_eq!(
                facts.may_have_identifier(&name),
                byte.is_ascii_alphabetic() || byte == b'_'
            );
        }
        let mut facts = SectionFeatures::default();
        facts.observe(&header, b"xylophone\0");
        assert!(facts.may_have_identifier(b"parrot")); // Incomplete remains conservative.
        facts.finish_names();
        assert!(!facts.may_have_identifier(b"parrot"));
        assert!(!facts.may_have_identifier(b"lemon"));
        assert!(facts.may_have_identifier(b"zebra")); // Allowed collision.
        facts.observe(&header, b"parrot\0");
        assert!(facts.may_have_identifier(b"Parrot"));
        let mut empty = SectionFeatures::default();
        empty.finish_names();
        assert!(!empty.may_have_identifier(b"_empty"));
    }
}
