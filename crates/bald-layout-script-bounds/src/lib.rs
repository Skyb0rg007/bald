//! The names the linker defines at the image's bounds (`_end`,
//! `__bss_start`, `_etext`, `__start_SEC`, ...), as a script expression
//! reads them while the walk lays the image out: `--defsym top=_end+0x1000`,
//! or `count = (__stop_foo - __start_foo) / 8;` in a linker script. GNU ld
//! and lld give them their values there; each is worked out from the
//! output sections as they stand, so the walk's passes converge on the
//! values the finished image gives them.

use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};

/// Where one of those names lies, recomputed on every pass of the walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    /// The image base: `__ehdr_start`, `__executable_start`, and an absent
    /// init/fini array's bounds.
    Base(u64),
    /// `_edata`: the end of the file-backed image.
    FileBackedEnd,
    /// `__bss_start`: `.bss`, else the end of the file-backed image.
    BssStart,
    /// `_etext`: the end of the code.
    ExecEnd,
    /// `_end`: the end of the image.
    ImageEnd,
    /// `__start_SEC`, or an array's start.
    Start(OutputSectionId),
    /// `__stop_SEC`, or an array's end.
    Stop(OutputSectionId),
}

impl Bound {
    /// The bound's address in `outsecs` as laid out so far.
    pub fn value(self, outsecs: &[OutputSection]) -> u64 {
        match self {
            Self::Base(base) => base,
            Self::Start(section) => outsecs[section.index()].addr,
            Self::Stop(section) => {
                let section = &outsecs[section.index()];
                section.addr + section.size
            }
            Self::BssStart => match named(outsecs, b".bss") {
                Some(section) => outsecs[section.index()].addr,
                None => Self::FileBackedEnd.value(outsecs),
            },
            Self::FileBackedEnd | Self::ExecEnd | Self::ImageEnd => {
                self.last(outsecs).map_or(0, |section| {
                    outsecs[section.index()].addr + outsecs[section.index()].size
                })
            }
        }
    }

    /// The output section the value is relative to, which moves it with
    /// the image (a PIE's or a shared library's): the one it starts or
    /// ends, or for the image base the lowest one.
    pub fn section(self, outsecs: &[OutputSection]) -> Option<OutputSectionId> {
        match self {
            Self::Start(section) | Self::Stop(section) => Some(section),
            Self::Base(_) => allocated(outsecs)
                .min_by_key(|&(index, section)| (section.addr, index))
                .map(|(index, _)| OutputSectionId::from_usize_unchecked(index)),
            Self::BssStart => {
                named(outsecs, b".bss").or_else(|| Self::FileBackedEnd.section(outsecs))
            }
            Self::FileBackedEnd | Self::ExecEnd | Self::ImageEnd => self.last(outsecs),
        }
    }

    /// The section that ends highest among those the bound measures.
    /// `.tbss` takes no address space (its range overlaps what follows it),
    /// so it ends no part of the image, as the segment layout has it.
    fn last(self, outsecs: &[OutputSection]) -> Option<OutputSectionId> {
        allocated(outsecs)
            .filter(|(_, section)| !(section.flags & SHF_TLS != 0 && section.is_nobits()))
            .filter(|(_, section)| match self {
                Self::FileBackedEnd => !section.is_nobits(),
                Self::ExecEnd => section.flags & SHF_EXECINSTR != 0,
                _ => true,
            })
            .max_by_key(|&(index, section)| (section.addr + section.size, section.size != 0, index))
            .map(|(index, _)| OutputSectionId::from_usize_unchecked(index))
    }
}

fn allocated(outsecs: &[OutputSection]) -> impl Iterator<Item = (usize, &OutputSection)> {
    outsecs
        .iter()
        .enumerate()
        .filter(|(_, section)| section.flags & SHF_ALLOC != 0)
}

fn named(outsecs: &[OutputSection], name: &[u8]) -> Option<OutputSectionId> {
    outsecs
        .iter()
        .position(|section| section.flags & SHF_ALLOC != 0 && *section.name == *name)
        .map(OutputSectionId::from_usize_unchecked)
}

/// The bound `name` names, if the linker defines it: `base` is the image
/// base. `__start_SEC`/`__stop_SEC` need an allocated output section `SEC`.
pub fn bound(name: &str, outsecs: &[OutputSection], base: u64) -> Option<Bound> {
    let array = |section: &str, end: bool| {
        Some(match named(outsecs, section.as_bytes()) {
            Some(section) if end => Bound::Stop(section),
            Some(section) => Bound::Start(section),
            None => Bound::Base(base),
        })
    };
    match name {
        "__ehdr_start" | "__executable_start" => Some(Bound::Base(base)),
        "_TLS_MODULE_BASE_" => allocated(outsecs)
            .filter(|(_, s)| s.flags & SHF_TLS != 0)
            .min_by_key(|(_, s)| s.addr)
            .map(|(i, _)| Bound::Start(OutputSectionId::from_usize_unchecked(i))),
        "_edata" | "edata" => Some(Bound::FileBackedEnd),
        "__bss_start" => Some(Bound::BssStart),
        "_etext" | "etext" | "__etext" => Some(Bound::ExecEnd),
        "_end" | "end" => Some(Bound::ImageEnd),
        "__init_array_start" => array(".init_array", false),
        "__init_array_end" => array(".init_array", true),
        "__fini_array_start" => array(".fini_array", false),
        "__fini_array_end" => array(".fini_array", true),
        "__preinit_array_start" => array(".preinit_array", false),
        "__preinit_array_end" => array(".preinit_array", true),
        _ => {
            if let Some(section) = name.strip_prefix("__start_") {
                named(outsecs, section.as_bytes()).map(Bound::Start)
            } else {
                let section = name.strip_prefix("__stop_")?;
                named(outsecs, section.as_bytes()).map(Bound::Stop)
            }
        }
    }
}
