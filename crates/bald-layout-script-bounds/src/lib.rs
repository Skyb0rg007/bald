//! The names the linker defines at the image's bounds (`_end`,
//! `__bss_start`, `_etext`, `__start_SEC`, ...), as a script expression
//! reads them while the walk lays the image out: `--defsym top=_end+0x1000`,
//! or `count = (__stop_foo - __start_foo) / 8;` in a linker script. GNU ld
//! and lld give them their values there; each is worked out from the
//! output sections as they stand, so the walk's passes converge on the
//! values the finished image gives them.

use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE};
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
    /// `_end`: the end of the image, rounded up to this alignment (GNU
    /// ld's default script aligns it to the word size).
    ImageEnd(u64),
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
            Self::Start(section) => outsecs[section].addr,
            Self::Stop(section) => {
                let section = &outsecs[section];
                section.addr + section.size
            }
            Self::BssStart => match named(outsecs, b".bss") {
                Some(section) => outsecs[section].addr,
                None => Self::FileBackedEnd.value(outsecs),
            },
            Self::ImageEnd(align) => self.end(outsecs).next_multiple_of(align.max(1)),
            Self::FileBackedEnd | Self::ExecEnd => self.end(outsecs),
        }
    }

    /// Where the last section the bound measures ends.
    fn end(self, outsecs: &[OutputSection]) -> u64 {
        match self.last(outsecs) {
            Some(section) => outsecs[section].addr + outsecs[section].size,
            None => 0,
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
            Self::BssStart => named(outsecs, b".bss").or_else(|| Self::FileBackedEnd.section(outsecs)),
            Self::FileBackedEnd | Self::ExecEnd | Self::ImageEnd(_) => self.last(outsecs),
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
                Self::Base(_) | Self::BssStart | Self::ImageEnd(_) | Self::Start(_) | Self::Stop(_) => true,
            })
            .max_by_key(|&(index, section)| (section.addr + section.size, section.size != 0, index))
            .map(|(index, _)| OutputSectionId::from_usize_unchecked(index))
    }
}

fn allocated(outsecs: &[OutputSection]) -> impl Iterator<Item = (usize, &OutputSection)> {
    outsecs.iter().enumerate().filter(|(_, section)| section.flags & SHF_ALLOC != 0)
}

fn named(outsecs: &[OutputSection], name: &[u8]) -> Option<OutputSectionId> {
    outsecs
        .iter()
        .position(|section| section.flags & SHF_ALLOC != 0 && *section.name == *name)
        .map(OutputSectionId::from_usize_unchecked)
}

/// The bound `name` names, if the linker defines it: `base` is the image
/// base. `__start_SEC`/`__stop_SEC` need an allocated output section `SEC`.
pub fn bound(name: &[u8], outsecs: &[OutputSection], base: u64) -> Option<Bound> {
    let array = |section: &[u8], end: bool| {
        Some(match named(outsecs, section) {
            Some(section) if end => Bound::Stop(section),
            Some(section) => Bound::Start(section),
            None => Bound::Base(base),
        })
    };
    match name {
        b"__ehdr_start" | b"__executable_start" => Some(Bound::Base(base)),
        b"_TLS_MODULE_BASE_" => allocated(outsecs)
            .filter(|(_, s)| s.flags & SHF_TLS != 0)
            .min_by_key(|(_, s)| s.addr)
            .map(|(i, _)| Bound::Start(OutputSectionId::from_usize_unchecked(i))),
        b"_edata" | b"edata" => Some(Bound::FileBackedEnd),
        b"__bss_start" => Some(Bound::BssStart),
        b"_etext" | b"etext" | b"__etext" => Some(Bound::ExecEnd),
        b"_end" | b"end" => Some(Bound::ImageEnd(1)),
        name if let Some((section, end)) = bald_elf_types::array_bound(name) => array(section, end),
        _ => {
            if let Some(section) = name.strip_prefix(b"__start_") {
                named(outsecs, section).map(Bound::Start)
            } else {
                let section = name.strip_prefix(b"__stop_")?;
                named(outsecs, section).map(Bound::Stop)
            }
        }
    }
}

/// Empty default descriptions keep their query alignment independently of the
/// nonzero internal placement alignment and real backend producer metadata.
pub fn alignment(output: &OutputSection, made: Option<u64>, gnu_default: bool) -> u64 {
    if gnu_default
        && output.size == 0
        && !output.inputs.any()
        && let Some(align) = output.backend_metadata.description_alignment()
    {
        align
    } else if let Some(made) = made.filter(|_| output.size == 0) {
        made.max(output.align)
    } else {
        output.align
    }
}

/// INSERT BEFORE .bss follows _edata, so its own initialized bytes are later.
pub fn for_script(
    name: &[u8],
    outputs: &[OutputSection],
    base: u64,
    script: &bald_script_sections::Sections,
    arch: bald_elf_types::Arch,
    order: &[OutputSectionId],
) -> Option<Bound> {
    let original = bound(name, outputs, base)?;
    if script.lld {
        return Some(match original {
            // LLD chooses the last read-only LOAD in output order, including
            // non-executable sections, rather than an address maximum.
            Bound::ExecEnd => order
                .iter()
                .rev()
                .copied()
                .find(|id| {
                    let section = &outputs[*id];
                    section.flags & (SHF_ALLOC | SHF_WRITE) == SHF_ALLOC
                        && section.size != 0
                        && !(section.flags & SHF_TLS != 0 && section.is_nobits())
                })
                .map_or(Bound::Base(base), Bound::Stop),
            Bound::BssStart if arch.is_riscv() => named(outputs, b".sbss").map_or(original, Bound::Start),
            Bound::Base(_)
            | Bound::FileBackedEnd
            | Bound::BssStart
            | Bound::ImageEnd(_)
            | Bound::Start(_)
            | Bound::Stop(_) => original,
        });
    }
    let follows_edata = |section: &[u8], after: bool| {
        let rank = bald_layout_insert_contract::default_order(section, 0, 0);
        let data1 = bald_layout_insert_contract::default_order(b".data1", 0, 0);
        rank > data1 || rank == data1 && after
    };
    // GNU ld's default script, where it runs, aligns `_end` to the word
    // size, as the image's own `_end` is.
    if original == Bound::ImageEnd(1) && (script.default_precedes || script.insert().is_some()) {
        return Some(Bound::ImageEnd(arch.word_size()));
    }
    if original != Bound::FileBackedEnd
        || script.lld
        || !script.insert_groups().any(|(insert, _)| follows_edata(insert.section.as_bytes(), insert.after))
    {
        return Some(original);
    }
    Some(
        allocated(outputs)
            .filter(|(_, output)| {
                !output.is_nobits()
                    && !script.insert_groups().any(|(insert, range)| {
                        follows_edata(insert.section.as_bytes(), insert.after)
                            && output.script_index().is_some_and(|ci| range.contains(&ci))
                    })
            })
            .max_by_key(|(i, output)| (output.addr + output.size, *i))
            .map_or(Bound::Base(base), |(i, _)| Bound::Stop(OutputSectionId::from_usize_unchecked(i))),
    )
}
