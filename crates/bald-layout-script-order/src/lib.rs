//! Script output-section ordering and orphan placement.

use bald_elf::{PF_R, PF_W, PF_X, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_PROGBITS};
use bald_elf_abi::Phdr;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::Replayed;
use bald_layout_script_types::MemoryRegionUsage;
use bald_layout_types::Segment;
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;

pub fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { (v + a - 1) & !(a - 1) }
}

/// Everything the script decided.
pub struct Plan {
    pub segments: Vec<Segment>,
    /// Program headers the image will carry (LOAD segments plus the fixed
    /// extras), and the ELF+phdr bytes they occupy.
    pub phnum: u64,
    pub headers_size: u64,
    /// File offset just past the loadable image; the non-allocated sections
    /// are written from here.
    pub file_off: u64,
    /// Address just past the loadable image (`_end`).
    pub image_end: u64,
    /// Values for the symbols the script assigns.
    pub symbols: FxHashMap<Vec<u8>, u64>,
    /// The program header table, when the script's PHDRS command declared
    /// one: what the image carries, verbatim and in that order.
    pub phdrs: Option<Vec<Phdr>>,
    /// The RELRO region, when the script marked its end with
    /// `DATA_SEGMENT_RELRO_END`: (address, size).
    pub relro: Option<(u64, u64)>,
    /// Where the script's own bytes and marks ended up.
    pub replayed: Replayed,
    /// Each MEMORY region and how much of it the link spent, for
    /// `--print-memory-usage`.
    pub regions: Vec<MemoryRegionUsage>,
}

/// Sort key per output section: script order, with orphans inserted after the
/// last script section they outrank. Non-allocated sections always sort last
/// — address assignment relies on their being a strict suffix, whatever the
/// script says.
/// (non-alloc, anchor command, orphan?, rank, section index).
///
/// The last element is the output section's index — the order its first
/// input appeared in — because that is the order GNU ld keeps orphans in
/// after their anchor. Sorting them by name instead put `.aaa` before
/// `.zzz` where ld had written them the other way round.
pub type OrderKey = (u8, i64, u8, u32, u32);

/// The anchor of each output section: the script command it follows.
pub fn anchors(keys: &[OrderKey]) -> Vec<i64> {
    keys.iter().map(|k| k.1).collect()
}

/// Output sections the script never named, in section order.
///
/// `--orphan-handling` exists because a script that accounts for the image
/// has to hear about a section it did not account for: a kernel build
/// watches for exactly this, and the alternative is a section placed
/// somewhere plausible that nobody asked for.
pub fn orphans<'a>(
    sc: &Sections,
    outsecs: &'a [OutputSection],
    // Which output sections an input section landed in. A section the
    // linker builds for itself — the `--emit-relocs` tables, `.got`,
    // `.plt` — is not an orphan: nothing in the script could have named it,
    // and ld does not report those either.
    fed: &[bool],
) -> Vec<&'a [u8]> {
    outsecs
        .iter()
        .enumerate()
        .filter(|(i, _)| fed.get(*i).copied().unwrap_or(false))
        .map(|(_, o)| o)
        .filter(|o| {
            !sc.commands.iter().any(
                |cmd| matches!(cmd, bald_script_sections::Command::Output(os) if os.name.as_bytes() == o.name.as_ref()),
            )
        })
        .map(|o| o.name.as_ref())
        .collect()
}

pub fn order_keys(sc: &Sections, outsecs: &[OutputSection]) -> Vec<OrderKey> {
    // Position, rank and permissions of every section the script names, by
    // the index of the COMMAND that names it — the same index the address
    // walk counts commands by, so an orphan anchored here lands after the
    // assignments that precede its description. Descriptions that collected
    // nothing are included: GNU ld places an orphan relative to the script's
    // text, not only to the sections that survived it, so an empty
    // `.rodata :` still says where read-only orphans belong.
    let script_secs: Vec<(i64, u32, u32, &[u8], bool)> = sc
        .commands
        .iter()
        .enumerate()
        .filter_map(|(ci, cmd)| match cmd {
            bald_script_sections::Command::Output(os) => Some((ci as i64, os.name.as_bytes())),
            _ => None,
        })
        .map(
            |(ci, name)| match outsecs.iter().find(|o| o.name.as_ref() == name) {
                Some(o) => (ci, o.rank, o.perm(), name, o.is_nobits()),
                None => {
                    let flags = flags_from_name(name);
                    (
                        ci,
                        section_rank(name, flags, SHT_PROGBITS),
                        perm_of(flags),
                        name,
                        false,
                    )
                }
            },
        )
        .collect();
    outsecs
        .iter()
        .enumerate()
        .map(|(oi, o)| {
            let oi = oi as u32;
            let nonalloc = (o.flags & SHF_ALLOC == 0) as u8;
            match script_secs.iter().find(|s| s.3 == o.name.as_ref()) {
                Some(s) => (nonalloc, s.0, 0, 0, oi),
                // An orphan follows the last section of its own class — same
                // permissions, no later rank — which is how GNU ld places
                // one, and what keeps the segment count down: a read-only
                // orphan dropped between .data and .bss would split the
                // writable segment in three.
                None => {
                    let perm = o.perm();
                    // GNU ld anchors an orphan on the CANONICAL section for
                    // its class — the one actually named `.text`, `.rodata`,
                    // `.data`, `.bss` — and only falls back to matching
                    // permissions when the script names no such section.
                    // The difference shows up whenever a script has several
                    // sections of one class: the kernel's real-mode script
                    // has `.text`, `.text32` and `.text64`, and its
                    // `pa_ro_end` is taken after the last of them, so an
                    // orphan placed there instead of after `.text` ends up
                    // outside the window the kernel maps executable.
                    let canonical: Option<&'static [u8]> = if o.flags & SHF_ALLOC == 0 {
                        None
                    } else if o.flags & SHF_TLS != 0 {
                        Some(if o.is_nobits() { b".tbss" } else { b".tdata" })
                    } else if perm & PF_X != 0 {
                        Some(b".text")
                    } else if perm & PF_W != 0 {
                        Some(if o.is_nobits() { b".bss" } else { b".data" })
                    } else {
                        Some(b".rodata")
                    };
                    if let Some(anchor) = canonical
                        && let Some(s) = script_secs.iter().find(|s| s.3 == anchor)
                        // A section with contents still never goes behind a
                        // NOBITS one: the file would have to materialise
                        // everything in between.
                        && !(!o.is_nobits() && s.4)
                    {
                        return (nonalloc, s.0, 1, o.rank, oi);
                    }
                    // A section with contents never goes after a NOBITS one
                    // of its own class: everything between them would have
                    // to be materialised in the file, which is how a
                    // `.dynamic` orphan behind the kernel decompressor's
                    // `.pgtable` added 240 KB of zeroes to the boot image.
                    let contentful = !o.is_nobits();
                    let mut same = script_secs
                        .iter()
                        .filter(|s| s.2 == perm && !(contentful && s.4))
                        .peekable();
                    let first_of_class = same.peek().map(|s| s.0);
                    let after = match first_of_class {
                        Some(first) => same
                            .filter(|s| s.1 <= o.rank)
                            .map(|s| s.0)
                            .max()
                            .unwrap_or(first - 1),
                        None => script_secs
                            .iter()
                            .filter(|s| !(contentful && s.4))
                            .filter(|s| s.1 <= o.rank)
                            .map(|s| s.0)
                            .max()
                            .unwrap_or(-1),
                    };
                    // Never in front of the script's first section: the
                    // location counter has not reached the image yet there,
                    // so an orphan placed before it would land at whatever
                    // address the walk started from.
                    let after = if script_secs.is_empty() {
                        after
                    } else {
                        after.max(script_secs[0].0)
                    };
                    (nonalloc, after, 1, o.rank, oi)
                }
            }
        })
        .collect()
}

/// Move the script's output sections next to the section its `INSERT`
/// names, keeping them in script order. Everything else keeps the ordinary
/// ranking — an INSERT script adds to the layout, it does not own it.
pub fn insert_order(sc: &Sections, outsecs: &[OutputSection], order: &mut Vec<OutputSectionId>) {
    let Some(ins) = sc.insert() else {
        return;
    };
    let names: Vec<&[u8]> = sc.names().collect();
    let anchor = ins.section.as_bytes();
    let Some(at) = order
        .iter()
        .position(|section| outsecs[section.index()].name.as_ref() == anchor)
    else {
        // Nothing to insert next to: leave the sections where their own rank
        // put them rather than moving them somewhere arbitrary.
        return;
    };
    let mut moved: Vec<OutputSectionId> = Vec::new();
    for n in &names {
        if let Some(p) = order
            .iter()
            .position(|section| outsecs[section.index()].name.as_ref() == *n)
        {
            moved.push(order.remove(p));
        }
    }
    // The anchor may have shifted while the script's own sections came out.
    let at = order
        .iter()
        .position(|section| outsecs[section.index()].name.as_ref() == anchor)
        .map(|p| if ins.after { p + 1 } else { p })
        .unwrap_or(at);
    order.splice(at..at, moved);
}

/// The p_flags a section of these SHF_ flags would carry.
fn perm_of(flags: u64) -> u32 {
    let mut p = PF_R;
    if flags & SHF_WRITE != 0 {
        p |= PF_W;
    }
    if flags & SHF_EXECINSTR != 0 {
        p |= PF_X;
    }
    p
}

/// What a section of this name would hold, for the descriptions a script
/// writes that end up empty: their names are how the author said what
/// belongs there, and an orphan still has to be placed against them.
fn flags_from_name(name: &[u8]) -> u64 {
    let is = |p: &[u8]| name == p || (name.starts_with(p) && name.get(p.len()) == Some(&b'.'));
    if is(b".text") || is(b".init") || is(b".fini") || is(b".plt") || is(b".iplt") {
        SHF_ALLOC | SHF_EXECINSTR
    } else if is(b".data")
        || is(b".bss")
        || is(b".got")
        || is(b".sdata")
        || is(b".sbss")
        || is(b".dynamic")
        || is(b".init_array")
        || is(b".fini_array")
        || is(b".preinit_array")
        || is(b".ctors")
        || is(b".dtors")
        || is(b".tdata")
        || is(b".tbss")
    {
        SHF_ALLOC | SHF_WRITE
    } else {
        SHF_ALLOC
    }
}
pub mod rank;
use rank::section_rank;
