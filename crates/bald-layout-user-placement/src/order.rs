//! `--section-order`: Mold's command-line layout of the whole allocated
//! image. Sections go in token order at ascending addresses, `=ADDR` and
//! `%ALIGN` move the address, `!SYMBOL` names it, and the LOAD segments are
//! whatever runs of equally-protected, file-contiguous sections result.
//!
//! This follows Mold's `set_virtual_addresses_by_order`, `set_file_offsets`
//! and `create_phdr` step for step, so the same order gives the same image.

use anyhow::Result;
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use rustc_hash::FxHashMap;

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{PF_R, PF_X, SHF_ALLOC, SHF_TLS};
use bald_layout_control::{OrderToken, SectionGroup, SeparateCode};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;

use crate::{align_with_skew, pads_between};

/// The token that places `section`: one naming it, else its group's.
/// Non-allocated sections come after everything and need none.
fn token_of(tokens: &[OrderToken], section: &OutputSection) -> Option<usize> {
    if section.flags & SHF_ALLOC == 0 {
        return Some(usize::MAX);
    }
    tokens
        .iter()
        .position(|t| matches!(t, OrderToken::Section(n) if n.as_bytes() == &*section.name))
        .or_else(|| {
            let group = SectionGroup::of(section.flags, section.sh_type);
            tokens.iter().position(|t| *t == OrderToken::Group(group))
        })
}

/// Reorder the ordinarily-ranked `order` by the token placing each section.
/// Within one token the ordinary order stands.
pub fn sort(
    tokens: &[OrderToken],
    outsecs: &[OutputSection],
    order: &mut [OutputSectionId],
) -> Result<()> {
    let mut missing = Vec::new();
    let mut keys = vec![0; outsecs.len()];
    for &id in order.iter() {
        match token_of(tokens, &outsecs[id.index()]) {
            Some(key) => keys[id.index()] = key,
            None => missing.push(String::from_utf8_lossy(&outsecs[id.index()].name).into_owned()),
        }
    }
    if !missing.is_empty() {
        return Err(bald_error::invalid_invocation(format!(
            "--section-order: missing section specification for {}",
            missing.join(", ")
        )));
    }
    order.sort_by_key(|id| keys[id.index()]);
    Ok(())
}

pub struct OrderInputs<'a> {
    pub tokens: &'a [OrderToken],
    /// The order [`sort`] produced.
    pub order: &'a [OutputSectionId],
    pub base: u64,
    pub page: u64,
    pub separate: SeparateCode,
    pub rosegment: bool,
    pub execute_only: bool,
    /// Program headers that are not LOADs.
    pub extra_phdrs: u64,
    /// Size of the ELF header plus `n` program headers.
    pub headers_size: &'a dyn Fn(u64) -> u64,
    /// Whether a section belongs to RELRO (always false when it is off).
    pub relro: &'a dyn Fn(&OutputSection) -> bool,
    /// The image is dynamically linked.
    pub dynamic: bool,
}

pub struct OrderedLayout {
    pub segments: Vec<Segment>,
    /// Where EHDR put the ELF header, when the order maps it at all.
    pub headers_addr: Option<u64>,
    headers_size: u64,
    pub phnum: u64,
    /// Program-header slots reserved while the count settled and left over:
    /// they are written as PT_NULL.
    pub unused_phdrs: u64,
    /// End of the image in memory and of its allocated data in the file.
    pub vaddr: u64,
    pub off: u64,
    pub symbols: FxHashMap<Vec<u8>, u64>,
    /// The first run of RELRO sections, as (address, size).
    pub relro: Option<(u64, u64)>,
}

/// One allocated thing the order places: the headers or a section.
#[derive(Clone, Copy)]
struct Item {
    section: Option<OutputSectionId>,
    addr: u64,
    size: u64,
    align: u64,
    nobits: bool,
    tbss: bool,
    flags: u32,
    offset: u64,
}

pub fn assign(inputs: &OrderInputs<'_>, outsecs: &mut [OutputSection]) -> Result<OrderedLayout> {
    let position = |name: &str| {
        inputs
            .tokens
            .iter()
            .position(|t| matches!(t, OrderToken::Section(n) if n == name))
    };
    // bald writes the program headers right behind the ELF header, so the
    // two are one piece here: Mold would let them go apart, or map only one,
    // and then e_phoff or the PT_PHDR would point at something else.
    let headers = match (position("EHDR"), position("PHDR")) {
        (None, None) => None,
        (Some(e), Some(p)) if p == e + 1 => Some(e),
        _ => {
            return Err(bald_error::unsupported(
                "--section-order: bald writes the program headers directly after the ELF \
                 header, so PHDR must come right after EHDR, or neither be listed",
            ));
        }
    };
    // The loader finds a dynamic image's program headers in memory, through
    // PT_PHDR; left unmapped they are not there to find. (Mold links this,
    // and the result crashes in the loader.)
    if inputs.dynamic && headers.is_none() {
        return Err(bald_error::unsupported(
            "--section-order: a dynamically linked output must list EHDR and PHDR, \
             or the loader cannot read its program headers",
        ));
    }
    // Placement changes only addresses and offsets. Token matches and order
    // positions stay fixed while the program-header count settles.
    let alloc: Vec<(OutputSectionId, usize)> = inputs
        .order
        .iter()
        .map(|&id| {
            (
                id,
                token_of(inputs.tokens, &outsecs[id.index()]).unwrap_or(usize::MAX),
            )
        })
        .filter(|&(_, key)| key != usize::MAX)
        .collect();
    let positions: FxHashMap<OutputSectionId, usize> = inputs
        .order
        .iter()
        .enumerate()
        .map(|(pos, &id)| (id, pos))
        .collect();
    // The loop settles the program-header count: with the headers mapped
    // their size moves what follows, which can change the segments. It only
    // grows, and a slot left over is written as PT_NULL.
    let mut phnum = inputs.extra_phdrs + 1;
    loop {
        let headers_size = (inputs.headers_size)(phnum);
        let mut layout = place(inputs, outsecs, headers, headers_size, &alloc, &positions)?;
        let needed = layout.segments.len() as u64 + inputs.extra_phdrs;
        if needed <= phnum {
            layout.headers_size = headers_size;
            layout.phnum = phnum;
            layout.unused_phdrs = phnum - needed;
            return Ok(layout);
        }
        phnum = needed;
    }
}

fn place(
    inputs: &OrderInputs<'_>,
    outsecs: &mut [OutputSection],
    headers: Option<usize>,
    headers_size: u64,
    alloc: &[(OutputSectionId, usize)],
    positions: &FxHashMap<OutputSectionId, usize>,
) -> Result<OrderedLayout> {
    let OrderInputs {
        tokens,
        base,
        page,
        separate,
        rosegment,
        ..
    } = *inputs;
    let perm = |flags: u32| match flags {
        PF_R if !rosegment => PF_R | PF_X,
        p => p,
    };
    let mut items: Vec<Item> = Vec::with_capacity(alloc.len() + 1);
    let mut symbols = FxHashMap::default();
    let mut addr = base;
    let mut next = 0;
    // Mold's set_virtual_addresses_by_order.
    let push = |items: &mut Vec<Item>, addr: &mut u64, mut item: Item| {
        if let Some(prev) = items.last()
            && prev.flags != item.flags
            && pads_between(separate, prev.flags, item.flags)
        {
            *addr = align_up(*addr, page);
        }
        *addr = align_up(*addr, item.align);
        item.addr = *addr;
        *addr += item.size;
        items.push(item);
    };
    for (j, token) in tokens.iter().enumerate() {
        match token {
            OrderToken::Section(_) | OrderToken::Group(_) => {
                if headers == Some(j) {
                    push(
                        &mut items,
                        &mut addr,
                        Item {
                            section: None,
                            addr: 0,
                            size: headers_size,
                            align: 8,
                            nobits: false,
                            tbss: false,
                            flags: perm(PF_R),
                            offset: 0,
                        },
                    );
                    let at = items.last().map_or(0, |item| item.addr);
                    if !at.is_multiple_of(page) {
                        return Err(bald_error::invalid_invocation(format!(
                            "--section-order: EHDR is at {at:#x}, but the ELF header is at \
                             file offset 0 and so needs a page-aligned address"
                        )));
                    }
                }
                while let Some(&(id, key)) = alloc.get(next)
                    && key == j
                {
                    let s = &outsecs[id.index()];
                    let item = Item {
                        section: Some(id),
                        addr: 0,
                        size: s.size,
                        align: s.align.max(1),
                        nobits: s.is_nobits(),
                        tbss: s.is_nobits() && s.flags & SHF_TLS != 0,
                        flags: perm(s.perm()),
                        offset: 0,
                    };
                    push(&mut items, &mut addr, item);
                    next += 1;
                }
            }
            OrderToken::Addr(value) => {
                if addr != base && *value < addr {
                    return Err(bald_error::invalid_invocation(format!(
                        "--section-order: address goes backward: requested {value:#x} < \
                         current {addr:#x} (at token '={value:#x}')"
                    )));
                }
                addr = *value;
            }
            OrderToken::Align(value) => addr = align_up(addr, *value),
            OrderToken::Symbol(name) => {
                symbols.insert(name.as_bytes().to_vec(), addr);
            }
        }
    }
    let headers_addr = headers.and_then(|_| items.first().map(|item| item.addr));
    let off = file_offsets(&mut items, page, headers_size, headers.is_some());
    for item in &items {
        if let Some(id) = item.section {
            let s = &mut outsecs[id.index()];
            s.addr = item.addr;
            s.lma = Lma::at_vma(item.addr);
            s.offset = FileOffset::new(item.offset);
        }
    }
    let mut segments = load_segments(&items, page, positions);
    if inputs.execute_only {
        for seg in segments.iter_mut().skip(1) {
            if seg.flags == PF_R | PF_X {
                seg.flags = PF_X;
            }
        }
    }
    let relro_items: Vec<&Item> = items
        .iter()
        .skip_while(|item| {
            !item
                .section
                .is_some_and(|id| (inputs.relro)(&outsecs[id.index()]))
        })
        .take_while(|item| {
            item.section
                .is_some_and(|id| (inputs.relro)(&outsecs[id.index()]))
        })
        .collect();
    let relro = relro_items
        .first()
        .zip(relro_items.last())
        .map(|(first, last)| (first.addr, last.addr + last.size - first.addr));
    Ok(OrderedLayout {
        segments,
        headers_addr,
        headers_size: 0,
        phnum: 0,
        unused_phdrs: 0,
        vaddr: items
            .iter()
            .map(|item| item.addr + item.size)
            .max()
            .unwrap_or(base),
        off,
        symbols,
        relro,
    })
}

/// Mold's set_file_offsets: an allocated run shares one contiguous stretch
/// of the file for as long as it is contiguous in memory; a gap of a page or
/// more, or an address going down, starts a new stretch congruent to its
/// address. Without EHDR the headers take the start of the file unmapped.
fn file_offsets(items: &mut [Item], page: u64, headers_size: u64, mapped_headers: bool) -> u64 {
    let mut fileoff = if mapped_headers { 0 } else { headers_size };
    let mut i = 0;
    while i < items.len() {
        let first = items[i];
        if first.nobits {
            items[i].offset = fileoff;
            i += 1;
            continue;
        }
        fileoff = if first.align > page {
            align_up(fileoff, first.align)
        } else {
            align_with_skew(fileoff, page, first.addr)
        };
        loop {
            items[i].offset = fileoff + items[i].addr - first.addr;
            i += 1;
            let Some(item) = items.get(i) else { break };
            let prev = items[i - 1];
            if item.nobits
                || item.addr < first.addr
                || (item.align > page && item.align > prev.align)
                || item.addr.saturating_sub(prev.addr + prev.size) >= page
            {
                break;
            }
        }
        fileoff = items[i - 1].offset + items[i - 1].size;
        while let Some(item) = items.get_mut(i)
            && item.nobits
        {
            item.offset = fileoff;
            i += 1;
        }
    }
    fileoff
}

/// Mold's create_phdr for PT_LOAD: runs of equally-protected sections that
/// are contiguous in the file, then the NOBITS ones after them. `.tbss`
/// occupies no LOAD space of its own.
fn load_segments(
    items: &[Item],
    page: u64,
    positions: &FxHashMap<OutputSectionId, usize>,
) -> Vec<Segment> {
    let mut items = items.iter().filter(|item| !item.tbss).peekable();
    let pos = |item: &Item| item.section.map_or(0, |id| positions[&id]);
    let mut segments = Vec::new();
    while let Some(first) = items.next() {
        let mut seg = Segment {
            flags: first.flags,
            first: pos(first),
            last: pos(first),
            vaddr: first.addr,
            paddr: first.addr,
            offset: if first.nobits {
                first.addr % page
            } else {
                first.offset
            },
            filesz: if first.nobits { 0 } else { first.size },
            memsz: first.size,
            align: 0,
        };
        // A segment holding only the headers covers no section; its range
        // of the order is never read.
        let mut placed_section = first.section.is_some();
        let mut append = |seg: &mut Segment, item: &Item| {
            seg.memsz = item.addr + item.size - seg.vaddr;
            if !item.nobits {
                seg.filesz = seg.memsz;
            }
            if item.section.is_some() {
                if !placed_section {
                    seg.first = pos(item);
                    placed_section = true;
                }
                seg.last = pos(item);
            }
        };
        if !first.nobits {
            while let Some(&item) = items.peek()
                && !item.nobits
                && item.flags == first.flags
                && item.offset.wrapping_sub(first.offset) == item.addr - first.addr
            {
                append(&mut seg, item);
                items.next();
            }
        }
        while let Some(&item) = items.peek()
            && item.nobits
            && item.flags == first.flags
        {
            append(&mut seg, item);
            items.next();
        }
        segments.push(seg);
    }
    segments
}

#[cfg(test)]
mod tests;
