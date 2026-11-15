//! GNU demand-paged LOAD boundaries created by input over-alignment.
use bald_args_elf::Magic;
use bald_elf_types::{SHF_ALLOC, SHF_TLS};
use bald_layout_builtin_segments::BuiltinLayout;
use bald_layout_placement::{Segment, ehdr_size, phdr_size};

/// Ordinary layouts take their original single pass. Over-aligned GNU inputs
/// may expose a page-sized VMA hole only after RELRO and addresses are known.
/// Split those groups and replay with the corresponding program-header size.
pub fn layout(
    mut input: BuiltinLayout<'_, '_>,
    session: Option<&bald_relink_reuse::Session>,
) -> anyhow::Result<Option<(u64, u64)>> {
    if input.control.ld_lld
        || input.magic != Magic::Normal
        || input.headerless
        || !input.scriptless
        || input.gnu_insert.is_some()
        || !input.outsecs.iter().any(|s| s.align > input.page && s.size != 0 && s.flags & SHF_ALLOC != 0)
    {
        super::layout(input, session)?;
        return Ok(None);
    }
    let initial_headers = *input.off;
    let initial_base = *input.base;
    let loads =
        bald_layout_segments::mapped_load_count(input.segments, input.outsecs, input.order, !input.headers_apart)
            + usize::from(input.headers_apart);
    let extra = (initial_headers - ehdr_size(input.arch)) / phdr_size(input.arch) - loads as u64;
    let bss = (input.bss_word != 0)
        .then(|| input.outsecs.iter().position(|s| s.name.as_ref() == b".bss" && s.size != 0))
        .flatten()
        .map(|i| (i, input.outsecs[i].size));
    let mut adjusted = None;
    for attempt in 0..=input.order.len() {
        once(&mut input, session)?;
        let mut next = Vec::new();
        let mut split = false;
        for segment in input.segments.iter().filter(|s| s.first <= s.last) {
            let mut start = segment.first;
            let mut end = None;
            for position in segment.first..=segment.last {
                let section = &input.outsecs[input.order[position]];
                if section.size == 0 || section.flags & SHF_TLS != 0 && section.is_nobits() {
                    continue;
                }
                if position > start && end.is_some_and(|end| section.addr.saturating_sub(end) >= input.page) {
                    next.push(group(&input, start, position - 1));
                    start = position;
                    split = true;
                }
                end = Some(section.addr.saturating_add(section.size));
            }
            next.push(group(&input, start, segment.last));
        }
        if !split {
            return Ok(adjusted);
        }
        anyhow::ensure!(attempt < input.order.len(), "GNU LOAD gap planning did not converge");
        let loads = bald_layout_segments::mapped_load_count(&next, input.outsecs, input.order, !input.headers_apart)
            + usize::from(input.headers_apart);
        let count = extra + loads as u64;
        let headers = ehdr_size(input.arch) + count * phdr_size(input.arch);
        adjusted = Some((count, headers));
        *input.segments = next;
        *input.base = initial_base;
        *input.off = headers;
        *input.vaddr = initial_base.checked_add(headers).ok_or_else(|| anyhow::anyhow!("GNU LOAD headers overflow"))?;
        *input.relro_start = None;
        *input.relro_end = 0;
        if let Some((index, size)) = bss {
            input.outsecs[index].size = size;
        }
    }
    unreachable!()
}
fn group(input: &BuiltinLayout<'_, '_>, first: usize, last: usize) -> Segment {
    let flags = input.order[first..=last].iter().fold(0, |flags, id| flags | input.outsecs[*id].perm());
    Segment { first, last, flags, vaddr: 0, paddr: 0, offset: 0, filesz: 0, memsz: 0, align: 0 }
}
fn once(input: &mut BuiltinLayout<'_, '_>, session: Option<&bald_relink_reuse::Session>) -> anyhow::Result<()> {
    super::layout(
        BuiltinLayout {
            outsecs: input.outsecs,
            order: input.order,
            segments: input.segments,
            section_start: input.section_start,
            control: input.control,
            arch: input.arch,
            magic: input.magic,
            now: input.now,
            got_plt_header: input.got_plt_header,
            script_addresses: input.script_addresses,
            scriptless: input.scriptless,
            base: input.base,
            page: input.page,
            bss_word: input.bss_word,
            relro_enabled: input.relro_enabled,
            headerless: input.headerless,
            separate: input.separate,
            headers_apart: input.headers_apart,
            ld_relro: input.ld_relro,
            gnu_insert: input.gnu_insert,
            vaddr: input.vaddr,
            off: input.off,
            relro_start: input.relro_start,
            relro_end: input.relro_end,
            relro_pin: input.relro_pin,
        },
        session,
    )
}
