//! Retain the built-in ELF address plan by geometry rather than object bytes.
use bald_layout_builtin_segments::BuiltinLayout;
use bald_layout_placement::Segment;
use bald_relink_reuse::{Key, Session};
type State = (Vec<[u64; 3]>, Vec<[u64; 10]>, [u64; 4], Option<u64>);
fn segment(s: &Segment) -> [u64; 10] {
    [
        s.flags as u64,
        s.first as u64,
        s.last as u64,
        s.vaddr,
        s.paddr,
        s.offset,
        s.filesz,
        s.memsz,
        s.align,
        0,
    ]
}
fn proof(i: &BuiltinLayout<'_, '_>) -> [u8; 16] {
    let mut k = Key::default();
    k.bytes(b"elf-builtin-addresses-v1");
    k.bytes(format!("{:?}", i.control).as_bytes());
    k.bytes(format!("{:?}", i.magic).as_bytes());
    k.bytes(format!("{:?}", i.separate).as_bytes());
    k.word(i.section_start.len() as u64);
    for (name, address) in i.section_start {
        k.bytes(name.as_bytes());
        k.word(*address);
    }
    for n in [
        i.now as u64,
        *i.base,
        i.page,
        i.relro_enabled as u64,
        i.headerless as u64,
        i.headers_apart as u64,
        i.ld_relro as u64,
        *i.vaddr,
        *i.off,
        *i.relro_end,
    ] {
        k.word(n);
    }
    k.optional(*i.relro_start);
    k.word(i.order.len() as u64);
    for id in i.order {
        k.word(id.index() as u64);
    }
    k.word(i.segments.len() as u64);
    for s in i.segments.iter() {
        for n in segment(s) {
            k.word(n);
        }
    }
    k.word(i.outsecs.len() as u64);
    for s in i.outsecs.iter() {
        k.bytes(&s.name);
        for n in [
            s.flags,
            s.sh_type as u64,
            s.align,
            s.size,
            s.addr,
            s.lma,
            s.offset,
        ] {
            k.word(n);
        }
    }
    k.finish()
}
fn snapshot(i: &BuiltinLayout<'_, '_>) -> State {
    (
        i.outsecs
            .iter()
            .map(|s| [s.addr, s.lma, s.offset])
            .collect(),
        i.segments.iter().map(segment).collect(),
        [*i.base, *i.vaddr, *i.off, *i.relro_end],
        *i.relro_start,
    )
}
fn restore(bytes: &[u8], i: &mut BuiltinLayout<'_, '_>) -> Option<()> {
    let (sections, segments, state, relro): State = serde_json::from_slice(bytes).ok()?;
    if sections.len() != i.outsecs.len() {
        return None;
    }
    let segments = segments
        .into_iter()
        .map(|s| {
            let first = usize::try_from(s[1]).ok()?;
            let last = usize::try_from(s[2]).ok()?;
            if first <= last && last >= i.order.len() {
                return None;
            }
            Some(Segment {
                flags: u32::try_from(s[0]).ok()?,
                first,
                last,
                vaddr: s[3],
                paddr: s[4],
                offset: s[5],
                filesz: s[6],
                memsz: s[7],
                align: s[8],
            })
        })
        .collect::<Option<Vec<_>>>()?;
    for (s, values) in i.outsecs.iter_mut().zip(sections) {
        s.addr = values[0];
        s.lma = values[1];
        s.offset = values[2];
    }
    *i.segments = segments;
    *i.base = state[0];
    *i.vaddr = state[1];
    *i.off = state[2];
    *i.relro_end = state[3];
    *i.relro_start = relro;
    Some(())
}
pub fn layout(mut input: BuiltinLayout<'_, '_>, session: Option<&Session>) -> anyhow::Result<()> {
    let key = session.map(|_| proof(&input));
    if let Some((session, key)) = session.zip(key)
        && let Some(bytes) = session.probe_plan("layout", key)
        && restore(&bytes, &mut input).is_some()
    {
        session.accept_plan("layout", key, bytes);
        return Ok(());
    }
    // Reborrow all destinations so the successful plan can be retained.
    bald_layout_builtin_segments::layout_reusing(
        BuiltinLayout {
            outsecs: input.outsecs,
            order: input.order,
            segments: input.segments,
            section_start: input.section_start,
            control: input.control,
            magic: input.magic,
            now: input.now,
            base: input.base,
            page: input.page,
            relro_enabled: input.relro_enabled,
            headerless: input.headerless,
            separate: input.separate,
            headers_apart: input.headers_apart,
            ld_relro: input.ld_relro,
            vaddr: input.vaddr,
            off: input.off,
            relro_start: input.relro_start,
            relro_end: input.relro_end,
        },
        session,
    )?;
    if let Some((session, key)) = session.zip(key)
        && let Ok(bytes) = serde_json::to_vec(&snapshot(&input))
    {
        session.record(key, &bytes);
    }
    Ok(())
}
