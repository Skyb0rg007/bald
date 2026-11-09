//! Retain the built-in ELF address plan by geometry rather than object bytes.
pub mod gaps;
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_builtin_segments::BuiltinLayout;
use bald_layout_placement::Segment;
use bald_relink_reuse::{Key, Session};
type State = (Vec<[u64; 4]>, Vec<[u64; 10]>, [u64; 4], Option<u64>);
fn segment(s: &Segment) -> [u64; 10] {
    [s.flags as u64, s.first as u64, s.last as u64, s.vaddr, s.paddr, s.offset, s.filesz, s.memsz, s.align, 0]
}
fn proof(i: &BuiltinLayout<'_, '_>, version: &[u8]) -> [u8; 16] {
    let mut k = Key::default();
    k.bytes(version);
    if let Some(addresses) = i.script_addresses {
        k.bytes(b"insert-address-reflow");
        for address in addresses {
            k.optional(*address);
        }
    }
    k.bytes(format!("{:?}", i.control).as_bytes());
    k.bytes(format!("{:?}", i.magic).as_bytes());
    k.word(i.arch as u64);
    k.bytes(format!("{:?}", i.separate).as_bytes());
    k.word(i.section_start.len() as u64);
    for (name, address) in i.section_start {
        k.bytes(name.as_bytes());
        k.word(*address);
    }
    for n in [
        i.now as u64,
        i.got_plt_header,
        *i.base,
        i.page,
        i.bss_word,
        i.relro_enabled as u64,
        i.headerless as u64,
        i.scriptless as u64,
        i.headers_apart as u64,
        i.ld_relro as u64,
        *i.vaddr,
        *i.off,
        *i.relro_end,
    ] {
        k.word(n);
    }
    k.optional(*i.relro_start);
    if let Some(script) = i.gnu_insert {
        k.bytes(b"gnu-insert-statements-v2");
        for section in i.outsecs.iter() {
            let (rank, after) = bald_layout_builtin_segments::insert_position(script, section, i.outsecs);
            k.word((u64::from(rank) << 1) | u64::from(after));
        }
    }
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
        for n in [s.flags, s.sh_type as u64, s.align, s.size, s.addr, s.lma.get(), s.offset.get()] {
            k.word(n);
        }
    }
    k.finish()
}
fn snapshot(i: &BuiltinLayout<'_, '_>) -> State {
    (
        i.outsecs.iter().map(|s| [s.addr, s.lma.get(), s.offset.get(), s.size]).collect(),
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
        s.lma = Lma::new(values[1]);
        s.offset = FileOffset::new(values[2]);
        s.size = values[3];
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
    let key = session.map(|_| proof(&input, b"elf-builtin-addresses-v14"));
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

/// Cold policy for freezing the default-owned prefix before positional replay.
#[derive(Clone, Copy)]
pub struct SnapshotOptions<'a> {
    pub gnu_insert: Option<&'a bald_script_sections::Sections>,
    pub lld: bool,
    pub arch: bald_elf_types::Arch,
    pub control: &'a bald_layout_control::LayoutControl,
    pub section_start: &'a [(String, u64)],
    pub magic: bald_args_elf::Magic,
    pub rosegment: bool,
    pub execute_only: bool,
    pub now: bool,
    pub headerless: bool,
    pub relro: bool,
    pub dynamic: bool,
    pub base: u64,
    pub page: u64,
    pub extra_phdrs: u64,
    pub relro_phdr: bool,
    pub minimum_headers: u64,
}
/// Ordinary header and RELRO bounds, available to the positional convergence.
pub struct AddressSnapshot {
    pub headers_size: u64,
    pub relro: Option<(u64, u64)>,
}
/// Fill section VMAs using the existing builtin policy, without touching inputs.
/// The caller invokes this only for real addressed appended outputs and no MEMORY.
#[cold]
#[inline(never)]
pub fn positional_snapshot(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    outsecs: &mut [bald_layout_merge_types::OutputSection],
    order: &[bald_layout_merge_types::OutputSectionId],
    options: SnapshotOptions<'_>,
) -> anyhow::Result<AddressSnapshot> {
    use bald_layout_builtin_segments::{headers_apart, in_ld_relro};
    use bald_layout_control::SeparateCode;
    use bald_layout_placement::{ehdr_size, phdr_size};
    let SnapshotOptions {
        gnu_insert,
        lld,
        arch,
        control,
        section_start,
        magic,
        rosegment,
        execute_only,
        now,
        headerless,
        relro,
        dynamic,
        mut base,
        page,
        extra_phdrs,
        relro_phdr,
        minimum_headers,
    } = options;
    let (mut segments, _) = bald_layout_segments::build_load_segments(
        diagnostics,
        outsecs,
        order,
        (magic, arch, headerless),
        rosegment,
        page,
        section_start,
        (execute_only, lld, control.xosegment),
        (false, gnu_insert, true, base),
    );
    let relro_enabled = relro && (dynamic || !headerless);
    let ordinary_relro = relro_enabled
        && order.iter().any(|id| {
            let section = &outsecs[*id];
            section.flags & bald_elf_types::SHF_ALLOC != 0
                && section.size != 0
                && bald_layout_builtin_segments::in_relro_for(section, now, control.ld_lld)
        });
    let header_size_hint = if section_start.is_empty() {
        0
    } else {
        let loads = bald_layout_segments::mapped_load_count(&segments, outsecs, order, true);
        let count = loads as u64 + extra_phdrs - u64::from(relro_phdr) + u64::from(ordinary_relro);
        (ehdr_size(arch) + count * phdr_size(arch)).max(minimum_headers)
    };
    let apart = magic == bald_args_elf::Magic::Normal
        && !headerless
        && control.headers_off_code(arch)
        && headers_apart(
            &segments,
            outsecs,
            order,
            (section_start, control, rosegment, true),
            base,
            (page, header_size_hint),
        );
    let loads = if !lld {
        bald_layout_segments::mapped_load_count(
            &segments,
            outsecs,
            order,
            magic == bald_args_elf::Magic::Normal && !headerless && !apart,
        )
    } else {
        segments.len()
    };
    let count = loads as u64 + extra_phdrs - u64::from(relro_phdr) + u64::from(ordinary_relro) + u64::from(apart);
    bald_layout_segments::validate_elf_program_header_count(count)?;
    let headers_size = (ehdr_size(arch) + count * phdr_size(arch)).max(minimum_headers);
    let (mut vaddr, mut off) = if headerless {
        (base, bald_arithmetic::align_up_pow2(headers_size, page))
    } else {
        (
            base.checked_add(headers_size)
                .ok_or_else(|| anyhow::anyhow!("image base plus ELF headers overflows the address space"))?,
            headers_size,
        )
    };
    let ld_relro = headerless
        && relro
        && outsecs.iter().any(|section| {
            section.flags & bald_elf_types::SHF_ALLOC != 0
                && section.size != 0
                && (in_ld_relro(section, now)
                    || matches!(&section.name[..], b".eh_frame" | b".gcc_except_table" | b".exception_ranges"))
        });
    let separate = match (headerless, control.separate_code) {
        (_, None)
            if !lld && !execute_only && matches!(arch, bald_elf_types::Arch::X86_64 | bald_elf_types::Arch::X86) =>
        {
            SeparateCode::Code
        }
        (true, None) if matches!(arch, bald_elf_types::Arch::X86_64 | bald_elf_types::Arch::X86) => SeparateCode::Code,
        (true, None) => SeparateCode::Off,
        _ => control.builtin_separate_code(arch, execute_only),
    };
    let (mut relro_start, mut relro_end) = (None, 0);
    bald_layout_builtin_segments::layout_reusing(
        BuiltinLayout {
            outsecs,
            order,
            segments: &mut segments,
            section_start,
            control,
            arch,
            magic,
            now,
            got_plt_header: arch.got_plt_reserved() * arch.word_size(),
            script_addresses: None,
            scriptless: true,
            base: &mut base,
            page,
            bss_word: if control.ld_lld {
                0
            } else if arch.is_32bit() {
                4
            } else {
                8
            },
            relro_enabled,
            headerless,
            separate,
            headers_apart: apart,
            ld_relro,
            gnu_insert,
            vaddr: &mut vaddr,
            off: &mut off,
            relro_start: &mut relro_start,
            relro_end: &mut relro_end,
        },
        None,
    )?;
    Ok(AddressSnapshot {
        headers_size,
        relro: relro_start.filter(|&start| start < relro_end).map(|start| (start, relro_end)),
    })
}

#[cfg(test)]
mod cache_version_tests {
    use super::{BuiltinLayout, proof};
    use bald_args_elf::Magic;
    use bald_layout_control::{LayoutControl, SeparateCode};
    #[test]
    fn old_full_plan_keys_cannot_bypass_corrected_nobits_steps() {
        let input = BuiltinLayout {
            outsecs: &mut [],
            order: &[],
            segments: &mut Vec::new(),
            section_start: &[],
            control: &LayoutControl::default(),
            arch: bald_elf_types::Arch::X86_64,
            magic: Magic::NMagic,
            now: false,
            got_plt_header: 0,
            script_addresses: None,
            scriptless: true,
            base: &mut 0,
            page: 4096,
            bss_word: 8,
            relro_enabled: false,
            headerless: false,
            separate: SeparateCode::Off,
            headers_apart: false,
            ld_relro: false,
            gnu_insert: None,
            vaddr: &mut 0,
            off: &mut 0,
            relro_start: &mut None,
            relro_end: &mut 0,
        };
        assert_ne!(proof(&input, b"elf-builtin-addresses-v7"), proof(&input, b"elf-builtin-addresses-v14"));
    }
}
