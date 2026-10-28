//! Address-dependent AUTH RELR planning and joined output edits.
use anyhow::Result;
use bald_aarch64_auth_relr::{Hints, State, packable};
use bald_aarch64_pauth::{R_AARCH64_AUTH_RELATIVE, SHT_AARCH64_AUTH_RELR};
use bald_aarch64_pauth_got::{DynamicGot, write_dynamic};
use bald_elf_types::SHF_ALLOC;
use bald_input_types::FileRef;
use bald_layout_script_types::OutSecs;
use bald_layout_types::{DynInfo, Layout};
use bald_pauth_data::{Binding, View};
use bald_resolve_types::Resolution;
use bald_script_sections::{Place, Sections};

const NAME: &[u8] = b".relr.auth.dyn";

/// The initial pass keeps every authenticated relocation in RELA. Only the
/// address-settlement loop can know which final addends fit its 32-bit field.
pub fn configure(
    outputs: &mut OutSecs,
    dynamic: &mut DynInfo,
    script: Option<&Sections>,
    enabled: bool,
    hints: Hints,
) -> Result<()> {
    if !enabled
        || script.is_some_and(|script| script.claim_linker_made(NAME) == Some(Place::Discard))
    {
        return Ok(());
    }
    let mut state = State {
        packed: hints.packed,
        fallback: hints.fallback,
        ..State::default()
    };
    if hints.packed != 0 {
        let rela = dynamic.layout.rela_dyn_sec.ok_or_else(|| {
            bald_error::implementation::missing("AUTH RELR has no RELA source table")
        })?;
        let removed = hints
            .packed
            .checked_mul(24)
            .ok_or_else(|| bald_error::implementation::missing("AUTH RELR count overflows"))?;
        if removed > outputs.secs[rela].size {
            return Err(bald_error::implementation::literal(
                "AUTH RELR exceeds the RELA source table",
            ));
        }
        outputs.secs[rela].size -= removed;
        if outputs.secs[rela].size == 0 {
            dynamic.layout.rela_dyn_sec = None;
        }
        if dynamic.layout.android_reloc_count != 0 {
            dynamic.layout.android_reloc_count = dynamic
                .layout
                .android_reloc_count
                .checked_sub(hints.packed)
                .ok_or_else(|| {
                    bald_error::implementation::missing("AUTH RELR exceeds packed relocation count")
                })?;
        }
    }
    if hints.bytes != 0 {
        let section = outputs.get_sec(NAME, SHF_ALLOC, SHT_AARCH64_AUTH_RELR);
        outputs.secs[section].sh_type = SHT_AARCH64_AUTH_RELR;
        outputs.secs[section].size = hints.bytes;
        outputs.secs[section].set_generated_alignment(8);
        state.section = Some(section);
        dynamic.layout.dyn_count += 3;
        outputs.secs[dynamic.layout.dynamic_sec].size += 3 * 16;
    }
    dynamic.layout.auth_relr = Some(Box::new(state));
    Ok(())
}

pub struct Plan {
    pub words: Vec<u64>,
    pub packed: u64,
}

fn data_view<'a, 'link>(
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    layout: &'a Layout<'link>,
) -> Option<View<'a, 'link>> {
    let dynamic = layout.dynamic.info.as_ref()?;
    Some(View {
        ifuncs: (&layout.synthetic.iplt, &layout.synthetic.iplt_resolvers),
        binding: Binding {
            files,
            resolution,
            global_flags: &layout.relocations.global_flags,
            preemptible: &dynamic.metadata.preemptible,
        },
        outsecs: &layout.sections.outsecs,
        placements: &layout.sections.placements,
        values: &layout.symbols.values,
        merge: &layout.sections.merge,
        deletions: &layout.relocations.deletions,
    })
}

fn got_view<'a, 'link>(
    files: &'a [FileRef<'link>],
    layout: &'a Layout<'link>,
) -> DynamicGot<'a, 'link> {
    DynamicGot {
        outsecs: &layout.sections.outsecs,
        placements: &layout.sections.placements,
        deletions: &layout.relocations.deletions,
        got: &layout.synthetic.got,
        got_sec: layout.synthetic.got_sec,
        files,
        global_flags: &layout.relocations.global_flags,
        values: &layout.symbols.values,
        iplt: &layout.synthetic.iplt,
        iplt_resolvers: &layout.synthetic.iplt_resolvers,
        got_addr: layout
            .synthetic
            .got_sec
            .map_or(0, |id| layout.sections.outsecs[id].addr),
    }
}

/// Walk only the cold authenticated indices; ordinary relocation sites never
/// enter this pass. The count includes duplicate records, the encoding does not.
pub fn plan<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: &Layout<'link>,
) -> Result<Option<Plan>> {
    let Some(dynamic) = layout
        .dynamic
        .info
        .as_ref()
        .filter(|d| d.layout.auth_relr.is_some())
    else {
        return Ok(None);
    };
    if dynamic.layout.auth_relr.as_ref().unwrap().fallback {
        return Ok(Some(Plan {
            words: Vec::new(),
            packed: 0,
        }));
    }
    let mut addresses = Vec::new();
    if let Some(sites) = &layout.relocations.auth_data_sites {
        data_view(files, resolution, layout)
            .unwrap()
            .visit(sites, |record| {
                if record.packable() {
                    addresses.push(record.address);
                }
                Ok(())
            })?;
    }
    let got = got_view(files, layout);
    let got_backed = got.file_backed();
    write_dynamic(
        resolution,
        got,
        &dynamic.metadata.dynsym_map,
        false,
        |record| {
            if got_backed
                && record.rtype() == R_AARCH64_AUTH_RELATIVE
                && packable(record.r_offset, record.r_addend as u64)
            {
                addresses.push(record.r_offset);
            }
            Ok(())
        },
    )?;
    let packed = addresses.len() as u64;
    Ok(Some(Plan {
        words: bald_elf_relr::encode_auth_relr(&mut addresses),
        packed,
    }))
}

fn write_word(output: &mut [u8], at: u64, value: u64, big: bool) -> Result<()> {
    let at = usize::try_from(at)?;
    let end = at
        .checked_add(8)
        .ok_or_else(|| bald_error::implementation::missing("AUTH output word overflows"))?;
    let bytes = output
        .get_mut(at..end)
        .ok_or_else(|| bald_error::implementation::missing("AUTH output word exceeds the image"))?;
    bytes.copy_from_slice(&if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    });
    Ok(())
}

/// Run after both content and synthetic writes join, before build-id hashing.
/// This avoids racing the copy of data places with dynamic-table emission.
pub fn patch_and_write<'link>(
    output: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: &Layout<'link>,
) -> Result<()> {
    let Some(dynamic) = layout.dynamic.info.as_ref() else {
        return Ok(());
    };
    let Some(state) = dynamic.layout.auth_relr.as_ref() else {
        return Ok(());
    };
    let Some(section) = state.section else {
        return Ok(());
    };
    let big = layout.target.arch.big_endian();
    let section = &layout.sections.outsecs[section];
    let words = state
        .words
        .as_ref()
        .ok_or_else(|| bald_error::implementation::missing("AUTH RELR was not settled"))?;
    if words.len() as u64 * 8 > section.size {
        return Err(bald_error::implementation::literal(
            "AUTH RELR exceeds its section",
        ));
    }
    for index in 0..section.size / 8 {
        write_word(
            output,
            section.offset.get() + index * 8,
            words.get(index as usize).copied().unwrap_or(1),
            big,
        )?;
    }
    if state.fallback {
        return Ok(());
    }
    let mut patched = 0u64;
    if let Some(sites) = &layout.relocations.auth_data_sites {
        data_view(files, resolution, layout)
            .unwrap()
            .visit(sites, |record| {
                if record.packable() {
                    write_word(
                        output,
                        record.file_offset,
                        (record.encoded & 0xffff_ffff_0000_0000) | u64::from(record.addend as u32),
                        big,
                    )?;
                    patched += 1;
                }
                Ok(())
            })?;
    }
    let got = got_view(files, layout);
    let got_backed = got.file_backed();
    write_dynamic(
        resolution,
        got,
        &dynamic.metadata.dynsym_map,
        false,
        |record| {
            if got_backed
                && record.rtype() == R_AARCH64_AUTH_RELATIVE
                && packable(record.r_offset, record.r_addend as u64)
            {
                let got_section = &layout.sections.outsecs[layout
                    .synthetic
                    .got_sec
                    .ok_or_else(|| bald_error::implementation::missing("AUTH GOT absent"))?];
                let at = got_section.offset.get() + (record.r_offset - got.got_addr);
                let bytes: [u8; 8] = output
                    .get(at as usize..at as usize + 8)
                    .ok_or_else(|| {
                        bald_error::implementation::missing("AUTH GOT exceeds the image")
                    })?
                    .try_into()?;
                let encoded = if big {
                    u64::from_be_bytes(bytes)
                } else {
                    u64::from_le_bytes(bytes)
                };
                write_word(
                    output,
                    at,
                    (encoded & 0xffff_ffff_0000_0000) | u64::from(record.r_addend as u32),
                    big,
                )?;
                patched += 1;
            }
            Ok(())
        },
    )?;
    if patched != state.packed {
        return Err(bald_error::implementation::literal(
            "AUTH RELR partition changed after layout",
        ));
    }
    Ok(())
}
