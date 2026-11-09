//! Loader TLS records use the same context as the ordinary dynamic writer.
use crate::context::{RelocationInfo, RelocationLayout};
use anyhow::{Context, Result};
use bald_elf_abi::Rela;
use bald_elf_arch_dynamic::{r_dtpmod, r_dtpoff, r_tlsdesc, r_tpoff64};
use bald_error::InternalErrorExt as _;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_layout_types::DynsymMap;
use bald_resolve_types::Resolution;
pub fn write(
    out: &mut [u8],
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    offset: &mut usize,
) -> Result<()> {
    write_impl::<false>(out, resolution, layout, dynamic, offset)
}
pub fn write_plt(
    out: &mut [u8],
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
) -> Result<()> {
    let Some(section) = dynamic.rela_plt_sec.filter(|&id| !layout.outsecs[id].is_nobits()) else { return Ok(()) };
    let mut offset = (layout.outsecs[section].offset + dynamic.plt_symbol_count as u64 * layout.arch.reloc_entry_size())
        .get() as usize;
    write_impl::<true>(out, resolution, layout, dynamic, &mut offset)
}
fn write_impl<const PLT: bool>(
    out: &mut [u8],
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    offset: &mut usize,
) -> Result<()> {
    if layout.got.only_indexed_addresses() {
        return Ok(());
    }
    if !PLT
        && !layout.arch.is_32bit()
        && layout.got.entries.len() >= 64
        && symbolic_tpoff(
            out,
            layout.got,
            layout.global_flags,
            dynamic.dynsym_map,
            (layout.got_addr, r_tpoff64(layout.arch)),
            offset,
        )?
    {
        return Ok(());
    }
    let tls_base = layout.tls_base;
    for &(entry, got_offset) in &layout.got.entries {
        if PLT && !matches!(entry, GotEntry::TlsDesc(_)) {
            continue;
        }
        let address = layout.got_addr.wrapping_add(got_offset);
        match entry {
            GotEntry::TpOff(_) | GotEntry::TpOffAt(..) | GotEntry::NegTpOff(_) => {
                let (target, addend) = if let GotEntry::NegTpOff(target) = entry {
                    (target, 0)
                } else {
                    layout.got.tpoff_entry(entry).internal_context("internal error: missing GOT TP-relative target")?
                };
                // i386's negated slot adds this offset; other types subtract it.
                let negated = matches!(entry, GotEntry::NegTpOff(_));
                let relocation_type =
                    if negated { u64::from(bald_elf_types::R_386_TLS_TPOFF32) } else { r_tpoff64(layout.arch) as u64 };
                if let Some(symbol) = bald_reloc::got_target_dynsym(target, layout.global_flags, dynamic.dynsym_map) {
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address,
                            r_info: ((symbol.get() as u64) << 32) | relocation_type,
                            r_addend: addend,
                        },
                    )?;
                } else if layout.shared {
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address,
                            r_info: relocation_type,
                            r_addend: (bald_reloc::got_target_value(target, resolution, layout.values)
                                .wrapping_sub(tls_base) as i64)
                                .wrapping_add(addend)
                                .wrapping_mul(if negated { -1 } else { 1 }),
                        },
                    )?;
                }
            }
            GotEntry::DtpOff(_) | GotEntry::DtpOffAt(..) => {
                let (target, addend) = layout
                    .got
                    .dtpoff_entry(entry)
                    .internal_context("internal error: missing GOT DTP-relative target")?;
                if let Some(symbol) = bald_reloc::got_target_dynsym(target, layout.global_flags, dynamic.dynsym_map) {
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address,
                            r_info: ((symbol.get() as u64) << 32) | r_dtpoff(layout.arch) as u64,
                            r_addend: addend,
                        },
                    )?;
                }
            }
            GotEntry::TlsIndex(target) => {
                let dtpmod = r_dtpmod(layout.arch) as u64;
                if let Some(symbol) = bald_reloc::got_target_dynsym(target, layout.global_flags, dynamic.dynsym_map) {
                    layout.put(
                        out,
                        offset,
                        Rela { r_offset: address, r_info: ((symbol.get() as u64) << 32) | dtpmod, r_addend: 0 },
                    )?;
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address + layout.arch.word_size(),
                            r_info: ((symbol.get() as u64) << 32) | r_dtpoff(layout.arch) as u64,
                            r_addend: 0,
                        },
                    )?;
                } else if dynamic.loader
                    && bald_got_types::tls::own_module_dynamic(layout.arch, layout.lld, layout.shared, layout.pie)
                {
                    // Only the module ID needs the loader; its offset is fixed.
                    layout.put(out, offset, Rela { r_offset: address, r_info: dtpmod, r_addend: 0 })?;
                }
            }
            GotEntry::TlsLdIndex
                if !dynamic.loader
                    || !bald_got_types::tls::own_module_dynamic(layout.arch, layout.lld, layout.shared, layout.pie) => {
            }
            GotEntry::TlsLdIndex => layout.put(
                out,
                offset,
                Rela { r_offset: address, r_info: r_dtpmod(layout.arch) as u64, r_addend: 0 },
            )?,
            GotEntry::TlsDesc(target) | GotEntry::AuthTlsDesc(target) => {
                if !PLT && matches!(entry, GotEntry::TlsDesc(_)) && dynamic.tlsdesc.is_some() {
                    continue;
                }
                let (symbol, addend) =
                    match bald_reloc::got_target_dynsym(target, layout.global_flags, dynamic.dynsym_map) {
                        Some(symbol) => ((symbol.get() as u64) << 32, 0),
                        None => (
                            0,
                            bald_reloc::got_target_value(target, resolution, layout.values).wrapping_sub(tls_base)
                                as i64,
                        ),
                    };
                layout.put(
                    out,
                    offset,
                    Rela {
                        r_offset: address,
                        r_info: symbol
                            | if matches!(entry, GotEntry::AuthTlsDesc(_)) {
                                u64::from(bald_aarch64_pauth::R_AARCH64_AUTH_TLSDESC)
                            } else {
                                r_tlsdesc(layout.arch) as u64
                            },
                        r_addend: addend,
                    },
                )?;
            }
            GotEntry::Addr(_) | GotEntry::AddrAt(..) | GotEntry::AuthAddr(_) => {}
        }
    }
    Ok(())
}

/// A homogeneous symbolic IE table has one fixed-width record per slot.
/// Check its entire destination once before writing native records; the final
/// ELF byte-order pass treats these like the generic writer's records.
fn symbolic_tpoff(
    out: &mut [u8],
    got: &GotTable,
    flags: &[u8],
    dynsyms: &DynsymMap,
    (got_addr, relocation_type): (u64, u32),
    offset: &mut usize,
) -> Result<bool> {
    if got.word != 8
        || got
            .thread_offset_span(|target| {
                matches!(target, GotTarget::Global(global)
                    if flags.get(global.index()).is_some_and(|flag| flag & bald_reloc_scan::GF_INTERPOSABLE != 0))
            })
            .is_none()
    {
        return Ok(false);
    }
    let bytes = got.entries.len().checked_mul(24).context("TLS relocation table size overflows usize")?;
    let end = offset.checked_add(bytes).context("TLS relocation table offset overflows usize")?;
    let records = out.get_mut(*offset..end).context("TLS relocation table exceeds output buffer")?;
    for (&(entry, got_offset), record) in got.entries.iter().zip(records.as_chunks_mut::<24>().0) {
        let GotEntry::TpOff(GotTarget::Global(global)) = entry else { unreachable!() };
        record.copy_from_slice(bytemuck::bytes_of(&Rela {
            r_offset: got_addr + got_offset,
            r_info: (u64::from(dynsyms.index(global).get()) << 32) | u64::from(relocation_type),
            r_addend: 0,
        }));
    }
    *offset = end;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::symbolic_tpoff;
    use bald_elf_abi::Rela;
    use bald_got_types::{GotEntry, GotTable, GotTarget};
    use bald_input_types::{DynamicSymbolId, FileId, GlobalId, SectionRelocationId, SymbolId};
    use bald_layout_types::DynsymMap;
    use bald_reloc_scan::GF_INTERPOSABLE;

    fn table() -> (GotTable, DynsymMap) {
        let mut got = GotTable::default();
        got.word = 8;
        let mut map = DynsymMap::default();
        map.make_dense(2);
        for index in 0..2 {
            let global = GlobalId::from_u32(index);
            got.entries.push((GotEntry::TpOff(GotTarget::Global(global)), 24 + u64::from(index) * 8));
            map.insert(global, DynamicSymbolId::from_u32(index + 3));
        }
        (got, map)
    }

    #[test]
    fn symbolic_records_preserve_offsets_ids_addends_and_surrounding_bytes() {
        let (got, map) = table();
        let mut output = [0xa5; 64];
        let mut offset = 8;
        assert!(symbolic_tpoff(&mut output, &got, &[GF_INTERPOSABLE; 2], &map, (0x4000, 0x38), &mut offset).unwrap());
        assert_eq!(offset, 56);
        assert_eq!(&output[..8], &[0xa5; 8]);
        assert_eq!(&output[56..], &[0xa5; 8]);
        for index in 0..2 {
            let record: Rela = bytemuck::pod_read_unaligned(&output[8 + index * 24..32 + index * 24]);
            assert_eq!(
                (record.r_offset, record.r_info, record.r_addend),
                (0x4018 + index as u64 * 8, ((index as u64 + 3) << 32) | 0x38, 0)
            );
        }
    }

    #[test]
    fn mixed_local_unbound_and_addended_slots_keep_the_generic_writer() {
        let (got, map) = table();
        for second in [
            GotEntry::Addr(GotTarget::Global(GlobalId::from_u32(1))),
            GotEntry::TpOff(GotTarget::Local(FileId::from_u32(0), SymbolId::from_u32(1))),
            GotEntry::NegTpOff(GotTarget::Global(GlobalId::from_u32(1))),
            GotEntry::TpOffAt(FileId::from_u32(0), SectionRelocationId::from_usize_unchecked(1, 2)),
        ] {
            let mut mixed = got.clone();
            mixed.entries[1].0 = second;
            let mut output = [0xa5; 64];
            let mut offset = 8;
            assert!(!symbolic_tpoff(&mut output, &mixed, &[GF_INTERPOSABLE; 2], &map, (0, 0x38), &mut offset).unwrap());
            assert_eq!(output, [0xa5; 64]);
            assert_eq!(offset, 8);
        }
        let mut output = [0xa5; 64];
        assert!(!symbolic_tpoff(&mut output, &got, &[0; 2], &map, (0, 0x38), &mut 8).unwrap());
        assert_eq!(output, [0xa5; 64]);
        let mut narrow = got.clone();
        narrow.word = 4;
        assert!(!symbolic_tpoff(&mut output, &narrow, &[GF_INTERPOSABLE; 2], &map, (0, 0x38), &mut 8).unwrap());
        assert_eq!(output, [0xa5; 64]);
    }

    #[test]
    fn malformed_record_ranges_fail_before_writing() {
        let (got, map) = table();
        for start in [0, 8, usize::MAX] {
            let mut output = [0xa5; 47];
            let mut offset = start;
            assert!(symbolic_tpoff(&mut output, &got, &[GF_INTERPOSABLE; 2], &map, (0, 0x38), &mut offset).is_err());
            assert_eq!(output, [0xa5; 47]);
            assert_eq!(offset, start);
        }
    }
}
