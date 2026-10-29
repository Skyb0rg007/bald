//! Loader TLS records use the same context as the ordinary dynamic writer.
use crate::context::{RelocationInfo, RelocationLayout};
use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_arch_dynamic::{r_dtpmod, r_dtpoff, r_tlsdesc, r_tpoff64};
use bald_error::InternalErrorExt as _;
use bald_got_types::GotEntry;
use bald_resolve_types::Resolution;
pub fn write(
    out: &mut [u8],
    resolution: &Resolution,
    layout: RelocationLayout<'_, '_>,
    dynamic: RelocationInfo<'_>,
    offset: &mut usize,
) -> Result<()> {
    let tls_base = layout.tls_base;
    for &(entry, got_offset) in &layout.got.entries {
        let address = layout.got_addr + got_offset;
        match entry {
            GotEntry::TpOff(_) | GotEntry::TpOffAt(..) | GotEntry::NegTpOff(_) => {
                let (target, addend) = if let GotEntry::NegTpOff(target) = entry {
                    (target, 0)
                } else {
                    layout
                        .got
                        .tpoff_entry(entry)
                        .internal_context("internal error: missing GOT TP-relative target")?
                };
                // i386's negated slot adds this offset; other types subtract it.
                let negated = matches!(entry, GotEntry::NegTpOff(_));
                let relocation_type = if negated {
                    u64::from(bald_elf_types::R_386_TLS_TPOFF32)
                } else {
                    r_tpoff64(layout.arch) as u64
                };
                if let Some(symbol) =
                    bald_reloc::got_target_dynsym(target, layout.global_flags, dynamic.dynsym_map)
                {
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
                            r_addend: (bald_reloc::got_target_value(
                                target,
                                resolution,
                                layout.values,
                            )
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
                if let Some(symbol) =
                    bald_reloc::got_target_dynsym(target, layout.global_flags, dynamic.dynsym_map)
                {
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
                if let Some(symbol) =
                    bald_reloc::got_target_dynsym(target, layout.global_flags, dynamic.dynsym_map)
                {
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address,
                            r_info: ((symbol.get() as u64) << 32) | dtpmod,
                            r_addend: 0,
                        },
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
                } else if dynamic.loader {
                    // Only the module ID needs the loader; its offset is fixed.
                    layout.put(
                        out,
                        offset,
                        Rela {
                            r_offset: address,
                            r_info: dtpmod,
                            r_addend: 0,
                        },
                    )?;
                }
            }
            GotEntry::TlsLdIndex if !dynamic.loader => {}
            GotEntry::TlsLdIndex => layout.put(
                out,
                offset,
                Rela {
                    r_offset: address,
                    r_info: r_dtpmod(layout.arch) as u64,
                    r_addend: 0,
                },
            )?,
            GotEntry::TlsDesc(target) | GotEntry::AuthTlsDesc(target) => {
                let (symbol, addend) = match bald_reloc::got_target_dynsym(
                    target,
                    layout.global_flags,
                    dynamic.dynsym_map,
                ) {
                    Some(symbol) => ((symbol.get() as u64) << 32, 0),
                    None => (
                        0,
                        bald_reloc::got_target_value(target, resolution, layout.values)
                            .wrapping_sub(tls_base) as i64,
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
