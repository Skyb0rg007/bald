//! Cold authenticated GOT consumers. Ordinary GOT tables have no entries here.
use anyhow::Result;
use bald_aarch64_pauth::{
    R_AARCH64_AUTH_ABS64, R_AARCH64_AUTH_GLOB_DAT, R_AARCH64_AUTH_IRELATIVE,
    R_AARCH64_AUTH_RELATIVE, Schema,
};
use bald_elf_types::{STT_FUNC, STT_GNU_IFUNC};
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileRef, InputSymbolId, SymbolValue};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement};
use bald_layout_types::{DynsymMap, IpltTable};
use bald_resolve_types::{Definition, Resolution};
use std::cell::OnceCell;

#[derive(Clone, Copy)]
struct Binding {
    bound: bool,
    undefined: bool,
    absolute: bool,
    function: bool,
    ifunc: bool,
}
fn binding(
    target: GotTarget,
    resolution: &Resolution<'_>,
    files: &[FileRef<'_>],
    flags: &[u8],
) -> Binding {
    let (bound, undefined, absolute, kind) = match target {
        GotTarget::Local(file, symbol) => {
            let symbol = &files[file.index()].symbols[symbol.index()];
            (false, symbol.is_undef(), symbol.is_abs(), symbol.sym_type())
        }
        GotTarget::Global(global) => {
            let bound = flags[global.index()] & bald_reloc_scan::GF_INTERPOSABLE != 0;
            let (undefined, absolute, kind) = match resolution.globals[global.index()].def {
                Definition::Section(input) => {
                    let symbol = &files[input.file.index()].symbols[input.sym.index()];
                    (symbol.is_undef(), symbol.is_abs(), symbol.sym_type())
                }
                Definition::Dynamic { sym_type, .. } => (false, false, sym_type),
                Definition::Absolute { sym_type, .. } => (false, true, sym_type),
                Definition::WeakUndef | Definition::DeferredUndef => {
                    (true, false, resolution.globals[global.index()].undef_type)
                }
                Definition::LinkerDefined => (
                    false,
                    bald_reloc_scan::absolute_global(flags[global.index()])
                        || resolution.absolute_assigned.binary_search(&global).is_ok(),
                    resolution.script_symbol(global).map_or(0, |s| s.sym_type),
                ),
                Definition::Common { .. } | Definition::DiscardedCommon { .. } => (false, false, 0),
            };
            (bound, undefined, absolute, kind)
        }
    };
    Binding {
        bound,
        undefined,
        absolute,
        function: matches!(kind, STT_FUNC | STT_GNU_IFUNC),
        ifunc: kind == STT_GNU_IFUNC && !bound,
    }
}

/// One dynamic record per defined/bound authenticated address. TLS records
/// are counted with the ordinary TLS contributor traversal.
pub fn count(
    got: &GotTable,
    resolution: &Resolution<'_>,
    files: &[FileRef<'_>],
    flags: &[u8],
) -> u64 {
    got.authenticated()
        .iter()
        .filter(|(entry, _)| {
            let GotEntry::AuthAddr(target) = entry else {
                return false;
            };
            let b = binding(*target, resolution, files, flags);
            b.bound || !b.undefined
        })
        .count() as u64
}

/// Null weak addresses need a zero slot, but no dynamic section or relocation.
/// The empty index keeps ordinary GOT tables on a constant-time path.
pub fn requires_dynamic(
    got: &GotTable,
    resolution: &Resolution<'_>,
    files: &[FileRef<'_>],
    flags: &[u8],
) -> bool {
    got.authenticated().iter().any(|(entry, _)| match entry {
        GotEntry::AuthAddr(target) => {
            let b = binding(*target, resolution, files, flags);
            b.bound || !b.undefined
        }
        GotEntry::AuthTlsDesc(_) => true,
        GotEntry::Addr(_)
        | GotEntry::AddrAt(..)
        | GotEntry::TpOff(_)
        | GotEntry::TpOffAt(..)
        | GotEntry::NegTpOff(_)
        | GotEntry::TlsIndex(_)
        | GotEntry::TlsLdIndex
        | GotEntry::TlsDesc(_)
        | GotEntry::DtpOff(_)
        | GotEntry::DtpOffAt(..) => {
            unreachable!("authenticated GOT index contains an ordinary key")
        }
    })
}

/// Schema is target-endian data even though AArch64 instructions are always LE.
pub fn write_schemas(
    output: &mut [u8],
    got: &GotTable,
    section_offset: usize,
    big: bool,
    resolution: &Resolution<'_>,
    files: &[FileRef<'_>],
    flags: &[u8],
) -> Result<()> {
    for &(entry, offset) in got.authenticated() {
        let (target, tls) = match entry {
            GotEntry::AuthAddr(target) => (target, false),
            GotEntry::AuthTlsDesc(target) => (target, true),
            GotEntry::Addr(_)
            | GotEntry::AddrAt(..)
            | GotEntry::TpOff(_)
            | GotEntry::TpOffAt(..)
            | GotEntry::NegTpOff(_)
            | GotEntry::TlsIndex(_)
            | GotEntry::TlsLdIndex
            | GotEntry::TlsDesc(_)
            | GotEntry::DtpOff(_)
            | GotEntry::DtpOffAt(..) => {
                unreachable!("authenticated GOT index contains an ordinary key")
            }
        };
        let b = binding(target, resolution, files, flags);
        let schema = if !tls && b.undefined && !b.bound {
            0
        } else {
            Schema::from_encoded(if tls || b.function {
                1 << 63
            } else {
                (1 << 63) | (2 << 60)
            })
            .encoded()
        };
        let at = section_offset
            .checked_add(usize::try_from(offset)?)
            .ok_or_else(|| {
                bald_error::implementation::missing("authenticated GOT offset overflows")
            })?;
        let end = at.checked_add(if tls { 16 } else { 8 }).ok_or_else(|| {
            bald_error::implementation::missing("authenticated GOT extent overflows")
        })?;
        if end > output.len() {
            return Err(bald_error::implementation::literal(
                "authenticated GOT exceeds the output image",
            ));
        }
        bald_elf_byteorder::write(output, at, 8, big, schema);
        if tls {
            bald_elf_byteorder::write(output, at + 8, 8, big, (1 << 63) | (2 << 60));
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct DynamicGot<'a, 'link> {
    pub got: &'a GotTable,
    pub files: &'a [FileRef<'link>],
    pub global_flags: &'a [u8],
    pub values: &'a [&'link [SymbolValue]],
    pub iplt: &'a IpltTable,
    pub iplt_resolvers: &'a [u64],
    pub got_addr: u64,
    pub got_sec: Option<OutputSectionId>,
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    pub deletions: &'a Deletions,
}

impl DynamicGot<'_, '_> {
    /// Compressed signing needs an in-image word for its schema and addend.
    /// Query once per cold authenticated phase, never for ordinary GOT entries.
    pub fn file_backed(self) -> bool {
        self.got_sec
            .is_some_and(|section| !self.outsecs[section].is_nobits())
    }
    fn resolver(self, target: GotTarget, resolution: &Resolution<'_>) -> Result<u64> {
        let value = || bald_reloc::got_target_value(target, resolution, self.values);
        let origin = match target {
            GotTarget::Local(file, sym) => Some(InputSymbolId::new(file, sym)),
            GotTarget::Global(global) => match resolution.globals[global.index()].def {
                Definition::Section(origin) => Some(origin),
                Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => None,
            },
        };
        let resolver = if let Some(origin) = origin {
            bald_pauth_data::ifunc_resolver(
                self.files,
                origin,
                self.outsecs,
                self.placements,
                self.deletions,
            )?
        } else {
            self.iplt
                .slots
                .get(&target)
                .and_then(|slot| self.iplt_resolvers.get(slot.index()))
                .copied()
                .unwrap_or_else(value)
        };
        Ok(resolver)
    }
}

/// IFUNC records follow all ordinary symbol relocations so resolvers may use
/// already-relocated data. The two traversals visit only the cold auth index.
pub fn write_dynamic(
    resolution: &Resolution<'_>,
    layout: DynamicGot<'_, '_>,
    dynsym: &DynsymMap,
    ifuncs: bool,
    mut emit: impl FnMut(bald_elf_abi::Rela) -> Result<()>,
) -> Result<()> {
    let canonical = OnceCell::new();
    for &(entry, got_offset) in layout.got.authenticated() {
        let GotEntry::AuthAddr(target) = entry else {
            continue;
        };
        let b = binding(target, resolution, layout.files, layout.global_flags);
        if b.undefined && !b.bound {
            continue;
        }
        let value = || bald_reloc::got_target_value(target, resolution, layout.values);
        let exact = b.ifunc && layout.iplt.slots.contains_key(&target);
        let resolver = if b.ifunc && !exact {
            Some(layout.resolver(target, resolution)?)
        } else {
            None
        };
        let pointer = if exact {
            Some(value())
        } else {
            resolver.and_then(|raw| {
                canonical
                    .get_or_init(|| {
                        bald_pauth_data::CanonicalIfuncs::new(
                            layout.iplt.keys.iter().zip(layout.iplt_resolvers).map(
                                |(&key, &raw)| {
                                    (
                                        raw,
                                        bald_reloc::got_target_value(
                                            key,
                                            resolution,
                                            layout.values,
                                        ),
                                    )
                                },
                            ),
                        )
                    })
                    .pointer(raw)
            })
        };
        if (b.ifunc && pointer.is_none()) != ifuncs {
            continue;
        }
        let (kind, symbol, addend) = if b.bound {
            let GotTarget::Global(global) = target else {
                unreachable!()
            };
            (
                R_AARCH64_AUTH_GLOB_DAT,
                u64::from(dynsym.index(global).get()),
                0,
            )
        } else if let Some(pointer) = pointer {
            (R_AARCH64_AUTH_RELATIVE, 0, pointer as i64)
        } else if b.ifunc {
            (R_AARCH64_AUTH_IRELATIVE, 0, resolver.unwrap() as i64)
        } else if b.absolute {
            (R_AARCH64_AUTH_ABS64, 0, value() as i64)
        } else {
            (R_AARCH64_AUTH_RELATIVE, 0, value() as i64)
        };
        emit(bald_elf_abi::Rela {
            r_offset: layout.got_addr + got_offset,
            r_info: (symbol << 32) | u64::from(kind),
            r_addend: addend,
        })?;
    }
    Ok(())
}
