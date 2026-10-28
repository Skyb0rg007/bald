//! Dynamic signing records are separate from unsigned RELATIVE/RELR records.
pub mod unsigned;

use anyhow::Result;
use bald_aarch64_pauth_relocs::{
    R_AARCH64_AUTH_ABS64, R_AARCH64_AUTH_GLOB_DAT, R_AARCH64_AUTH_IRELATIVE,
    R_AARCH64_AUTH_RELATIVE, R_AARCH64_AUTH_TLSDESC,
};
use bald_elf_types::{Arch, STT_GNU_IFUNC, STT_SECTION};
use bald_got_types::auth::AuthSite;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileRef, InputSectionId, InputSymbolId, SymbolId, SymbolValue};
use bald_layout_merge_types::{FragMap, OutputSection};
use bald_layout_placement::{Deletions, MERGE_SEC, Placement, legacy};
use bald_layout_types::{DynInfo, IpltTable};
use bald_resolve_types::{Definition, Resolution};

#[derive(Clone, Copy)]
pub struct Context<'a, 'link> {
    pub arch: Arch,
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub got: &'a GotTable,
    pub global_flags: &'a [u8],
    pub got_addr: u64,
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    pub values: &'a [&'link [SymbolValue]],
    pub deletions: &'a Deletions,
    pub merge: &'a [FragMap<'link>],
    pub dynamic: Option<&'a DynInfo>,
    pub iplt: &'a IpltTable,
    pub resolvers: &'a [u64],
    pub tls_base: u64,
}
impl Context<'_, '_> {
    fn symbolic(&self, target: GotTarget) -> Option<u32> {
        let GotTarget::Global(global) = target else {
            return None;
        };
        let dynamic = self.dynamic?;
        if dynamic.metadata.preemptible.contains(&global)
            || self.global_flags[global.index()] & bald_reloc_scan::GF_INTERPOSABLE != 0
            || matches!(
                self.resolution.globals[global.index()].def,
                Definition::Dynamic { .. }
            )
        {
            dynamic
                .metadata
                .dynsym_map
                .get(global)
                .map(|index| index.get())
        } else {
            None
        }
    }
    fn absolute(&self, target: GotTarget) -> bool {
        match target {
            GotTarget::Local(file, symbol) => {
                symbol.index() == 0 || self.files[file.index()].symbols[symbol.index()].is_abs()
            }
            GotTarget::Global(global) => match self.resolution.globals[global.index()].def {
                Definition::Section(site) => {
                    self.files[site.file.index()].symbols[site.sym.index()].is_abs()
                }
                Definition::Absolute { .. } => true,
                Definition::LinkerDefined => {
                    self.resolution
                        .script_sections
                        .as_ref()
                        .and_then(|sections| sections.get(&global))
                        == Some(&bald_resolve_types::SCRIPT_ABSOLUTE)
                }
                Definition::Common { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => false,
            },
        }
    }
    fn raw_value(&self, target: GotTarget) -> u64 {
        bald_reloc::got_target_value(target, self.resolution, self.values)
    }
    fn value(
        &self,
        target: GotTarget,
        aliases: &std::cell::OnceCell<rustc_hash::FxHashMap<u64, u64>>,
    ) -> u64 {
        self.canonical_ifunc(target, aliases)
            .unwrap_or_else(|| self.raw_value(target))
    }
    fn symbol_type(&self, target: GotTarget) -> u8 {
        match target {
            GotTarget::Local(file, sym) => self.files[file.index()].symbols[sym.index()].sym_type(),
            GotTarget::Global(global) => match self.resolution.globals[global.index()].def {
                Definition::Section(site) => {
                    self.files[site.file.index()].symbols[site.sym.index()].sym_type()
                }
                Definition::Dynamic { sym_type, .. } | Definition::Absolute { sym_type, .. } => {
                    sym_type
                }
                Definition::Common { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::DiscardedCommon { .. } => 0,
                Definition::LinkerDefined => self.resolution.script_symbol(global).map_or(
                    self.resolution.globals[global.index()].undef_type,
                    |symbol| symbol.sym_type,
                ),
            },
        }
    }
    fn canonical_ifunc(
        &self,
        target: GotTarget,
        aliases: &std::cell::OnceCell<rustc_hash::FxHashMap<u64, u64>>,
    ) -> Option<u64> {
        if self.symbol_type(target) != STT_GNU_IFUNC || self.symbolic(target).is_some() {
            return None;
        }
        // Preserve each ordinary target's established canonical pointer.
        if self.iplt.slots.contains_key(&target) {
            return Some(self.raw_value(target));
        }
        // Different symbol names can share a resolver. Build this cold map
        // once per planning call, only if an alias actually needs it.
        let aliases = aliases.get_or_init(|| {
            let mut aliases = rustc_hash::FxHashMap::default();
            for (&other, &resolver) in self.iplt.keys.iter().zip(self.resolvers) {
                let canonical = self.raw_value(other);
                aliases.entry(resolver).or_insert(canonical);
                aliases.entry(canonical).or_insert(canonical);
            }
            aliases
        });
        aliases.get(&self.raw_value(target)).copied()
    }
    fn ifunc(
        &self,
        target: GotTarget,
        aliases: &std::cell::OnceCell<rustc_hash::FxHashMap<u64, u64>>,
    ) -> Option<u64> {
        (self.symbol_type(target) == STT_GNU_IFUNC
            && self.symbolic(target).is_none()
            && self.canonical_ifunc(target, aliases).is_none())
        .then(|| self.raw_value(target))
    }
}

#[derive(Clone, Copy)]
pub struct Record {
    pub source: AuthSite,
    pub place: u64,
    pub kind: u32,
    pub symbol: u32,
    pub addend: i64,
}

pub fn collect(context: Context<'_, '_>) -> Result<Vec<Record>> {
    let Some(auth) = &context.got.auth else {
        return Ok(Vec::new());
    };
    let mut records = Vec::with_capacity(auth.total_count() as usize);
    let aliases = std::cell::OnceCell::new();
    let mut emit = |source, place, kind, symbol, addend| -> Result<()> {
        records.push(Record {
            source,
            place,
            kind,
            symbol,
            addend,
        });
        Ok(())
    };
    for &(file, site) in &auth.absolute {
        let source = AuthSite::Absolute(file, site);
        if auth.unsigned.contains_key(&source) {
            continue;
        }
        let object = context.files[file.index()];
        let input_section = site.section().index();
        let relocation = object
            .relas_for(input_section)?
            .at(site.relocation().index());
        let target_id = InputSymbolId::new(file, SymbolId::from_u32(relocation.sym()));
        let target = bald_reloc::got_target(object, context.resolution, target_id)?;
        let placement = &context.placements[file.index()][input_section];
        let host = &context.outsecs[placement.out_sec.output_index()];
        let input_offset = context.deletions.remap(
            InputSectionId::new(file, site.section()),
            relocation.r_offset,
        );
        let input_offset = legacy::offset(object, input_section, &host.name, input_offset)?;
        let address = host.addr + placement.offset + input_offset;
        if let Some(symbol) = context.symbolic(target) {
            emit(
                source,
                address,
                R_AARCH64_AUTH_ABS64,
                symbol,
                relocation.r_addend,
            )?;
        } else if let Some(resolver) = context.ifunc(target, &aliases) {
            emit(
                source,
                address,
                R_AARCH64_AUTH_IRELATIVE,
                0,
                resolver.wrapping_add_signed(relocation.r_addend) as i64,
            )?;
        } else {
            let symbol = &object.symbols[relocation.sym() as usize];
            let value = if symbol.sym_type() == STT_SECTION
                && let Some(real) = object.sym_real_section(relocation.sym() as usize)
                && context.placements[file.index()][real.index()].out_sec == MERGE_SEC
            {
                let placement = &context.placements[file.index()][real.index()];
                context.merge[placement.merge_map().index()]
                    .map_addr(
                        context.outsecs,
                        symbol.st_value.wrapping_add_signed(relocation.r_addend),
                    )
                    .map_err(anyhow::Error::msg)?
            } else {
                let addend = bald_reloc::relaxed_addend(
                    object,
                    context.deletions,
                    target_id,
                    relocation.r_addend,
                );
                context.value(target, &aliases).wrapping_add_signed(addend)
            };
            let kind = if context.absolute(target) {
                R_AARCH64_AUTH_ABS64
            } else {
                R_AARCH64_AUTH_RELATIVE
            };
            emit(source, address, kind, 0, value as i64)?;
        }
    }
    // GOT order is deterministic, unlike hash-set iteration order.
    for &(entry, slot) in &context.got.entries {
        match entry {
            GotEntry::AuthAddr(target) => {
                let source = AuthSite::Address(target);
                if auth.unsigned.contains_key(&source) {
                    continue;
                }
                let address = context.got_addr + slot;
                if let Some(symbol) = context.symbolic(target) {
                    emit(source, address, R_AARCH64_AUTH_GLOB_DAT, symbol, 0)?;
                } else if let Some(resolver) = context.ifunc(target, &aliases) {
                    emit(
                        source,
                        address,
                        R_AARCH64_AUTH_IRELATIVE,
                        0,
                        resolver as i64,
                    )?;
                } else {
                    emit(
                        source,
                        address,
                        if context.absolute(target) {
                            R_AARCH64_AUTH_ABS64
                        } else {
                            R_AARCH64_AUTH_RELATIVE
                        },
                        0,
                        context.value(target, &aliases) as i64,
                    )?;
                }
            }
            GotEntry::AuthTlsDesc(target) => {
                let symbol = context.symbolic(target);
                let addend = if symbol.is_some() {
                    0
                } else {
                    context
                        .value(target, &aliases)
                        .wrapping_sub(context.tls_base) as i64
                };
                emit(
                    AuthSite::Descriptor(target),
                    context.got_addr + slot,
                    R_AARCH64_AUTH_TLSDESC,
                    symbol.unwrap_or(0),
                    addend,
                )?;
            }
            GotEntry::Addr(_)
            | GotEntry::AddrAt(..)
            | GotEntry::TpOff(_)
            | GotEntry::TpOffAt(..)
            | GotEntry::NegTpOff(_)
            | GotEntry::TlsIndex(_)
            | GotEntry::TlsLdIndex
            | GotEntry::TlsDesc(_)
            | GotEntry::DtpOff(_)
            | GotEntry::DtpOffAt(..) => (),
        }
    }
    Ok(records)
}

impl<'a, 'link> Context<'a, 'link> {
    pub fn from_layout(
        files: &'a [FileRef<'link>],
        resolution: &'a Resolution<'link>,
        layout: &'a bald_layout_types::Layout<'link>,
    ) -> Self {
        Self {
            arch: layout.target.arch,
            files,
            resolution,
            got: &layout.synthetic.got,
            global_flags: &layout.relocations.global_flags,
            got_addr: layout.synthetic.got_addr,
            outsecs: &layout.sections.outsecs,
            placements: &layout.sections.placements,
            values: &layout.symbols.values,
            deletions: &layout.relocations.deletions,
            merge: &layout.sections.merge,
            dynamic: layout.dynamic.info.as_ref(),
            iplt: &layout.synthetic.iplt,
            resolvers: &layout.synthetic.iplt_resolvers,
            tls_base: layout.synthetic.tls.as_ref().map_or(0, |tls| tls.vaddr),
        }
    }
}

/// Select representable, file-backed relative records. Once a source falls
/// out of the compressed table, retain its RELA fallback during settlement.
pub fn packing(
    context: Context<'_, '_>,
    previous: &bald_got_types::auth::AuthPacking,
    fallback: &mut rustc_hash::FxHashSet<AuthSite>,
) -> Result<(bald_got_types::auth::AuthPacking, bool)> {
    let mut next = bald_got_types::auth::AuthPacking::default();
    let mut addresses = Vec::new();
    let got_file_backed = context.outsecs.iter().any(|section| {
        context.got_addr >= section.addr
            && context.got_addr < section.addr + section.size
            && !section.is_nobits()
    });
    for record in collect(context)? {
        let file_backed = match record.source {
            AuthSite::Absolute(file, site) => {
                let placement = &context.placements[file.index()][site.section().index()];
                !context.outsecs[placement.out_sec.output_index()].is_nobits()
            }
            AuthSite::Address(_) | AuthSite::Descriptor(_) => got_file_backed,
        };
        if record.kind == R_AARCH64_AUTH_RELATIVE
            && record.place & 7 == 0
            && i32::try_from(record.addend).is_ok()
            && file_backed
            && !fallback.contains(&record.source)
        {
            next.addends.insert(record.source, record.addend);
            addresses.push(record.place);
        }
    }
    for source in previous.addends.keys() {
        if !next.addends.contains_key(source) {
            fallback.insert(*source);
        }
    }
    next.addends.retain(|source, _| !fallback.contains(source));
    let bytes = bald_elf_relr::encode_relr_words(&mut addresses, 8).len() as u64 * 8;
    next.bytes = previous.bytes.max(bytes);
    let fits = previous.bytes >= bytes
        && previous.addends.len() == next.addends.len()
        && previous
            .addends
            .keys()
            .all(|source| next.addends.contains_key(source));
    Ok((next, fits))
}
