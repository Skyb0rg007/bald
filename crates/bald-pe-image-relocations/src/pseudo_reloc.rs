mod record;
use anyhow::{Context, Result, bail, ensure};
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_REL_AMD64_ADDR32, IMAGE_REL_AMD64_ADDR64, IMAGE_REL_AMD64_REL32, IMAGE_REL_AMD64_REL32_5,
    IMAGE_REL_ARM64_ADDR32, IMAGE_REL_ARM64_ADDR64, IMAGE_REL_ARM64_REL32, IMAGE_SCN_MEM_DISCARDABLE,
    IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL,
};
use bald_pe_image_layout::symbols::{ImportAddresses, Symbols};
use bald_pe_write_plan::PeOptions;
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;
use rustc_hash::{FxHashMap, FxHashSet};
struct Entry<'a> {
    input: (usize, usize, usize),
    import: &'a [u8],
    offset: u64,
    bits: u32,
}
pub struct Table<'a> {
    entries: Vec<Entry<'a>>,
    runtime_relocator_known: bool,
    relocator_reference: Option<(OutputSectionId, u64)>,
    loader: Option<Box<bald_pe_auto_import_loader::Plan<'a>>>,
    record: Option<Box<record::Recorder<'a>>>,
}
pub fn reserve<'a>(
    objects: &[CoffObject<'_>],
    prepared: &mut Prepared<'_>,
    opts: &'a PeOptions,
    record_candidate: bool,
) -> Result<Table<'a>> {
    let mut table = Table {
        entries: Vec::new(),
        runtime_relocator_known: opts.runtime_relocator_known,
        relocator_reference: None,
        loader: None,
        record: (opts.auto_import && record_candidate).then(Default::default),
    };
    if (!opts.gnu_ld && (!opts.stdcall.msvc || opts.stdcall.mingw))
        || opts.gnu_ld && opts.script_sections.as_ref().is_none_or(|script| !script.inserts.is_empty())
    {
        let (out, offset) = bald_pe_write_prepare::reserve_rdata(prepared, 0)?;
        prepared.runtime_pseudo_reloc = Some((out, offset, 0));
    }
    if !opts.auto_import {
        return Ok(table);
    }
    let placements = &prepared.placements;
    let defined: FxHashSet<_> = objects
        .iter()
        .enumerate()
        .flat_map(|(oi, object)| {
            object.symbols.iter().filter_map(move |symbol| {
                (symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                    && (symbol.section_number == IMAGE_SYM_ABSOLUTE
                        || (symbol.section_number == 0 && symbol.value != 0)
                        || (symbol.section_number > 0 && !placements[oi][symbol.section_number as usize - 1].dropped)))
                    .then_some(object.symbol_name(symbol))
            })
        })
        .collect();
    let mut imported: FxHashMap<&[u8], &[u8]> = opts
        .auto_import_symbols
        .iter()
        .filter(|name| !defined.contains(name.as_slice()))
        .map(|name| (name.as_slice(), name.as_slice()))
        .collect();
    loop {
        let before = imported.len();
        for &(from, to) in prepared.weak_aliases.iter().chain(&prepared.directive_aliases) {
            if defined.contains(from) || imported.contains_key(from) {
                continue;
            }
            let to = prepared.coff_weak_by_source.get(from).copied().unwrap_or(to);
            if let Some(&target) = imported.get(to) {
                imported.insert(from, target);
            }
        }
        if imported.len() == before {
            break;
        }
    }
    if let Some(recorder) = &mut table.record {
        recorder.aliases(&imported);
    }
    for (oi, object) in objects.iter().enumerate() {
        let keys = std::cell::OnceCell::new();
        for (si, section) in object.sections.iter().enumerate() {
            let placement = prepared.placements[oi][si];
            if placement.dropped
                || placement.folded
                || section.characteristics & IMAGE_SCN_MEM_DISCARDABLE != 0
                || !prepared.outsecs[placement.out.index()].has_raw
            {
                continue;
            }
            for (ri, reloc) in object.relocs(si).enumerate() {
                let symbol = object
                    .symbols
                    .get(reloc.symbol.index())
                    .context("auto-import relocation symbol is out of range")?;
                if symbol.section_number != 0 || symbol.value != 0 {
                    continue;
                }
                let Some(&import) = imported.get(object.symbol_name(symbol)) else {
                    continue;
                };
                let display = bstr::BStr::new(import);
                let i386 = matches!(
                    reloc.rtype,
                    bald_coff_types::IMAGE_REL_I386_DIR32 | bald_coff_types::IMAGE_REL_I386_REL32
                );
                let bits = match (prepared.arm64, reloc.rtype) {
                    (_, 0) => continue,
                    _ if prepared.i386 && i386 => 32,
                    _ if prepared.i386 => bail!(
                        "{}: auto-import of `{display}` uses unsupported i386 relocation type {:#x}",
                        object.name,
                        reloc.rtype
                    ),
                    (false, IMAGE_REL_AMD64_ADDR64) | (true, IMAGE_REL_ARM64_ADDR64) => 64,
                    (false, IMAGE_REL_AMD64_ADDR32 | IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5)
                    | (true, IMAGE_REL_ARM64_ADDR32 | IMAGE_REL_ARM64_REL32) => 32,
                    _ => bail!(
                        "{}: auto-import of `{display}` uses unsupported runtime pseudo-relocation type {:#x}; use __declspec(dllimport) or a compiler-generated reference pointer",
                        object.name,
                        reloc.rtype
                    ),
                };
                if !opts.gnu_symbols && !prepared.i386 && bits < 64 {
                    prepared.warnings.push(format!("runtime pseudo relocation in {} against symbol {display} is too narrow (only {bits} bits wide); this can fail at runtime depending on memory layout", object.name).into());
                }
                ensure!(
                    (reloc.virtual_address as usize)
                        .checked_add(bits as usize / 8)
                        .is_some_and(|end| end <= object.section_data(section).len()),
                    "auto-import relocation field extends past its input section"
                );
                if !opts.runtime_pseudo_reloc {
                    let off = reloc.virtual_address as usize;
                    ensure!(
                        opts.gnu_symbols
                            && !prepared.arm64
                            && (prepared.i386 && reloc.rtype == bald_coff_types::IMAGE_REL_I386_DIR32
                                || !prepared.i386 && reloc.rtype == IMAGE_REL_AMD64_ADDR64)
                            && object.section_data(section)[off..off + if prepared.i386 { 4 } else { 8 }]
                                .iter()
                                .all(|&byte| byte == 0),
                        "auto-import of `{display}` requires runtime pseudo-relocations; remove --disable-runtime-pseudo-reloc"
                    );
                    table.loader.get_or_insert_with(Default::default).push(
                        import,
                        placement.out,
                        placement.off + off as u64,
                    );
                    continue;
                }
                if let Some(recorder) = &mut table.record {
                    let keys =
                        keys.get_or_init(|| bald_pe_incr_model::keys::section_keys(object, &prepared.comdats[oi]));
                    recorder.capture(record::Source {
                        owner: u32::try_from(oi)?,
                        source: bald_pe_incr_ordered_state::symbol_key(object.symbol_name(symbol)),
                        section: bald_pe_incr_ordered_state::symbol_key(&keys[si]),
                        offset: reloc.virtual_address,
                        bits,
                        ordinal: u32::try_from(si)?,
                        import,
                    });
                }
                table.entries.push(Entry {
                    input: (oi, si, ri),
                    import,
                    offset: u64::from(reloc.virtual_address),
                    bits,
                });
            }
        }
    }
    if let Some(loader) = &mut table.loader {
        loader.reserve(prepared)?;
        return Ok(table);
    }
    if table.entries.is_empty() && !opts.gnu_ld && !opts.incremental {
        return Ok(table);
    }
    if opts.gnu_ld && !table.entries.is_empty() {
        table.relocator_reference =
            Some(bald_pe_write_prepare::reserve_rdata(prepared, if prepared.i386 { 4 } else { 8 })?);
    }
    let size = u64::try_from(table.entries.len())?
        .checked_add(1)
        .and_then(|count| count.checked_mul(12))
        .context("runtime pseudo-relocation table is too large")?;
    let (out, offset) = bald_pe_write_prepare::reserve_rdata(prepared, size)?;
    prepared.runtime_pseudo_reloc = Some((out, offset, size));
    Ok(table)
}
impl Table<'_> {
    /// Only the reserved runtime table can authorize a narrow address's wrap.
    /// Its input ordinals are sorted by the original object/section/relocation
    /// walk, even when a COFF relocation table is not sorted by address.
    pub(super) fn apply_narrow_address(
        &self,
        file: &mut [u8],
        input: bald_pe_write_reloc::RelocInput,
        site: (usize, usize, usize),
        base_relocations: &mut Vec<(u64, u16)>,
    ) -> Result<bool> {
        if input.target_absolute
            || !matches!(
                (input.machine, input.rtype),
                (bald_coff_types::IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32)
                    | (bald_coff_types::IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32)
            )
            || self.entries.binary_search_by_key(&site, |entry| entry.input).is_err()
        {
            return Ok(false);
        }
        let end = input.field.checked_add(4).context("pseudo-relocation field range overflows")?;
        let field = file.get_mut(input.field..end).context("pseudo-relocation field extends past image")?;
        let addend = u32::from_le_bytes((&*field).try_into().unwrap());
        let value = addend.wrapping_add(input.target_rva as u32).wrapping_add(input.image_base as u32);
        field.copy_from_slice(&value.to_le_bytes());
        base_relocations.push((input.site_rva, bald_pe_write_plan::IMAGE_REL_BASED_HIGHLOW));
        Ok(true)
    }
    pub fn writable_loader_sections(&self, prepared: &mut Prepared<'_>) {
        if let Some(loader) = &self.loader {
            loader.writable_sections(prepared);
        }
    }
    pub fn loader(&self) -> bool {
        self.loader.is_some()
    }
    pub fn import_directories(
        &self,
        file: &mut [u8],
        prepared: &Prepared<'_>,
        symbols: &Symbols<'_>,
        imports: &ImportAddresses,
        original: [u64; 4],
    ) -> Result<[u64; 4]> {
        self.loader.as_ref().map_or(Ok(original), |plan| plan.write(file, prepared, symbols, imports, original))
    }
    pub fn ownership(&self, symbols: &Symbols<'_>, gnu: bool) -> Option<u8> {
        self.record.as_ref().map(|_| record::ownership(symbols, gnu))
    }
    pub fn snapshot(self, prepared: &Prepared<'_>, owned: Option<u8>) -> Result<Option<Vec<u8>>> {
        match self.record {
            Some(recorder) => recorder
                .finish(&self.entries, prepared, owned.context("missing pseudo-relocation ownership")?)
                .map(Some),
            None => Ok(None),
        }
    }
    pub fn write(
        &self,
        file: &mut [u8],
        prepared: &Prepared<'_>,
        symbols: &Symbols<'_>,
        imports: &ImportAddresses,
    ) -> Result<()> {
        let Some((out, offset, size)) = prepared.runtime_pseudo_reloc.filter(|&(_, _, size)| size != 0) else {
            return Ok(());
        };
        let name: &[u8] = if prepared.i386 { b"__pei386_runtime_relocator" } else { b"_pei386_runtime_relocator" };
        ensure!(
            self.entries.is_empty() || self.runtime_relocator_known || symbols.definitions.contains_key(name),
            "auto-import requires the MinGW runtime function `{}`",
            bstr::BStr::new(name)
        );
        if let Some((reference, offset)) = self.relocator_reference {
            let relocator = symbols.definitions.get(name).context("missing runtime relocator definition")?;
            let at = usize::try_from(prepared.outsecs[reference.index()].file_off + offset)?;
            let width = if prepared.i386 { 4 } else { 8 };
            file.get_mut(at..at + width)
                .context("runtime relocator reference extends past image")?
                .copy_from_slice(&relocator.rva.to_le_bytes()[..width]);
        }
        let start = usize::try_from(prepared.outsecs[out.index()].file_off + offset)?;
        let end =
            start.checked_add(usize::try_from(size)?).context("runtime pseudo-relocation table range overflows")?;
        let bytes = file.get_mut(start..end).context("runtime pseudo-relocation table extends past image")?;
        bytes[..12].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
        for (entry, bytes) in self.entries.iter().zip(bytes[12..].as_chunks_mut::<12>().0) {
            let indirect = [b"__imp_".as_slice(), entry.import].concat();
            let iat = symbols
                .definitions
                .get(indirect.as_slice())
                .map(|d| d.rva)
                .or_else(|| imports.slots.get(entry.import).copied())
                .with_context(|| {
                    let name = bstr::BStr::new(entry.import);
                    format!("auto-import `{name}` has no IAT slot")
                })?;
            let placement = prepared.placements[entry.input.0][entry.input.1];
            let site = prepared.outsecs[placement.out.index()].rva + placement.off + entry.offset;
            for (dst, value) in
                bytes.as_chunks_mut::<4>().0.iter_mut().zip([u32::try_from(iat)?, u32::try_from(site)?, entry.bits])
            {
                *dst = value.to_le_bytes();
            }
        }
        Ok(())
    }
}
