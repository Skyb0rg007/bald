//! Stable-layout replay proves object symbols, bindings and GC before reuse.
use bald_cache_codec::{Cursor, write_blob as blob, write_usize as put};
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_NODUPLICATES, IMAGE_FILE_MACHINE_AMD64,
    IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386, IMAGE_REL_AMD64_ADDR32NB,
    IMAGE_REL_AMD64_REL32, IMAGE_REL_AMD64_REL32_5, IMAGE_REL_AMD64_SECREL,
    IMAGE_REL_AMD64_SECTION, IMAGE_REL_ARM64_ADDR32, IMAGE_REL_ARM64_ADDR64,
    IMAGE_REL_ARM64_BRANCH26, IMAGE_REL_I386_REL32, IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SYM_CLASS_STATIC, SectionHeader,
};
use bald_pdb_incremental::incremental;
use bald_pe_comdat::Comdat;
use bald_pe_image_layout::symbols::{ImportAddresses, Symbols};
use bald_pe_relocation_routing::relocation_window;
use bald_pe_resolve_target::{RelocTargetContext, resolve_target};
use bald_pe_write_plan::{self as plan, Def, OutSec, Placement};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_reloc::{RelocInput, apply_reloc};
use bald_pe_write_types::OutputSectionId;
use rustc_hash::FxHashSet;
struct Reloc {
    call: bool,
    symbol: usize,
    kind: u16,
    absolute: bool,
    rva: u64,
    offset: Option<u64>,
    number: Option<u16>,
}
struct Section {
    placement: Placement,
    len: usize,
    capacity: usize,
    editable: bool,
    debug: bool,
    fill: u32,
    chunks: Vec<(usize, usize, usize)>,
    relocs: Vec<Reloc>,
    protected: Vec<(usize, usize)>,
    /// What `shape` proves about this section, so a mismatch can name it.
    proof: [u8; 16],
}
pub struct Context {
    sections: Vec<Section>,
    outputs: Vec<OutSec>,
    numbers: Vec<u16>,
    locals: Vec<u64>,
    defs: Vec<Option<(u64, OutputSectionId)>>,
    publics: Vec<usize>,
    /// GNU ld's rule for PDB public functions (`ModuleMetadata::code_publics`).
    code_publics: bool,
    image_base: u64,
    state: Vec<u8>,
    source_path: String,
    proof: [u8; 16],
}
fn hash(bytes: &[u8]) -> u128 {
    twox_hash::XxHash3_128::oneshot_with_seed(0, bytes)
}
fn is(name: &[u8], prefix: &[u8]) -> bool {
    name == prefix
        || name
            .strip_prefix(prefix)
            .is_some_and(|v| v.starts_with(b"$"))
}
fn pc_relative(machine: u16, kind: u16) -> bool {
    match machine {
        IMAGE_FILE_MACHINE_I386 => kind == IMAGE_REL_I386_REL32,
        IMAGE_FILE_MACHINE_AMD64 => {
            matches!(kind, IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5)
                || matches!(
                    kind,
                    IMAGE_REL_AMD64_ADDR32NB | IMAGE_REL_AMD64_SECTION | IMAGE_REL_AMD64_SECREL
                )
        }
        IMAGE_FILE_MACHINE_ARM64 => {
            !matches!(kind, IMAGE_REL_ARM64_ADDR64 | IMAGE_REL_ARM64_ADDR32)
        }
        _ => false,
    }
}
// Only recognized call instructions may introduce references. Their targets
// must already have a retained binding, and each original call edge stays live.
fn call(machine: u16, bytes: &[u8], at: usize, kind: u16) -> bool {
    match machine {
        IMAGE_FILE_MACHINE_I386 if kind == IMAGE_REL_I386_REL32 => {
            at > 0 && matches!(bytes.get(at - 1), Some(0xe8 | 0xe9))
        }
        IMAGE_FILE_MACHINE_AMD64 if kind == IMAGE_REL_AMD64_REL32 => {
            at.checked_sub(1).and_then(|i| bytes.get(i)) == Some(&0xe8)
                || at.checked_sub(2).and_then(|i| bytes.get(i..at)) == Some(&[0xff, 0x15])
        }
        IMAGE_FILE_MACHINE_ARM64 if kind == IMAGE_REL_ARM64_BRANCH26 => bytes
            .get(at..at.saturating_add(4))
            .is_some_and(|b| u32::from_le_bytes(b.try_into().unwrap()) & 0xfc000000 == 0x94000000),
        _ => false,
    }
}
fn binding(c: &Context, symbol: usize, kind: u16) -> Option<&Reloc> {
    c.sections
        .iter()
        .flat_map(|s| &s.relocs)
        .find(|r| r.symbol == symbol && r.kind == kind)
}
pub fn prove_header(out: &mut Vec<u8>, o: &CoffObject<'_>) {
    for n in [
        o.header.machine as usize,
        o.header.number_of_sections as usize,
        o.header.number_of_symbols as usize,
        o.header.size_of_optional_header as usize,
        o.header.characteristics as usize,
    ] {
        put(out, n);
    }
}
/// Appends proved header fields; `size` is raw size or patchable capacity.
pub fn prove_section(out: &mut Vec<u8>, s: &SectionHeader, size: usize) {
    for n in [
        size,
        s.virtual_size as usize,
        s.virtual_address as usize,
        s.characteristics as usize,
        s.number_of_line_numbers as usize,
    ] {
        put(out, n);
    }
}
/// Proves symbols and aux records. `section_aux` receives section indices and aux
/// records, blanking length/checksum fields editable by a patch or C13 range.
pub fn prove_symbols(
    out: &mut Vec<u8>,
    o: &CoffObject<'_>,
    mut section_aux: impl FnMut(usize, &mut [u8]) -> Option<()>,
) -> Option<()> {
    let mut i = 0;
    while i < o.symbols.len() {
        let sym = &o.symbols[i];
        blob(out, o.symbol_name(sym));
        for n in [
            sym.value as usize,
            sym.section_number as u32 as usize,
            sym.sym_type as usize,
            sym.storage_class as usize,
            sym.aux_count as usize,
        ] {
            put(out, n);
        }
        if sym.aux_count != 0 {
            let first = o.first_aux_record(i)?;
            let at = (first.as_ptr() as usize).checked_sub(o.data.as_ptr() as usize)?;
            let mut aux = o
                .data
                .get(at..at.checked_add(first.len() * sym.aux_count as usize)?)?
                .to_vec();
            if sym.storage_class == IMAGE_SYM_CLASS_STATIC
                && sym.value == 0
                && sym.sym_type == 0
                && sym.aux_count == 1
                && sym.section_number > 0
            {
                section_aux(sym.section_number as usize - 1, &mut aux)?;
            }
            blob(out, &aux);
        }
        i += 1 + sym.aux_count as usize;
    }
    Some(())
}
/// Returns header/symbol and section proofs, or why the object cannot patch.
fn shape(o: &CoffObject<'_>, c: &Context) -> Result<([u8; 16], Vec<[u8; 16]>), &'static str> {
    const RANGE: &str = "a relocation or symbol is out of range";
    if o.sections.len() != c.sections.len() {
        return Err("its section count changed");
    }
    if o.symbols.len() != c.locals.len() {
        return Err("its symbol count changed");
    }
    let known: FxHashSet<_> = c
        .sections
        .iter()
        .flat_map(|s| &s.relocs)
        .map(|r| (r.symbol, r.kind))
        .collect();
    let mut head = Vec::from(b"pe-debug-bindings-v2".as_slice());
    prove_header(&mut head, o);
    let mut proofs = Vec::with_capacity(o.sections.len());
    let mut out = Vec::new();
    for (si, s) in o.sections.iter().enumerate() {
        if si > 0 {
            proofs.push(hash(&out).to_le_bytes());
            out.clear();
        }
        let cached = &c.sections[si];
        let bytes = o.section_data(s);
        blob(&mut out, o.section_name_at(si));
        let size = if cached.debug {
            0
        } else if cached.editable {
            let capacity = if is(o.section_name_at(si), b".pdata") {
                bytes.len()
            } else {
                plan::incremental_slot(o, si) as usize
            };
            if bytes.is_empty() {
                return Err("an editable section became empty");
            }
            if capacity != cached.capacity {
                return Err("a section outgrew its slot");
            }
            capacity
        } else {
            blob(&mut out, &hash(bytes).to_le_bytes());
            s.size_of_raw_data as usize
        };
        prove_section(&mut out, s, size);
        if cached.debug {
            continue;
        }
        let mut bindings = Vec::new();
        let mut calls = FxHashSet::default();
        for r in o.relocs(si) {
            if cached.editable && call(o.header.machine, bytes, r.virtual_address as usize, r.rtype)
            {
                if !known.contains(&(r.symbol.index(), r.rtype)) {
                    return Err("it calls a symbol the last link did not bind");
                }
                calls.insert((r.symbol.index(), r.rtype));
                continue;
            }
            bindings.push((r.symbol.index(), r.rtype));
            if !cached.editable || !pc_relative(o.header.machine, r.rtype) {
                put(&mut out, r.virtual_address as usize);
                if cached.editable {
                    let at = r.virtual_address as usize;
                    let (start, end) =
                        relocation_window(o.header.machine, r.rtype, at, bytes.len());
                    blob(&mut out, bytes.get(start..end).ok_or(RANGE)?);
                }
            }
        }
        let mut required: Vec<_> = cached
            .relocs
            .iter()
            .filter(|r| r.call)
            .map(|r| (r.symbol, r.kind))
            .collect();
        required.sort_unstable();
        required.dedup();
        if required.iter().any(|r| !calls.contains(r)) {
            return Err("it no longer makes a call the last link bound");
        }
        put(&mut out, required.len());
        for (sym, kind) in required {
            put(&mut out, sym);
            put(&mut out, kind as usize);
        }
        bindings.sort_unstable();
        put(&mut out, bindings.len());
        for (sym, kind) in bindings {
            put(&mut out, sym);
            put(&mut out, kind as usize);
        }
        for &(a, b) in &cached.protected {
            blob(&mut out, bytes.get(a..b).ok_or(RANGE)?);
        }
    }
    if !o.sections.is_empty() {
        proofs.push(hash(&out).to_le_bytes());
    }
    prove_symbols(&mut head, o, |section, aux| {
        let s = c.sections.get(section)?;
        if s.editable || s.debug {
            aux.get_mut(..4)?
                .copy_from_slice(&(if s.debug { 0 } else { s.capacity as u32 }).to_le_bytes());
            aux.get_mut(8..12)?.fill(0);
            if s.debug || o.sections[section].characteristics & IMAGE_SCN_CNT_CODE != 0 {
                aux.get_mut(4..6)?.fill(0);
            }
        }
        Some(())
    })
    .ok_or(RANGE)?;
    Ok((hash(&head).to_le_bytes(), proofs))
}
fn apply(o: &CoffObject<'_>, si: usize, c: &Context) -> Option<Vec<u8>> {
    let section = &c.sections[si];
    let out = &c.outputs[section.placement.out.index()];
    let mut bytes = o.section_data(o.sections.get(si)?).to_vec();
    let mut bases = Vec::new();
    for r in o.relocs(si) {
        let target = section
            .relocs
            .iter()
            .find(|t| t.symbol == r.symbol.index() && t.kind == r.rtype)
            .or_else(|| {
                call(
                    o.header.machine,
                    o.section_data(&o.sections[si]),
                    r.virtual_address as usize,
                    r.rtype,
                )
                .then(|| binding(c, r.symbol.index(), r.rtype))
                .flatten()
            })?;
        apply_reloc(
            &mut bytes,
            RelocInput {
                machine: o.header.machine,
                field: r.virtual_address as usize,
                rtype: r.rtype,
                target_absolute: target.absolute,
                target_rva: target.rva,
                target_section_offset: target.offset,
                target_section_number: target.number,
                site_rva: out.rva + section.placement.off + u64::from(r.virtual_address),
                image_base: c.image_base,
            },
            &mut bases,
        )
        .ok()?;
    }
    Some(bytes)
}
#[expect(clippy::too_many_arguments)]
pub fn record(
    oi: usize,
    o: &CoffObject<'_>,
    p: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    numbers: &[u16],
    opts: &plan::PeOptions,
    image: &[u8],
    protected: Option<usize>,
    state: &[u8],
) -> Option<Vec<u8>> {
    let has_pdb = p.debug_plan.as_ref().is_some_and(|p| p.has_pdb());
    if has_pdb && state.is_empty() {
        return None;
    }
    let outputs = p
        .outsecs
        .iter()
        .map(|s| OutSec {
            name: s.name.clone(),
            chars: s.chars,
            align: s.align,
            size: s.size,
            rva: s.rva,
            file_off: s.file_off,
            has_raw: s.has_raw,
            initialized_size: s.initialized_size,
        })
        .collect();
    let mut c = Context {
        sections: Vec::new(),
        outputs,
        numbers: numbers.to_vec(),
        locals: symbols.local_rvas[oi].clone(),
        defs: Vec::new(),
        publics: Vec::new(),
        code_publics: opts.gnu_symbols,
        image_base: opts.image_base,
        state: state.to_vec(),
        source_path: opts.pdb_source_path.clone().unwrap_or_default(),
        proof: [0; 16],
    };
    for (i, s) in o.symbols.iter().enumerate() {
        let def = symbols.definitions.get(o.symbol_name(s));
        c.defs.push(def.map(|d| (d.rva, d.out)));
        if def.is_some_and(|d| d.is_source(oi, i)) {
            c.publics.push(i);
        }
    }
    if let Some(indices) = &symbols.public_sources {
        c.publics = indices[oi].clone();
    }
    let targets = RelocTargetContext {
        objects: &[],
        absolutes: &symbols.absolutes,
        unresolved: &symbols.unresolved,
        definitions: &symbols.definitions,
        alternate_names: &p.alternate_by_source,
        coff_weak: &p.coff_weak_by_source,
        local_rvas: &symbols.local_rvas[oi],
        placements: &p.placements[oi],
        import_slot_rvas: &imports.slots,
        thunk_rvas: &imports.thunks,
    };
    if has_pdb {
        bald_pe_debug_relocations::record_missing(o, &targets, &p.outsecs, numbers, &mut c.defs)?;
    }
    for (si, sh) in o.sections.iter().enumerate() {
        let name = o.section_name_at(si);
        let placement = p.placements[oi][si];
        let output = &p.outsecs[placement.out.index()];
        let sensitive = matches!(p.comdats[oi][si],Some(Comdat::Leader{selection,..}) if !matches!(selection, IMAGE_COMDAT_SELECT_ANY | IMAGE_COMDAT_SELECT_NODUPLICATES));
        let editable = !sensitive
            && !placement.dropped
            && !placement.folded
            && sh.size_of_raw_data != 0
            && sh.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
            && [
                b".text".as_slice(),
                b".data",
                b".rdata",
                b".xdata",
                b".pdata",
            ]
            .iter()
            .any(|prefix| is(name, prefix));
        // `.debug$H` holds the compiler's type-record hashes, which no link
        // output reads; it changes whenever `.debug$T` does.
        let debug = has_pdb
            && !sensitive
            && matches!(name, b".debug$S" | b".debug$T" | b".debug$P" | b".debug$H");
        let len = sh.size_of_raw_data as usize;
        let capacity = if editable && !is(name, b".pdata") {
            plan::incremental_slot(o, si) as usize
        } else {
            len
        };
        let mut relocs = Vec::new();
        if editable {
            for r in o.relocs(si) {
                let symbol = o.symbols.get(r.symbol.index())?;
                // Ignored MinGW locals need GNU/LLD-specific field and loader
                // fixups; the ordinary target-only patch format cannot encode
                // that policy. Replan these rare edits instead of recording a
                // COMDAT twin which the full writer deliberately does not use.
                if opts.mingw_driver
                    && opts.machine == IMAGE_FILE_MACHINE_I386
                    && bald_pe_resolve_target::ignored_local(symbol, &p.placements[oi])
                {
                    return None;
                }
                let target = resolve_target(
                    o,
                    symbol,
                    r.symbol,
                    &targets,
                    bald_pe_resolve_target::DiscardedLocal::Winner,
                )
                .ok()?;
                let (offset, number) = if let Some(id) = target.out {
                    (
                        Some(target.rva.checked_sub(p.outsecs[id.index()].rva)?),
                        Some(numbers[id.index()]),
                    )
                } else {
                    (
                        None,
                        matches!(r.rtype, 10 | 13)
                            .then(|| numbers.iter().copied().max().unwrap_or(0).wrapping_add(1)),
                    )
                };
                relocs.push(Reloc {
                    call: sh.characteristics & IMAGE_SCN_CNT_CODE != 0
                        && call(
                            o.header.machine,
                            o.section_data(sh),
                            r.virtual_address as usize,
                            r.rtype,
                        ),
                    symbol: r.symbol.index(),
                    kind: r.rtype,
                    absolute: target.absolute,
                    rva: target.rva,
                    offset,
                    number,
                });
            }
        }
        let at = (output.file_off + placement.off) as usize;
        let mut windows = Vec::new();
        if editable
            && let Some(protected) = protected
            && protected < at + len
            && protected + 4 > at
        {
            windows.push((
                protected.saturating_sub(at),
                (protected + 4).min(at + len) - at,
            ));
        }
        let chunks = if editable {
            vec![(0, at, capacity)]
        } else {
            Vec::new()
        };
        c.sections.push(Section {
            placement,
            len,
            capacity,
            editable,
            debug,
            fill: if output.chars & IMAGE_SCN_CNT_CODE == 0 {
                0
            } else if p.arm64 {
                0xd4200020
            } else {
                0xcccccccc
            },
            chunks,
            relocs,
            protected: windows,
            proof: [0; 16],
        });
    }
    // .pdata is sorted after relocation. Match each original record by its
    // unique begin RVA and complete relocated predecessor; duplicates veto reuse.
    for si in 0..o.sections.len() {
        if !c.sections[si].editable || !is(o.section_name_at(si), b".pdata") {
            continue;
        }
        let raw = apply(o, si, &c)?;
        let width = if p.arm64 { 8 } else { 12 };
        if !raw.len().is_multiple_of(width) {
            return None;
        }
        let out_index = c.sections[si].placement.out.index();
        let out = &c.outputs[out_index];
        let size = p
            .reserves
            .get(out_index)
            .filter(|reserve| reserve.1 != 0)
            .map_or(out.size, |reserve| reserve.0);
        let all = image.get(out.file_off as usize..(out.file_off + size) as usize)?;
        if !all.len().is_multiple_of(width) {
            return None;
        }
        let key = |record: &[u8]| u32::from_le_bytes(record[..4].try_into().unwrap());
        let count = all.len() / width;
        let mut chunks = Vec::new();
        for (i, record) in raw.chunks_exact(width).enumerate() {
            let begin = key(record);
            let mut lo = 0;
            let mut hi = count;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if key(&all[mid * width..][..width]) < begin {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            let index = lo;
            if all.get(index * width..(index + 1) * width) != Some(record)
                || all
                    .get((index + 1) * width..(index + 2) * width)
                    .is_some_and(|r| key(r) == begin)
            {
                return None;
            }
            chunks.push((i * width, out.file_off as usize + index * width, width));
        }
        c.sections[si].chunks = chunks;
    }
    let (proof, sections) = shape(o, &c).ok()?;
    c.proof = proof;
    for (section, proof) in c.sections.iter_mut().zip(sections) {
        section.proof = proof;
    }
    Some(encode(&c))
}
fn encode(c: &Context) -> Vec<u8> {
    let mut out = b"PDBGCTX2".to_vec();
    out.extend_from_slice(&c.proof);
    put(&mut out, c.image_base as usize);
    blob(&mut out, &c.state);
    blob(&mut out, c.source_path.as_bytes());
    put(&mut out, c.outputs.len());
    for (s, &n) in c.outputs.iter().zip(&c.numbers) {
        blob(&mut out, &s.name);
        for v in [
            s.chars as usize,
            s.align as usize,
            s.size as usize,
            s.rva as usize,
            s.file_off as usize,
            usize::from(s.has_raw),
            s.initialized_size.map_or(usize::MAX, |size| size as usize),
            n as usize,
        ] {
            put(&mut out, v);
        }
    }
    put(&mut out, c.locals.len());
    for (&local, def) in c.locals.iter().zip(&c.defs) {
        put(&mut out, local as usize);
        put(&mut out, def.map_or(usize::MAX, |d| d.0 as usize));
        put(&mut out, def.map_or(usize::MAX, |d| d.1.index()));
    }
    put(&mut out, c.publics.len());
    for &i in &c.publics {
        put(&mut out, i);
    }
    put(&mut out, usize::from(c.code_publics));
    put(&mut out, c.sections.len());
    for s in &c.sections {
        for n in [
            s.placement.out.index(),
            s.placement.off as usize,
            usize::from(s.placement.dropped),
            usize::from(s.placement.folded) | usize::from(s.placement.local_only) << 1,
            s.len,
            s.capacity,
            usize::from(s.editable),
            usize::from(s.debug),
            s.fill as usize,
            s.chunks.len(),
        ] {
            put(&mut out, n);
        }
        for &(a, b, n) in &s.chunks {
            put(&mut out, a);
            put(&mut out, b);
            put(&mut out, n);
        }
        put(&mut out, s.relocs.len());
        for r in &s.relocs {
            for n in [
                r.symbol,
                usize::from(r.call),
                r.kind as usize,
                usize::from(r.absolute),
                r.rva as usize,
                r.offset.map_or(usize::MAX, |n| n as usize),
                r.number.map_or(usize::MAX, usize::from),
            ] {
                put(&mut out, n);
            }
        }
        put(&mut out, s.protected.len());
        for &(a, b) in &s.protected {
            put(&mut out, a);
            put(&mut out, b);
        }
        out.extend_from_slice(&s.proof);
    }
    out
}
fn decode(bytes: &[u8]) -> Option<Context> {
    let mut c = Cursor::new(bytes);
    if &c.array::<8>()? != b"PDBGCTX2" {
        return None;
    }
    let proof = c.array::<16>()?;
    let image_base = c.num()? as u64;
    let state = c.blob()?.to_vec();
    let source_path = c.string()?;
    let n = c.count(64)?;
    let mut outputs = Vec::with_capacity(n);
    let mut numbers = Vec::with_capacity(n);
    for _ in 0..n {
        let name = c.blob()?.to_vec();
        let chars = u32::try_from(c.num()?).ok()?;
        let align = c.num()? as u64;
        let size = c.num()? as u64;
        let rva = c.num()? as u64;
        let file_off = c.num()? as u64;
        let has_raw = c.flag()?;
        let initialized_size = match c.num()? {
            usize::MAX => None,
            n => Some(n as u64),
        };
        numbers.push(u16::try_from(c.num()?).ok()?);
        outputs.push(OutSec {
            name,
            chars,
            align,
            size,
            rva,
            file_off,
            has_raw,
            initialized_size,
        });
    }
    let n = c.count(24)?;
    let mut locals = Vec::with_capacity(n);
    let mut defs = Vec::with_capacity(n);
    for _ in 0..n {
        locals.push(c.num()? as u64);
        let rva = c.num()?;
        let out = c.num()?;
        defs.push(if rva == usize::MAX && out == usize::MAX {
            None
        } else {
            if out >= outputs.len()
                && ![
                    bald_pe_debug_relocations::HEADER_OUT as usize,
                    bald_pe_debug_relocations::ABSOLUTE_OUT as usize,
                ]
                .contains(&out)
            {
                return None;
            }
            Some((
                rva as u64,
                OutputSectionId::from_u32(u32::try_from(out).ok()?),
            ))
        });
    }
    let publics = c.list(8, |c| {
        let i = c.num()?;
        (i < locals.len()).then_some(i)
    })?;
    let code_publics = c.flag()?;
    let sections = c.list(96, |c| {
        let out = c.num()?;
        if out >= outputs.len() {
            return None;
        }
        let off = c.num()? as u64;
        let dropped = c.flag()?;
        let flags = c.num()?;
        if flags > 3 {
            return None;
        }
        let placement = Placement {
            out: OutputSectionId::from_u32(u32::try_from(out).ok()?),
            off,
            dropped,
            collected: false,
            folded: flags & 1 != 0,
            local_only: flags & 2 != 0, script_sequence: 0,
        };
        let len = c.num()?;
        let capacity = c.num()?;
        if len > capacity {
            return None;
        }
        let editable = c.flag()?;
        let debug = c.flag()?;
        let fill = u32::try_from(c.num()?).ok()?;
        if !matches!(fill, 0 | 0xcccccccc | 0xd4200020) {
            return None;
        }
        let chunks = c.list(24, |c| Some((c.num()?, c.num()?, c.num()?)))?;
        let relocs = c.list(56, |c| {
            let symbol = c.num()?;
            if symbol >= locals.len() {
                return None;
            }
            let call = c.flag()?;
            let kind = u16::try_from(c.num()?).ok()?;
            let absolute = c.flag()?;
            let rva = c.num()? as u64;
            let offset = c.num()?;
            let number = c.num()?;
            Some(Reloc {
                call,
                symbol,
                kind,
                absolute,
                rva,
                offset: (offset != usize::MAX).then_some(offset as u64),
                number: if number == usize::MAX {
                    None
                } else {
                    Some(u16::try_from(number).ok()?)
                },
            })
        })?;
        let protected = c.ranges(len)?;
        let proof = c.array::<16>()?;
        Some(Section {
            placement,
            len,
            capacity,
            editable,
            debug,
            fill,
            chunks,
            relocs,
            protected,
            proof,
        })
    })?;
    if !c.is_done() {
        return None;
    }
    Some(Context {
        sections,
        outputs,
        numbers,
        locals,
        defs,
        publics,
        code_publics,
        image_base,
        state,
        source_path,
        proof,
    })
}
pub struct Change {
    pub object: Vec<u8>,
    pub name: String,
    context: Context,
    sizes: Vec<(u16, u32, u32, u32)>,
    data_crcs: Vec<(u16, u32, u32, u32)>,
    module: usize,
}
pub struct Patch {
    pub writes: Vec<(usize, Vec<u8>)>,
    pub encoded: Vec<u8>,
    pub change: Change,
}
/// Plan a patch of one changed object, or say why it must link in full.
pub fn prepare(
    module: usize,
    o: &CoffObject<'_>,
    encoded: &[u8],
    image: &[u8],
) -> Result<Patch, String> {
    const RANGE: &str = "a recorded contribution is out of range";
    let mut context = decode(encoded).ok_or("it has no recorded patch state")?;
    let (head, sections) = shape(o, &context)?;
    if let Some(si) = (0..sections.len()).find(|&si| sections[si] != context.sections[si].proof) {
        let s = &context.sections[si];
        let what = if s.editable {
            "relocation targets or protected bytes"
        } else if s.debug {
            "header"
        } else {
            "bytes or relocations"
        };
        return Err(format!(
            "section {} ({}) changed its {what}",
            si + 1,
            String::from_utf8_lossy(o.section_name_at(si))
        ));
    }
    if head != context.proof {
        return Err("its header or symbols changed".into());
    }
    let mut writes = Vec::new();
    let mut sizes = Vec::new();
    let mut data_crcs = Vec::new();
    for si in 0..o.sections.len() {
        let s = &context.sections[si];
        if !s.editable {
            continue;
        }
        let mut bytes = apply(o, si, &context).ok_or("a relocation has no recorded binding")?;
        let len = bytes.len();
        bytes.resize(s.capacity, 0);
        for (i, byte) in bytes.iter_mut().enumerate().skip(len) {
            *byte = s.fill.to_le_bytes()[((context.outputs[s.placement.out.index()].file_off
                + s.placement.off) as usize
                + i)
                % 4];
        }
        for &(input, output, length) in &s.chunks {
            let before = output
                .checked_add(length)
                .and_then(|end| image.get(output..end))
                .ok_or(RANGE)?;
            let replacement = input
                .checked_add(length)
                .and_then(|end| bytes.get(input..end))
                .ok_or(RANGE)?;
            if is(o.section_name_at(si), b".pdata") && before.get(..4) != replacement.get(..4) {
                return Err("an unwind record's function moved".into());
            }
            if before != replacement {
                writes.push((output, replacement.to_vec()));
            }
        }
        if s.len != len {
            sizes.push((
                context.numbers[s.placement.out.index()],
                u32::try_from(s.placement.off).map_err(|_| RANGE)?,
                u32::try_from(s.len).map_err(|_| RANGE)?,
                u32::try_from(len).map_err(|_| RANGE)?,
            ));
        }
        // Its contribution keeps its bytes' CRC.
        let (number, header) = (context.numbers[s.placement.out.index()], &o.sections[si]);
        if number != 0 {
            data_crcs.push((
                number,
                u32::try_from(s.placement.off).map_err(|_| RANGE)?,
                u32::try_from(len).map_err(|_| RANGE)?,
                bald_pdb_model::data_crc(
                    o.data,
                    header.pointer_to_raw_data,
                    header.size_of_raw_data,
                ),
            ));
        }
        context.sections[si].len = len;
    }
    let old_state = context.state.clone();
    let types = o
        .sections
        .iter()
        .enumerate()
        .find(|(i, _)| bald_coff_types::is_codeview_type_section(o.section_name_at(*i)))
        .map_or(&[][..], |(_, s)| o.section_data(s));
    if !old_state.is_empty() {
        context.state = bald_pdb_incremental_state::state::advance_state(&old_state, types)
            .ok_or("its type records changed beyond the recorded proof")?;
    }
    let encoded = encode(&context);
    context.state = old_state;
    Ok(Patch {
        writes,
        encoded,
        change: Change {
            object: o.data.to_vec(),
            name: o.name.clone(),
            context,
            sizes,
            data_crcs,
            module,
        },
    })
}
impl Change {
    pub fn has_pdb(&self) -> bool {
        !self.context.state.is_empty()
    }
    pub fn module<'a>(&'a self, objects: &'a [CoffObject<'a>]) -> Option<incremental::Change<'a>> {
        let o = &objects[0];
        let c = &self.context;
        let defs: Vec<_> = c
            .defs
            .iter()
            .enumerate()
            .filter_map(|(i, d)| {
                d.filter(|(_, out)| out.index() < c.outputs.len())
                    .map(|(rva, out)| (o.symbol_name(&o.symbols[i]), Def::synthetic(rva, out)))
            })
            .collect();
        let defs = bald_pe_names::names::NameMap::from_groups(&[defs], |_, _| {});
        let mut modules = bald_pe_write_debug::collect_pdb_modules_with_metadata(
            objects,
            &[c.sections.iter().map(|s| s.placement).collect()],
            &defs,
            std::slice::from_ref(&c.locals),
            &c.outputs,
            &c.numbers,
            bald_pe_write_debug::ModuleMetadata {
                record_patches: false,
                relocation_target: &|_, reloc| {
                    c.defs
                        .get(reloc.symbol.index())?
                        .map(|(rva, out)| bald_pe_debug_relocations::retained(rva, out))
                },
                image_base: c.image_base,
                patch_inputs: None,
                comdats: None,
                public_sources: Some(std::slice::from_ref(&c.publics)),
                code_publics: c.code_publics,
            },
        )
        .ok()?;
        let mut input = modules.pop()?;
        let base = (!c.source_path.is_empty()).then_some(c.source_path.as_str());
        bald_pe_write_types::absolute_sources(&mut input, base);
        Some(incremental::Change {
            module: self.module,
            input,
            state: &c.state,
            sizes: self.sizes.clone(),
            data_crcs: self.data_crcs.clone(),
            contributions: None,
            publics: Vec::new(),
            retired: None,
        })
    }
}

pub fn with_state(encoded: &[u8], state: Vec<u8>) -> Option<Vec<u8>> {
    let mut context = decode(encoded)?;
    context.state = state;
    Some(encode(&context))
}

pub fn retire_type_ownership(encoded: &[u8]) -> Option<Vec<u8>> {
    if encoded.is_empty() {
        return Some(Vec::new());
    }
    let mut context = decode(encoded)?;
    if !context.state.is_empty() {
        context.state = bald_pdb_incremental_state::state::retire_ownership(&context.state)?;
    }
    Some(encode(&context))
}

pub fn reindex_types(encoded: &[u8], repair: &incremental::reindex::Reindex) -> Option<Vec<u8>> {
    let mut context = decode(encoded)?;
    if !context.state.is_empty() {
        context.state = incremental::reindex::rewrite_state(&context.state, repair)?;
    }
    Some(encode(&context))
}
