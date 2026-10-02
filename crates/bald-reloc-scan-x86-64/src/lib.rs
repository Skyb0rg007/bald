//! x86-64 relocation demand scanning.

use anyhow::{Result, bail};
use bald_elf::{
    R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_32S, R_X86_64_64,
    R_X86_64_CODE_4_GOTPC32_TLSDESC, R_X86_64_CODE_4_GOTPCRELX, R_X86_64_CODE_4_GOTTPOFF,
    R_X86_64_CODE_5_GOTPC32_TLSDESC, R_X86_64_CODE_5_GOTPCRELX, R_X86_64_CODE_5_GOTTPOFF,
    R_X86_64_CODE_6_GOTPC32_TLSDESC, R_X86_64_CODE_6_GOTPCRELX, R_X86_64_CODE_6_GOTTPOFF,
    R_X86_64_DTPOFF32, R_X86_64_DTPOFF64, R_X86_64_GOT64, R_X86_64_GOTOFF64, R_X86_64_GOTPC32,
    R_X86_64_GOTPC32_TLSDESC, R_X86_64_GOTPC64, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX,
    R_X86_64_GOTTPOFF, R_X86_64_NONE, R_X86_64_PC8, R_X86_64_PC16, R_X86_64_PC32, R_X86_64_PC64,
    R_X86_64_PLT32, R_X86_64_PLTOFF64, R_X86_64_REX_GOTPCRELX, R_X86_64_TLSDESC_CALL,
    R_X86_64_TLSGD, R_X86_64_TLSLD, R_X86_64_TPOFF32, R_X86_64_TPOFF64, SHF_ALLOC, SHF_EXECINSTR,
    STT_GNU_IFUNC,
};
use bald_elf_abi::Rela;
use bald_elf_x86_64::rtype_name;
use bald_input_types::{
    FileId, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId,
};
use bald_layout_placement::DROPPED;
use bald_layout_placement::EH_FRAME_SEC;
use bald_layout_placement::MERGE_SEC;
use bald_layout_placement::Placement;
use bald_layout_types::GotEntry;
use bald_layout_types::GotTarget;
use bald_layout_types::ImportKind;
use bald_reloc_scan::{
    GF_BASE_REL, GF_DYNAMIC, GF_IFUNC, GF_INTERPOSABLE, GotUse, ScanCommonInputs, ScanResult,
    X86ScanOptions, classify_gotpcrel, gotpcrel_relaxable, gottpoff_relaxable, target_of,
    tlsdesc_relaxable, tlsgd_relaxable, tlsld_form,
};
use rayon::prelude::*;
use std::mem::MaybeUninit;

// Per-type class byte, so the common scan path settles most relocations with
// one table load. RC_KNOWN also defines the validation set.
const RC_KNOWN: u8 = 1 << 0;
const RC_ABS64: u8 = 1 << 1;
const RC_PIE_ABS: u8 = 1 << 2;
const RC_FULL: u8 = 1 << 3;
const RK_SHIFT: u8 = 4;
const RK_NONE: u8 = 0;
const RK_DIRECT: u8 = 1;
const RK_ABSREF: u8 = 2;
const RK_PLTCALL: u8 = 3;
const RK_TLSERR: u8 = 4;
const RK_DTPOFF_SH: u8 = 5;
const RK_ABSDIRECT: u8 = 6;

const fn build_rclass(pie: bool, shared: bool) -> [u8; 256] {
    let mut classes = [0u8; 256];
    macro_rules! set {
        ($relocation:expr, $bits:expr, $kind:expr) => {
            classes[$relocation as usize] = $bits | RC_KNOWN | ($kind << RK_SHIFT);
        };
    }
    set!(R_X86_64_NONE, 0, RK_NONE);
    set!(
        R_X86_64_64,
        RC_ABS64,
        if shared { RK_ABSREF } else { RK_ABSDIRECT }
    );
    set!(R_X86_64_PC32, 0, RK_DIRECT);
    set!(
        R_X86_64_PLT32,
        0,
        if shared { RK_PLTCALL } else { RK_DIRECT }
    );
    set!(R_X86_64_PC64, 0, RK_DIRECT);
    set!(R_X86_64_PC16, 0, RK_DIRECT);
    set!(R_X86_64_PC8, 0, RK_DIRECT);
    set!(R_X86_64_GOTPC32, 0, RK_DIRECT);
    set!(R_X86_64_GOTPC64, 0, RK_DIRECT);
    set!(R_X86_64_GOTOFF64, 0, RK_NONE);
    set!(
        R_X86_64_PLTOFF64,
        0,
        if shared { RK_PLTCALL } else { RK_DIRECT }
    );
    let pie_absolute = if pie { RC_PIE_ABS } else { 0 };
    let absolute_direct = if shared { RK_DIRECT } else { RK_ABSDIRECT };
    set!(R_X86_64_32, pie_absolute, absolute_direct);
    set!(R_X86_64_32S, pie_absolute, absolute_direct);
    set!(R_X86_64_16, pie_absolute, RK_DIRECT);
    set!(R_X86_64_8, pie_absolute, RK_DIRECT);
    set!(
        R_X86_64_DTPOFF32,
        0,
        if shared { RK_DTPOFF_SH } else { RK_TLSERR }
    );
    set!(
        R_X86_64_DTPOFF64,
        0,
        if shared { RK_DTPOFF_SH } else { RK_TLSERR }
    );
    set!(
        R_X86_64_TPOFF32,
        if shared { RC_FULL } else { 0 },
        RK_TLSERR
    );
    set!(
        R_X86_64_TPOFF64,
        if shared { RC_FULL } else { 0 },
        RK_TLSERR
    );
    let full = [
        R_X86_64_GOT64,
        R_X86_64_GOTPCREL,
        R_X86_64_GOTPCRELX,
        R_X86_64_REX_GOTPCRELX,
        R_X86_64_GOTTPOFF,
        R_X86_64_TLSGD,
        R_X86_64_TLSLD,
        R_X86_64_GOTPC32_TLSDESC,
        R_X86_64_TLSDESC_CALL,
        R_X86_64_CODE_4_GOTPCRELX,
        R_X86_64_CODE_4_GOTTPOFF,
        R_X86_64_CODE_4_GOTPC32_TLSDESC,
        R_X86_64_CODE_5_GOTPCRELX,
        R_X86_64_CODE_5_GOTTPOFF,
        R_X86_64_CODE_5_GOTPC32_TLSDESC,
        R_X86_64_CODE_6_GOTPCRELX,
        R_X86_64_CODE_6_GOTTPOFF,
        R_X86_64_CODE_6_GOTPC32_TLSDESC,
    ];
    let mut index = 0;
    while index < full.len() {
        set!(full[index], RC_FULL, RK_NONE);
        index += 1;
    }
    classes
}

static RCLASS: [[[u8; 256]; 2]; 2] = [
    [build_rclass(false, false), build_rclass(false, true)],
    [build_rclass(true, false), build_rclass(true, true)],
];

struct Demands {
    got: Vec<GotEntry>,
    ifuncs: Vec<GotTarget>,
    imports: Vec<(GlobalId, ImportKind)>,
    absolute: Vec<SectionRelocationId>,
    import_filter: ImportFilter,
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct ImportCacheKey(u64);

impl ImportCacheKey {
    const EMPTY: Self = Self(u64::MAX);

    #[inline(always)]
    fn matches(self, key: u64) -> bool {
        self.0 == key
    }
}

// A fully static link has no interposable symbol, so no scan can record an
// import. Keep the 1 KiB table uninitialized in that common case instead of
// clearing or moving inactive bytes for every input. `finish` remains the
// exact deduplication boundary.
#[repr(C)]
struct ImportFilter {
    #[cfg(debug_assertions)]
    enabled: bool,
    keys: MaybeUninit<[ImportCacheKey; 128]>,
}

impl ImportFilter {
    #[inline(always)]
    fn disabled() -> Self {
        Self {
            #[cfg(debug_assertions)]
            enabled: false,
            keys: MaybeUninit::uninit(),
        }
    }

    #[inline(always)]
    fn enable(&mut self) {
        self.keys.write([ImportCacheKey::EMPTY; 128]);
        #[cfg(debug_assertions)]
        {
            self.enabled = true;
        }
    }

    #[inline(always)]
    fn seen_or_insert(&mut self, slot: usize, key: u64) -> bool {
        #[cfg(debug_assertions)]
        {
            debug_assert!(self.enabled);
        }
        // SAFETY: `enabled` becomes true only after `enable` writes every
        // key. In release builds the flag and assertion disappear: FileScan
        // calls `import` only for GF_INTERPOSABLE globals, and the link-wide
        // `has_interposable` proof enables the filter before scanning.
        let keys = unsafe { self.keys.assume_init_mut() };
        if keys[slot].matches(key) {
            true
        } else {
            keys[slot] = ImportCacheKey(key);
            false
        }
    }
}

impl Demands {
    fn new() -> Self {
        Self {
            got: Vec::new(),
            ifuncs: Vec::new(),
            imports: Vec::new(),
            absolute: Vec::new(),
            import_filter: ImportFilter::disabled(),
        }
    }

    fn import(&mut self, global: GlobalId, kind: ImportKind) {
        // Suppress common repeats before growing the exact result. A filter
        // collision only lets a duplicate through; finish() remains the
        // correctness-owning deduplication pass.
        let key = ((global.get() as u64) << 3) | kind as u64;
        let slot = (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 57) as usize;
        if self.import_filter.seen_or_insert(slot, key) {
            return;
        }
        self.imports.push((global, kind));
    }

    fn finish(self) -> ScanResult {
        ScanResult {
            got: self.got,
            ifunc_targets: self.ifuncs,
            imports: self.imports,
            absolute_sites: self.absolute,
            notoc_plt: false,
        }
        .deduped()
    }
}

#[derive(Clone, Copy)]
struct RelocationCursor<'a> {
    section_index: usize,
    section: &'a [u8],
    relocations: &'a [Rela],
    index: usize,
}

impl RelocationCursor<'_> {
    #[inline(always)]
    fn relocation(&self) -> &Rela {
        // SAFETY: the section loop constructs a cursor only while index is in
        // the relocation slice.
        unsafe { self.relocations.get_unchecked(self.index) }
    }
}

enum TlsScan {
    NotTls,
    Consumed(usize),
}

struct FileScan<'scan, 'context> {
    inputs: &'scan ScanCommonInputs<'context>,
    options: X86ScanOptions,
    file: FileId,
    object: &'scan ObjectFile<'context>,
    globals: &'context [GlobalId],
    classes: &'static [u8; 256],
}

impl<'scan, 'context> FileScan<'scan, 'context> {
    fn new(
        inputs: &'scan ScanCommonInputs<'context>,
        options: X86ScanOptions,
        file: FileId,
        object: &'scan ObjectFile<'context>,
    ) -> Self {
        Self {
            inputs,
            options,
            file,
            object,
            globals: inputs.resolution.file_globals[file.index()],
            classes: &RCLASS[options.pie as usize][inputs.shared as usize],
        }
    }

    #[inline(always)]
    fn global(&self, symbol: SymbolId) -> Option<GlobalId> {
        if symbol.index() < self.object.first_global {
            None
        } else {
            self.globals
                .get(symbol.index() - self.object.first_global)
                .copied()
        }
    }

    fn record_ifunc(&self, symbol: SymbolId, global: Option<GlobalId>, demands: &mut Demands) {
        if !self.inputs.has_ifuncs {
            return;
        }
        let index = symbol.index();
        match global {
            Some(global) if self.inputs.global_flags[global.index()] & GF_IFUNC != 0 => {
                demands.ifuncs.push(GotTarget::global(global));
            }
            None if index < self.object.first_global
                && index < self.object.symbols.len()
                && self.object.symbols[index].sym_type() == STT_GNU_IFUNC =>
            {
                demands.ifuncs.push(GotTarget::local(self.file, symbol));
            }
            _ => {}
        }
    }

    fn scan_eh_frame(&self, section: usize, demands: &mut Demands) -> Result<()> {
        for relocation in self.object.relas_for(section)? {
            let Some(global) = self
                .global(SymbolId::from_u32(relocation.sym()))
                .filter(|&global| self.inputs.global_flags[global.index()] & GF_DYNAMIC != 0)
            else {
                continue;
            };
            match relocation.rtype() {
                R_X86_64_64 if self.inputs.shared => demands.import(global, ImportKind::AbsRef),
                R_X86_64_64 | R_X86_64_32 | R_X86_64_32S => {
                    demands.import(global, ImportKind::AbsRef);
                    demands.import(global, ImportKind::Direct);
                }
                R_X86_64_PC32 => demands.import(global, ImportKind::Direct),
                _ => {}
            }
        }
        Ok(())
    }

    fn scan_fast(&self, relocation: &Rela, class: u8, demands: &mut Demands) -> Result<()> {
        if !self.options.has_interposable && !self.inputs.has_ifuncs {
            return Ok(());
        }
        let symbol = SymbolId::from_u32(relocation.sym());
        let global = self.global(symbol);
        self.record_ifunc(symbol, global, demands);
        let Some(global) = global
            .filter(|&global| self.inputs.global_flags[global.index()] & GF_INTERPOSABLE != 0)
        else {
            return Ok(());
        };
        match class >> RK_SHIFT {
            RK_DIRECT => demands.import(global, ImportKind::Direct),
            RK_ABSREF => demands.import(global, ImportKind::AbsRef),
            RK_ABSDIRECT => {
                demands.import(global, ImportKind::AbsRef);
                demands.import(global, ImportKind::Direct);
            }
            RK_PLTCALL => demands.import(global, ImportKind::PltCall),
            RK_DTPOFF_SH if self.inputs.global_flags[global.index()] & GF_DYNAMIC == 0 => {}
            RK_DTPOFF_SH | RK_TLSERR => self.unsupported_imported_tls(relocation)?,
            _ => {}
        }
        Ok(())
    }

    #[cold]
    fn symbol_name(&self, relocation: &Rela) -> std::borrow::Cow<'_, str> {
        let symbol = &self.object.symbols[SymbolId::from_u32(relocation.sym()).index()];
        String::from_utf8_lossy(self.object.sym_name(symbol))
    }

    fn unsupported_imported_tls(&self, relocation: &Rela) -> Result<()> {
        Err(bald_error::unsupported(format!(
            "{}: TLS access form {} against imported `{}` is not supported \
             (only GD/IE for imported thread-locals)",
            self.object.name,
            rtype_name(relocation.rtype()),
            self.symbol_name(relocation)
        )))
    }

    fn reject_pie_absolute(&self, relocation: &Rela, global: Option<GlobalId>) -> Result<()> {
        if !self.options.pie
            || !matches!(
                relocation.rtype(),
                R_X86_64_32 | R_X86_64_32S | R_X86_64_16 | R_X86_64_8
            )
        {
            return Ok(());
        }
        let symbol_index = SymbolId::from_u32(relocation.sym()).index();
        let base_relative = match global {
            Some(global) => self.inputs.global_flags[global.index()] & GF_BASE_REL != 0,
            None => {
                symbol_index < self.object.first_global
                    && symbol_index < self.object.symbols.len()
                    && {
                        let symbol = &self.object.symbols[symbol_index];
                        !symbol.is_undef() && !symbol.is_abs()
                    }
            }
        };
        if base_relative {
            bail!(
                "{}: absolute relocation {} against `{}` cannot be used in a \
                 position-independent executable (recompile with -fPIE)",
                self.object.name,
                rtype_name(relocation.rtype()),
                self.symbol_name(relocation)
            );
        }
        Ok(())
    }

    fn record_interposable_import(
        &self,
        relocation: &Rela,
        global: GlobalId,
        demands: &mut Demands,
    ) -> Result<()> {
        match relocation.rtype() {
            R_X86_64_GOTPCREL
            | R_X86_64_GOTPCRELX
            | R_X86_64_REX_GOTPCRELX
            | R_X86_64_CODE_4_GOTPCRELX
            | R_X86_64_CODE_5_GOTPCRELX
            | R_X86_64_CODE_6_GOTPCRELX
            | R_X86_64_GOT64 => demands.import(global, ImportKind::Got),
            R_X86_64_GOTOFF64 => {}
            R_X86_64_GOTTPOFF
            | R_X86_64_CODE_4_GOTTPOFF
            | R_X86_64_CODE_5_GOTTPOFF
            | R_X86_64_CODE_6_GOTTPOFF
            | R_X86_64_TLSGD
            | R_X86_64_GOTPC32_TLSDESC
            | R_X86_64_CODE_4_GOTPC32_TLSDESC
            | R_X86_64_CODE_5_GOTPC32_TLSDESC
            | R_X86_64_CODE_6_GOTPC32_TLSDESC => demands.import(global, ImportKind::Tls),
            R_X86_64_TLSLD | R_X86_64_DTPOFF32 | R_X86_64_DTPOFF64
                if self.inputs.shared
                    && self.inputs.global_flags[global.index()] & GF_DYNAMIC == 0 => {}
            R_X86_64_TLSLD | R_X86_64_TPOFF32 | R_X86_64_TPOFF64 | R_X86_64_DTPOFF32
            | R_X86_64_DTPOFF64 => self.unsupported_imported_tls(relocation)?,
            R_X86_64_NONE | R_X86_64_TLSDESC_CALL => {}
            R_X86_64_PLT32 | R_X86_64_PLTOFF64 if self.inputs.shared => {
                demands.import(global, ImportKind::PltCall)
            }
            R_X86_64_64 if self.inputs.shared => demands.import(global, ImportKind::AbsRef),
            R_X86_64_64 | R_X86_64_32 | R_X86_64_32S => {
                demands.import(global, ImportKind::AbsRef);
                demands.import(global, ImportKind::Direct);
            }
            _ => demands.import(global, ImportKind::Direct),
        }
        Ok(())
    }

    fn scan_tls_need(
        &self,
        cursor: RelocationCursor<'_>,
        global: Option<GlobalId>,
        demands: &mut Demands,
    ) -> Result<TlsScan> {
        let relocation = cursor.relocation();
        let target = || {
            target_of(
                global,
                InputSymbolId::new(self.file, SymbolId::from_u32(relocation.sym())),
            )
        };
        match relocation.rtype() {
            // An executable's load of a local thread-local's TP offset needs
            // no slot: the apply pass writes the constant into the rewritten
            // instruction (the same predicate decides both).
            R_X86_64_GOTTPOFF | R_X86_64_CODE_4_GOTTPOFF
                if !self.inputs.shared
                    && !global.is_some_and(|global| {
                        self.inputs.global_flags[global.index()] & GF_INTERPOSABLE != 0
                    })
                    && gottpoff_relaxable(
                        relocation.rtype(),
                        cursor.section,
                        relocation.r_offset,
                        relocation.r_addend,
                    )
                    .is_some() => {}
            R_X86_64_GOTTPOFF
            | R_X86_64_CODE_4_GOTTPOFF
            | R_X86_64_CODE_5_GOTTPOFF
            | R_X86_64_CODE_6_GOTTPOFF => demands.got.push(GotEntry::TpOff(target())),
            R_X86_64_TLSGD if self.inputs.shared => {
                demands.got.push(GotEntry::TlsIndex(target()));
            }
            R_X86_64_TLSGD => {
                if !tlsgd_relaxable(cursor.section, relocation.r_offset)
                    || cursor.index + 1 >= cursor.relocations.len()
                {
                    bail!(
                        "{}: unrecognized TLSGD code sequence for {} (cannot relax)",
                        self.object.name,
                        self.symbol_name(relocation)
                    );
                }
                if global.is_some_and(|global| {
                    self.inputs.global_flags[global.index()] & GF_INTERPOSABLE != 0
                }) {
                    demands.got.push(GotEntry::TpOff(target()));
                }
                return Ok(TlsScan::Consumed(1));
            }
            R_X86_64_TLSLD if self.inputs.shared => demands.got.push(GotEntry::TlsLdIndex),
            R_X86_64_TLSLD => {
                if tlsld_form(cursor.section, relocation.r_offset).is_none()
                    || cursor.index + 1 >= cursor.relocations.len()
                {
                    bail!(
                        "{}: unrecognized TLSLD code sequence (cannot relax to LE)",
                        self.object.name
                    );
                }
                return Ok(TlsScan::Consumed(1));
            }
            R_X86_64_GOTPC32_TLSDESC
            | R_X86_64_CODE_4_GOTPC32_TLSDESC
            | R_X86_64_CODE_5_GOTPC32_TLSDESC
            | R_X86_64_CODE_6_GOTPC32_TLSDESC
                if self.inputs.shared =>
            {
                demands.got.push(GotEntry::TlsDesc(target()));
            }
            // EVEX-encoded descriptors have no executable rewrite, in mold
            // or here: the instruction cannot become a plain `mov`.
            R_X86_64_CODE_5_GOTPC32_TLSDESC | R_X86_64_CODE_6_GOTPC32_TLSDESC => bail!(
                "{}: {} cannot be relaxed in an executable",
                self.object.name,
                rtype_name(relocation.rtype())
            ),
            R_X86_64_GOTPC32_TLSDESC | R_X86_64_CODE_4_GOTPC32_TLSDESC => {
                let apx = relocation.rtype() == R_X86_64_CODE_4_GOTPC32_TLSDESC;
                if !tlsdesc_relaxable(cursor.section, relocation.r_offset, apx) {
                    bail!(
                        "{}: unrecognized TLSDESC code sequence for {} (cannot relax)",
                        self.object.name,
                        self.symbol_name(relocation)
                    );
                }
                if global.is_some_and(|global| {
                    self.inputs.global_flags[global.index()] & GF_INTERPOSABLE != 0
                }) {
                    demands.got.push(GotEntry::TpOff(target()));
                }
            }
            R_X86_64_TLSDESC_CALL => {
                let offset = relocation.r_offset as usize;
                if !self.inputs.shared
                    && (offset + 2 > cursor.section.len()
                        || cursor.section[offset..offset + 2] != [0xff, 0x10])
                {
                    bail!(
                        "{}: unrecognized TLSDESC call (expected `call *(%rax)`)",
                        self.object.name
                    );
                }
            }
            _ => return Ok(TlsScan::NotTls),
        }
        Ok(TlsScan::Consumed(0))
    }

    fn record_got_need(
        &self,
        cursor: RelocationCursor<'_>,
        global: Option<GlobalId>,
        demands: &mut Demands,
    ) -> Result<usize> {
        let relocation = cursor.relocation();
        let symbol = SymbolId::from_u32(relocation.sym());
        match relocation.rtype() {
            R_X86_64_TPOFF32 | R_X86_64_TPOFF64 if self.inputs.shared => bail!(
                "{}: local-exec TLS access against `{}` cannot be used in a shared \
                 library (recompile with -fPIC)",
                self.object.name,
                self.symbol_name(relocation)
            ),
            R_X86_64_NONE | R_X86_64_64 | R_X86_64_PC32 | R_X86_64_PLT32 | R_X86_64_32
            | R_X86_64_32S | R_X86_64_16 | R_X86_64_PC16 | R_X86_64_8 | R_X86_64_PC8
            | R_X86_64_PC64 | R_X86_64_GOTPC32 | R_X86_64_GOTPC64 | R_X86_64_GOTOFF64
            | R_X86_64_PLTOFF64 | R_X86_64_TPOFF32 | R_X86_64_TPOFF64 | R_X86_64_DTPOFF32
            | R_X86_64_DTPOFF64 => Ok(0),
            R_X86_64_GOT64 => {
                demands.got.push(GotEntry::Addr(target_of(
                    global,
                    InputSymbolId::new(self.file, symbol),
                )));
                Ok(0)
            }
            relocation_type @ (R_X86_64_GOTPCREL
            | R_X86_64_GOTPCRELX
            | R_X86_64_REX_GOTPCRELX
            | R_X86_64_CODE_4_GOTPCRELX
            | R_X86_64_CODE_5_GOTPCRELX
            | R_X86_64_CODE_6_GOTPCRELX) => {
                let symbol_index = symbol.index();
                let relaxable = (global.is_some() || symbol_index < self.object.first_global)
                    && gotpcrel_relaxable(
                        global.map(|global| self.inputs.global_flags[global.index()]),
                        &self.object.symbols[symbol_index],
                        self.options.pie || self.inputs.shared,
                    );
                if !relaxable
                    || classify_gotpcrel(
                        relocation_type,
                        cursor.section,
                        relocation.r_offset,
                        relocation.r_addend,
                        self.object.sections[cursor.section_index].sh_flags & SHF_EXECINSTR != 0,
                    ) == GotUse::Slot
                {
                    demands.got.push(GotEntry::Addr(target_of(
                        global,
                        InputSymbolId::new(self.file, symbol),
                    )));
                }
                Ok(0)
            }
            _ => match self.scan_tls_need(cursor, global, demands)? {
                TlsScan::Consumed(consumed) => Ok(consumed),
                TlsScan::NotTls => Err(bald_error::unsupported(format!(
                    "{}: unsupported relocation {} against {}",
                    self.object.name,
                    rtype_name(relocation.rtype()),
                    self.symbol_name(relocation)
                ))),
            },
        }
    }

    fn scan_relocation(
        &self,
        cursor: RelocationCursor<'_>,
        demands: &mut Demands,
    ) -> Result<usize> {
        let relocation = cursor.relocation();
        let relocation_type = relocation.rtype();
        let class = if relocation_type < 256 {
            self.classes[relocation_type as usize]
        } else {
            0
        };
        if class & RC_KNOWN == 0 {
            return Err(bald_error::unsupported(format!(
                "{}: unsupported relocation {} against {}",
                self.object.name,
                rtype_name(relocation_type),
                self.symbol_name(relocation)
            )));
        }
        if class & RC_ABS64 != 0 {
            demands
                .absolute
                .push(SectionRelocationId::from_usize_unchecked(
                    cursor.section_index,
                    cursor.index,
                ));
        }
        if class & (RC_FULL | RC_PIE_ABS) == 0 {
            self.scan_fast(relocation, class, demands)?;
            return Ok(0);
        }
        let symbol = SymbolId::from_u32(relocation.sym());
        let global = self.global(symbol);
        self.record_ifunc(symbol, global, demands);
        self.reject_pie_absolute(relocation, global)?;
        if let Some(global) =
            global.filter(|&global| self.inputs.global_flags[global.index()] & GF_INTERPOSABLE != 0)
        {
            self.record_interposable_import(relocation, global, demands)?;
        }
        self.record_got_need(cursor, global, demands)
    }

    fn scan_sections(
        &self,
        placements: &[Placement],
        sections: std::ops::Range<usize>,
        demands: &mut Demands,
    ) -> Result<()> {
        for (section_index, placement) in sections.clone().zip(&placements[sections]) {
            if placement.out_sec == DROPPED || placement.out_sec == MERGE_SEC {
                continue;
            }
            if placement.out_sec == EH_FRAME_SEC {
                self.scan_eh_frame(section_index, demands)?;
                continue;
            }
            if self.inputs.section_flags[placement.out_sec.output_index()] & SHF_ALLOC == 0 {
                continue;
            }
            let relocations = self.object.relas_for(section_index)?;
            if relocations.is_empty() {
                continue;
            }
            let section = self.object.section_bytes(section_index)?;
            let mut index = 0;
            while index < relocations.len() {
                let cursor = RelocationCursor {
                    section_index,
                    section,
                    relocations,
                    index,
                };
                let consumed = self.scan_relocation(cursor, demands)?;
                index += 1 + consumed;
            }
        }
        Ok(())
    }
}

pub fn scan_file_x86_64(
    inputs: &ScanCommonInputs<'_>,
    options: X86ScanOptions,
    file: FileId,
    object: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let scan = FileScan::new(inputs, options, file, object);
    let new_demands = || {
        let mut demands = Demands::new();
        if options.has_interposable {
            demands.import_filter.enable();
        }
        demands
    };
    let ranges = split_sections(object, placements);
    if ranges.len() <= 1 {
        let mut demands = new_demands();
        scan.scan_sections(placements, 0..placements.len(), &mut demands)?;
        return Ok(demands.finish());
    }
    // One large object (Firefox has a few) held a worker for 10 ms after
    // the rest had finished. Its section ranges scan in parallel; their
    // demands concatenate in section order, so the first-occurrence
    // deduplication in `finish` gives the serial result.
    let parts = ranges
        .into_par_iter()
        .map(|sections| {
            let mut demands = new_demands();
            scan.scan_sections(placements, sections, &mut demands)?;
            Ok(demands)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut demands = new_demands();
    for part in parts {
        demands.got.extend(part.got);
        demands.ifuncs.extend(part.ifuncs);
        demands.imports.extend(part.imports);
        demands.absolute.extend(part.absolute);
    }
    Ok(demands.finish())
}

/// Section ranges of about 2 MiB of placed section bytes, for an object
/// with at least 8 MiB of them; otherwise none, and the object scans whole.
fn split_sections(object: &ObjectFile, placements: &[Placement]) -> Vec<std::ops::Range<usize>> {
    const SPLIT: u64 = 8 << 20;
    const PART: u64 = 2 << 20;
    // Relocated section bytes live in the file: a smaller file cannot reach
    // the split, so skip pricing its sections (most of a link's objects).
    if (object.data.len() as u64) < SPLIT || rayon::current_num_threads() == 1 {
        return Vec::new();
    }
    let weight = |index: usize, placement: &Placement| {
        if placement.out_sec == DROPPED || placement.out_sec == MERGE_SEC {
            0
        } else {
            object.sections.get(index).map_or(0, |shdr| shdr.sh_size)
        }
    };
    // Saturating: a malformed object's section sizes may sum past u64.
    let total = placements
        .iter()
        .enumerate()
        .fold(0u64, |total, (index, placement)| {
            total.saturating_add(weight(index, placement))
        });
    if total < SPLIT {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let (mut start, mut bytes) = (0, 0);
    for (index, placement) in placements.iter().enumerate() {
        bytes = weight(index, placement).saturating_add(bytes);
        if bytes >= PART {
            ranges.push(start..index + 1);
            (start, bytes) = (index + 1, 0);
        }
    }
    if start < placements.len() {
        ranges.push(start..placements.len());
    }
    ranges
}
