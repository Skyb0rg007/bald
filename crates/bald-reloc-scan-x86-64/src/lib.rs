pub mod tls_models;
use anyhow::{Result, bail};
use bald_elf_abi::Rela;
use bald_elf_types::{
    R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_CODE_4_GOTPC32_TLSDESC,
    R_X86_64_CODE_4_GOTPCRELX, R_X86_64_CODE_4_GOTTPOFF, R_X86_64_CODE_5_GOTPC32_TLSDESC, R_X86_64_CODE_5_GOTPCRELX,
    R_X86_64_CODE_5_GOTTPOFF, R_X86_64_CODE_6_GOTPC32_TLSDESC, R_X86_64_CODE_6_GOTPCRELX, R_X86_64_CODE_6_GOTTPOFF,
    R_X86_64_DTPOFF32, R_X86_64_DTPOFF64, R_X86_64_GOT32, R_X86_64_GOT64, R_X86_64_GOTOFF64, R_X86_64_GOTPC32,
    R_X86_64_GOTPC32_TLSDESC, R_X86_64_GOTPC64, R_X86_64_GOTPCREL, R_X86_64_GOTPCREL64, R_X86_64_GOTPCRELX,
    R_X86_64_GOTPLT64, R_X86_64_GOTTPOFF, R_X86_64_NONE, R_X86_64_PC8, R_X86_64_PC16, R_X86_64_PC32, R_X86_64_PC64,
    R_X86_64_PLT32, R_X86_64_PLTOFF64, R_X86_64_REX_GOTPCRELX, R_X86_64_SIZE32, R_X86_64_SIZE64, R_X86_64_TLSDESC_CALL,
    R_X86_64_TLSGD, R_X86_64_TLSLD, R_X86_64_TPOFF32, R_X86_64_TPOFF64, SHF_EXECINSTR, SHF_WRITE, STT_FILE,
};
use bald_elf_x86_64::rtype_name;
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{FileId, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId};
use bald_layout_placement::DROPPED;
use bald_layout_placement::MERGE_SEC;
use bald_layout_placement::Placement;
use bald_layout_types::ImportKind;
use bald_reloc_records::Relocations;
use bald_reloc_scan::x86_errors::{
    local_relative, shared_local_exec, symbol_name, unsupported_imported_tls, unsupported_relocation,
};
use bald_reloc_scan::{
    GF_BASE_REL, GF_DYNAMIC, GF_INTERPOSABLE, GF_UNDEFINED_WEAK, ScanCommonInputs, ScanResult, X86ScanOptions,
    absolute_global, absolute_pc_error, dynamic_pc32, gotpcrel_relaxable, gottpoff_relaxable, ifunc_target,
    nocopy_object_word, pic_error, target_of, tlsdesc_relaxable, tlsgd_form, tlsld_form,
};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{FileCx, RelocScan, Site, scan_sections};
use bald_x86_got_relax::{GotUse, classify_gotpcrel_for};
use rayon::prelude::*;
const RC_KNOWN: u8 = 1 << 0;
const RC_ABS64: u8 = 1 << 1;
const RC_PIE_ABS: u8 = 1 << 2;
const RC_FULL: u8 = 1 << 3;
const RC_SYMBOL: u8 = 1 << 7;
const RK_SHIFT: u8 = 4;
const RK_NONE: u8 = 0;
const RK_DIRECT: u8 = 1;
const RK_ABSREF: u8 = 2;
const RK_PLTCALL: u8 = 3;
const RK_TLSERR: u8 = 4;
const RK_DTPOFF_SH: u8 = 5;
const RK_ABSDIRECT: u8 = 6;
const RK_SIZE: u8 = 7;
const RK_MASK: u8 = 7;
const fn build_rclass(pie: bool, shared: bool, symbols: bool, no_overflow: bool, absolute: bool) -> [u8; 256] {
    let mut classes = [0u8; 256];
    macro_rules! set {
        ($relocation:expr, $bits:expr, $kind:expr) => {
            classes[$relocation as usize] =
                $bits | RC_KNOWN | ($kind << RK_SHIFT) | if symbols { RC_SYMBOL } else { 0 };
        };
    }
    set!(R_X86_64_NONE, 0, RK_NONE);
    set!(R_X86_64_64, RC_ABS64, if shared { RK_ABSREF } else { RK_ABSDIRECT });
    let pc_relative = if pie && absolute { RC_FULL } else { 0 };
    set!(R_X86_64_PC32, pc_relative, RK_DIRECT);
    set!(R_X86_64_PLT32, pc_relative, RK_PLTCALL);
    set!(R_X86_64_PC64, pc_relative, RK_DIRECT);
    set!(R_X86_64_PC16, pc_relative, RK_DIRECT);
    set!(R_X86_64_PC8, pc_relative, RK_DIRECT);
    set!(R_X86_64_GOTPC32, 0, RK_DIRECT);
    set!(R_X86_64_GOTPC64, 0, RK_DIRECT);
    set!(R_X86_64_GOTOFF64, pc_relative, RK_DIRECT);
    set!(R_X86_64_PLTOFF64, pc_relative, RK_PLTCALL);
    let pie_absolute = if pie { RC_PIE_ABS } else { 0 };
    let absolute_direct = if shared { RK_DIRECT } else { RK_ABSDIRECT };
    set!(R_X86_64_32, pie_absolute, absolute_direct);
    set!(R_X86_64_32S, pie_absolute, absolute_direct);
    set!(R_X86_64_16, pie_absolute, RK_DIRECT);
    set!(R_X86_64_8, pie_absolute, RK_DIRECT);
    set!(R_X86_64_DTPOFF32, 0, if shared { RK_DTPOFF_SH } else { RK_TLSERR });
    set!(R_X86_64_DTPOFF64, 0, if shared { RK_DTPOFF_SH } else { RK_TLSERR });
    set!(R_X86_64_TPOFF32, if shared { RC_FULL } else { 0 }, RK_TLSERR);
    set!(R_X86_64_TPOFF64, if shared { RC_FULL } else { 0 }, RK_TLSERR);
    set!(R_X86_64_SIZE32, 0, RK_SIZE);
    set!(R_X86_64_SIZE64, 0, RK_SIZE);
    let full = [
        R_X86_64_GOT32,
        R_X86_64_GOT64,
        R_X86_64_GOTPCREL64,
        R_X86_64_GOTPLT64,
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
    if pie && no_overflow {
        let class = classes[R_X86_64_32 as usize];
        classes[R_X86_64_32 as usize] =
            (class & !(RC_PIE_ABS | RK_MASK << RK_SHIFT)) | RC_ABS64 | (RK_ABSREF << RK_SHIFT);
        classes[R_X86_64_32S as usize] = RC_KNOWN | if symbols { RC_SYMBOL } else { 0 };
    }
    classes
}
type ClassTables = [[[[[[u8; 256]; 2]; 2]; 2]; 2]; 2];
static RCLASS: ClassTables = build_rclasses();
const fn build_rclasses() -> ClassTables {
    let mut tables = [[[[[[0u8; 256]; 2]; 2]; 2]; 2]; 2];
    let mut bits = 0;
    while bits < 32 {
        let [pie, shared, symbols, no_overflow, absolute] =
            [bits & 16 != 0, bits & 8 != 0, bits & 4 != 0, bits & 2 != 0, bits & 1 != 0];
        tables[pie as usize][shared as usize][symbols as usize][no_overflow as usize][absolute as usize] =
            build_rclass(pie, shared, symbols, no_overflow, absolute);
        bits += 1;
    }
    tables
}
#[derive(Clone, Copy)]
struct X86<'a> {
    placements: &'a [Placement],
    options: X86ScanOptions<'a>,
    classes: &'static [u8; 256],
}
/// The section being scanned: relaxation reads its instructions.
struct X86Section<'a> {
    bytes: &'a [u8],
    executable: bool,
    /// A writable section's absolute pointers to an import stay dynamic
    /// relocations: GNU ld makes no canonical PLT entry or copy for them.
    /// So does lld's in any section under `-z notext`.
    writable: bool,
}
impl RelocScan for X86<'_> {
    /// The relocation type's class byte.
    type Class = u8;
    type Section<'a> = X86Section<'a>;
    #[inline(always)]
    fn section<'a>(&self, cx: &FileCx<'a>, shndx: usize, relas: &'a Relocations<'a>) -> Result<X86Section<'a>> {
        if relas.is_empty() {
            return Ok(X86Section { bytes: &[], executable: false, writable: false });
        }
        Ok(X86Section {
            bytes: cx.obj.section_bytes(shndx)?,
            executable: cx.obj.sections[shndx].sh_flags & SHF_EXECINSTR != 0,
            writable: cx.obj.sections[shndx].sh_flags & SHF_WRITE != 0 || cx.common.notext_words,
        })
    }

    #[inline(always)]
    fn classify<const IFUNCS: bool>(&self, cx: &FileCx<'_>, rela: &Rela, _: bool) -> Result<Option<u8>> {
        let rtype = rela.rtype();
        let class = if rtype < 256 { self.classes[rtype as usize] } else { 0 };
        if class & RC_KNOWN == 0 {
            return Err(unsupported_relocation(cx.obj, rela));
        }
        Ok(Some(class))
    }

    #[inline(always)]
    fn absolute(&self, class: u8) -> bool {
        class & RC_ABS64 != 0
    }

    #[inline(always)]
    fn resolves(&self, cx: &FileCx<'_>, class: u8) -> bool {
        class & (RC_FULL | RC_PIE_ABS | RC_SYMBOL) != 0
            || cx.common.gnu_hidden_calls && (class >> RK_SHIFT) & RK_MASK == RK_PLTCALL
    }

    #[inline(always)]
    fn scan(&mut self, class: u8, s: &Site<'_>, section: &mut X86Section<'_>, out: &mut Demands) -> Result<usize> {
        if (class >> RK_SHIFT) & RK_MASK == RK_PLTCALL {
            out.local_call(s);
        }
        if !s.cx.common.lld
            && s.cx.common.pic
            && !s.shared()
            && section.executable
            && matches!(s.rtype(), R_X86_64_PC32 | R_X86_64_PC64 | R_X86_64_PC16 | R_X86_64_PC8 | R_X86_64_GOTOFF64)
            && s.flags() & GF_UNDEFINED_WEAK != 0
        {
            return Err(direct_binding_error(s.cx, s.rela));
        }
        if class & (RC_FULL | RC_PIE_ABS) == 0 {
            let Some(global) = s.interposable() else {
                return Ok(0);
            };
            let kind = (class >> RK_SHIFT) & RK_MASK;
            // Non-PIC and GNU PIE code references settle weak symbols locally.
            if (!s.cx.common.pic
                || (!s.shared()
                    && !s.cx.common.lld
                    && section.executable
                    && (matches!(kind, RK_ABSREF | RK_ABSDIRECT) || s.rtype() == R_X86_64_PC64)))
                && s.flags() & GF_UNDEFINED_WEAK != 0
                && matches!(kind, RK_DIRECT | RK_ABSREF | RK_ABSDIRECT)
            {
                if s.cx.common.lld || self.options.publish_weak {
                    out.relaxed_imports.push(global);
                }
                if !s.cx.common.lld && section.executable {
                    out.import(global, ImportKind::WeakCodeZero);
                }
                return Ok(0);
            }
            match kind {
                RK_DIRECT
                    if match s.rtype() {
                        R_X86_64_PC32 => self.options.symbolic_ifuncs.is_some_and(|ids| ids.contains(&global)),
                        R_X86_64_PC64 => s.cx.x86_pc64_uses_plt(&self.options, global),
                        _ => false,
                    } =>
                {
                    out.import(global, ImportKind::PltCall);
                }
                RK_DIRECT if local_relative(s.flags(), s.rtype()) => {}
                RK_DIRECT
                    if self.options.pie
                        && s.rtype() == R_X86_64_PC32
                        && s.flags() & GF_DYNAMIC != 0
                        && nocopy_object_word(s.cx.common, global) =>
                {
                    out.has_pc_relative_imports = true;
                    loader_site(out, s.shndx, s.index, global, ImportKind::AbsRef);
                    out.import(global, ImportKind::TextWord);
                }
                RK_DIRECT
                    if !s.cx.common.lld
                        && (s.shared()
                            || loader_weak(s.cx, s.flags())
                            || section.writable
                                && s.flags() & GF_DYNAMIC != 0
                                && !dynamic_pc32(s.cx.common.resolution, global))
                        && (s.rtype() == R_X86_64_PC64 || section.writable && s.rtype() == R_X86_64_PC32) =>
                {
                    out.has_pc_relative_imports = true;
                    loader_site(out, s.shndx, s.index, global, ImportKind::AbsRef);
                }
                RK_DIRECT
                    if (s.shared() || loader_weak(s.cx, s.flags()))
                        && matches!(
                            s.rtype(),
                            R_X86_64_PC32 | R_X86_64_PC64 | R_X86_64_PC16 | R_X86_64_PC8 | R_X86_64_GOTOFF64
                        ) =>
                {
                    bald_elf_error_policy::report(
                        s.cx.common.report_errors.filter(|_| s.cx.common.lld),
                        s.cx.common.lld,
                        direct_binding_error(s.cx, s.rela),
                    )?;
                    out.import(global, ImportKind::AbsRef);
                }
                RK_DIRECT => out.import(global, ImportKind::Direct),
                RK_ABSREF => out.import(global, ImportKind::AbsRef),
                RK_ABSDIRECT
                    if (section.writable || !s.cx.common.lld && loader_weak(s.cx, s.flags()))
                        && s.rtype() == R_X86_64_64 =>
                {
                    out.import(global, ImportKind::AbsRef);
                }
                RK_ABSDIRECT
                    if s.rtype() == R_X86_64_64
                        && s.flags() & GF_DYNAMIC != 0
                        && nocopy_object_word(s.cx.common, global) =>
                {
                    nocopy_word(out, global);
                }
                RK_ABSDIRECT => {
                    out.import(global, ImportKind::AbsRef);
                    out.import(global, ImportKind::Direct);
                }
                RK_PLTCALL if s.flags() & bald_reloc_scan::GF_RELAXABLE != 0 => {}
                RK_PLTCALL => out.import(global, ImportKind::PltCall),
                // In GNU mode a protected definition's size binds within its own DSO.
                RK_SIZE
                    if !s.cx.common.lld
                        && s.flags() & GF_DYNAMIC == 0
                        && s.cx.common.resolution.globals[global.index()].visibility() == 3 => {}
                // Undefined weak SIZE fields are link-time zero, including GNU PIE.
                RK_SIZE
                    if s.flags() & GF_UNDEFINED_WEAK != 0 && (!s.cx.common.pic || !s.cx.common.lld && !s.shared()) =>
                {
                    if s.cx.common.lld {
                        out.relaxed_imports.push(global);
                    }
                }
                // LLD read-only SIZE fields require a copy or canonical PLT.
                RK_SIZE if s.cx.common.lld && !s.shared() && !section.writable && s.flags() & GF_DYNAMIC != 0 => {
                    out.import(global, ImportKind::Size);
                    out.import(global, ImportKind::Direct);
                }
                RK_SIZE => loader_site(out, s.shndx, s.index, global, ImportKind::Size),
                RK_DTPOFF_SH if s.flags() & GF_DYNAMIC == 0 || unresolved_weak(s.cx, global) => {}
                RK_TLSERR if !s.shared() && s.flags() & GF_DYNAMIC == 0 => {}
                RK_TLSERR
                    if !s.shared()
                        && (!s.cx.common.lld || !s.cx.common.pic)
                        && s.flags() & GF_UNDEFINED_WEAK != 0
                        && matches!(s.rtype(), R_X86_64_TPOFF32 | R_X86_64_TPOFF64) => {}
                RK_DTPOFF_SH | RK_TLSERR => return Err(unsupported_imported_tls(s.cx.obj, s.rela)),
                _ => {}
            }
            return Ok(0);
        }
        let shared_ie = s.shared()
            && s.rtype() == R_X86_64_TLSGD
            && self.options.initial_exec.is_some_and(|targets| {
                targets.contains(&target_of(
                    s.gidx(),
                    InputSymbolId::new(s.cx.file, SymbolId::from_usize_unchecked(s.si())),
                ))
            });
        if shared_ie || !s.shared() && matches!(s.rtype(), R_X86_64_TLSGD | R_X86_64_TLSLD) {
            // Only executable GD/LD rewrites consume the following call.
            // Keep their state and validation out of unrelated scan paths.
            return scan_tls_call(s.cx, s.rela, section, s.relas.get(s.index + 1).as_ref(), out);
        }
        self.full(
            Full { cx: s.cx, rela: s.rela, rtype: s.rtype(), si: s.si(), gidx: s.gidx(), flags: s.flags() },
            section,
            out,
            Some(SectionRelocationId::from_usize_unchecked(s.shndx, s.index)),
        )
    }

    #[inline]
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        bald_reloc_scan_eh_x86_64::scan(cx, shndx, out, self.placements)
    }
}

/// GNU ld's read-only word naming a library's object under `-z nocopyreloc`
/// ([`nocopy_object_word`]): a symbolic text relocation, not a copy.
#[cold]
#[inline(never)]
fn nocopy_word(out: &mut Demands, global: GlobalId) {
    out.import(global, ImportKind::AbsRef);
    out.import(global, ImportKind::TextWord);
}

/// A loader-bound SIZE field; keep the rare arm outside the scan loop.
#[cold]
#[inline(never)]
fn loader_site(out: &mut Demands, shndx: usize, index: usize, global: GlobalId, kind: ImportKind) {
    out.absolute.push(SectionRelocationId::from_usize_unchecked(shndx, index));
    out.import(global, kind);
}

/// A PIE's unresolved weak reference may need loader lookup.
#[inline(always)]
fn loader_weak(cx: &FileCx<'_>, flags: u8) -> bool {
    cx.common.pic && flags & GF_UNDEFINED_WEAK != 0
}

#[cold]
fn direct_binding_error(cx: &FileCx<'_>, relocation: &Rela) -> anyhow::Error {
    let si = SymbolId::from_u32(relocation.sym()).index();
    pic_error(
        rtype_name,
        cx.obj,
        relocation.rtype(),
        si,
        if cx.shared {
            "cannot bind to a preemptible symbol in a shared library"
        } else {
            "cannot bind to an undefined weak symbol the loader may bind in a PIE"
        },
    )
}

/// Provider-free weak imports retain link-time zero DTPOFF fields.
#[inline]
fn unresolved_weak(cx: &FileCx<'_>, global: GlobalId) -> bool {
    matches!(cx.common.resolution.globals[global.index()].def,
        bald_resolve_types::Definition::Dynamic { source, weak: true, .. } if source.dso().is_none())
}

#[inline(always)]
fn record_interposable_import(
    s: Full<'_>,
    section: &X86Section<'_>,
    global: GlobalId,
    out: &mut Demands,
    site: Option<SectionRelocationId>,
) -> Result<()> {
    match s.rtype {
        _ if local_relative(s.flags, s.rtype) => {}
        R_X86_64_PC32
            if s.cx.common.pic
                && !s.shared()
                && s.flags & GF_DYNAMIC != 0
                && nocopy_object_word(s.cx.common, global) =>
        {
            out.has_pc_relative_imports = true;
            out.absolute.push(site.expect("PC32 relocation has an input location"));
            out.import(global, ImportKind::AbsRef);
            out.import(global, ImportKind::TextWord);
        }
        R_X86_64_PC32 | R_X86_64_PC64
            if !s.cx.common.lld
                && (s.shared()
                    || loader_weak(s.cx, s.flags)
                    || section.writable
                        && s.flags & GF_DYNAMIC != 0
                        && !dynamic_pc32(s.cx.common.resolution, global))
                && (s.rtype == R_X86_64_PC64 || section.writable) =>
        {
            out.has_pc_relative_imports = true;
            out.absolute.push(site.expect("PC32 relocation has an input location"));
            out.import(global, ImportKind::AbsRef);
        }
        R_X86_64_GOTPCREL
        | R_X86_64_GOTPCRELX
        | R_X86_64_REX_GOTPCRELX
        | R_X86_64_CODE_4_GOTPCRELX
        | R_X86_64_CODE_5_GOTPCRELX
        | R_X86_64_CODE_6_GOTPCRELX
        | R_X86_64_GOT32
        | R_X86_64_GOT64
        | R_X86_64_GOTPCREL64
        | R_X86_64_GOTPLT64 => out.import(global, ImportKind::Got),
        R_X86_64_PC32 | R_X86_64_PC64 | R_X86_64_PC16 | R_X86_64_PC8 | R_X86_64_GOTOFF64
            if s.shared() || loader_weak(s.cx, s.flags) =>
        {
            // Absolute symbols select this full path; keep the preemption check.
            bald_elf_error_policy::report(
                s.cx.common.report_errors.filter(|_| s.cx.common.lld),
                s.cx.common.lld,
                direct_binding_error(s.cx, s.rela),
            )?;
            out.import(global, ImportKind::AbsRef);
        }
        R_X86_64_GOTOFF64 => out.import(global, ImportKind::Direct),
        R_X86_64_GOTTPOFF
        | R_X86_64_CODE_4_GOTTPOFF
        | R_X86_64_CODE_5_GOTTPOFF
        | R_X86_64_CODE_6_GOTTPOFF
        | R_X86_64_TLSGD
        | R_X86_64_GOTPC32_TLSDESC
        | R_X86_64_CODE_4_GOTPC32_TLSDESC
        | R_X86_64_CODE_5_GOTPC32_TLSDESC
        | R_X86_64_CODE_6_GOTPC32_TLSDESC => out.import(global, ImportKind::Tls),
        R_X86_64_TLSLD | R_X86_64_DTPOFF32 | R_X86_64_DTPOFF64
            if s.shared() && (s.flags & GF_DYNAMIC == 0 || unresolved_weak(s.cx, global)) => {}
        R_X86_64_TLSLD | R_X86_64_TPOFF32 | R_X86_64_TPOFF64 | R_X86_64_DTPOFF32 | R_X86_64_DTPOFF64
            if !s.shared() && s.flags & GF_DYNAMIC == 0 => {}
        R_X86_64_TPOFF32 | R_X86_64_TPOFF64
            if !s.shared() && (!s.cx.common.lld || !s.cx.common.pic) && s.flags & GF_UNDEFINED_WEAK != 0 => {}
        R_X86_64_TLSLD | R_X86_64_TPOFF32 | R_X86_64_TPOFF64 | R_X86_64_DTPOFF32 | R_X86_64_DTPOFF64 => {
            return Err(unsupported_imported_tls(s.cx.obj, s.rela));
        }
        R_X86_64_NONE | R_X86_64_TLSDESC_CALL => {}
        R_X86_64_PLT32 | R_X86_64_PLTOFF64 if s.flags & bald_reloc_scan::GF_RELAXABLE == 0 => {
            out.import(global, ImportKind::PltCall)
        }
        R_X86_64_PLT32 | R_X86_64_PLTOFF64 => {}
        R_X86_64_64 if s.shared() || section.writable => out.import(global, ImportKind::AbsRef),
        R_X86_64_64 if s.flags & GF_DYNAMIC != 0 && nocopy_object_word(s.cx.common, global) => {
            nocopy_word(out, global);
        }
        R_X86_64_64 | R_X86_64_32 | R_X86_64_32S => {
            out.import(global, ImportKind::AbsRef);
            out.import(global, ImportKind::Direct);
        }
        _ => out.import(global, ImportKind::Direct),
    }
    Ok(())
}

/// Scan only calls that an executable's GD/LD relaxation will remove.
/// Check the instruction sequence and the relocation that resolves its call.
#[inline(never)]
fn scan_tls_call(
    cx: &FileCx<'_>,
    rela: &Rela,
    section: &X86Section<'_>,
    next: Option<&Rela>,
    out: &mut Demands,
) -> Result<usize> {
    let si = rela.sym() as usize;
    let gidx = cx.global(si);
    let s = Full {
        cx,
        rela,
        rtype: rela.rtype(),
        si,
        gidx,
        flags: gidx.map_or(0, |global| cx.global_flags[global.index()]),
    };
    if let Some(global) = s.interposable() {
        record_interposable_import(s, section, global, out, None)?;
    }
    let bytes = section.bytes;
    let (distance, large, indirect) = if s.rtype == R_X86_64_TLSGD {
        match tlsgd_form(bytes, s.rela.r_offset) {
            Some(bald_reloc_scan::GdForm::Small) => (8, false, bytes[s.rela.r_offset as usize + 7] == 0x15),
            Some(bald_reloc_scan::GdForm::Large) => (6, true, false),
            None => bail!(
                "{}: unrecognized TLSGD code sequence for {} (cannot relax)",
                s.cx.obj.name,
                symbol_name(s.cx.obj, s.rela)
            ),
        }
    } else {
        debug_assert_eq!(s.rtype, R_X86_64_TLSLD);
        match tlsld_form(bytes, s.rela.r_offset) {
            Some(bald_reloc_scan::LdForm::Direct) => (5, false, false),
            Some(bald_reloc_scan::LdForm::Indirect) => (6, false, true),
            Some(bald_reloc_scan::LdForm::Large) => (6, true, false),
            None => bail!("{}: unrecognized TLSLD code sequence (cannot relax to LE)", s.cx.obj.name),
        }
    };
    let valid = next.is_some_and(|next| {
        let kind = if large {
            next.rtype() == R_X86_64_PLTOFF64
        } else if indirect {
            matches!(next.rtype(), R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX)
        } else {
            matches!(next.rtype(), R_X86_64_PC32 | R_X86_64_PLT32)
        };
        kind && next.r_offset == s.rela.r_offset + distance
            && next.r_addend == if large { 0 } else { -4 }
            && s.cx
                .obj
                .symbols
                .get(next.sym() as usize)
                .is_some_and(|symbol| s.cx.obj.sym_name(symbol) == b"__tls_get_addr")
    });
    if !valid {
        bail!("{}: {} has no matching __tls_get_addr resolver relocation", s.cx.obj.name, rtype_name(s.rtype));
    }
    if s.rtype == R_X86_64_TLSGD && (s.shared() || s.interposable().is_some()) {
        out.got.push(GotEntry::TpOff(s.got_target()));
    }
    Ok(1)
}

/// A relocation on the full path, rebuilt from the loop's `Site` there and
/// only there: passing the `Site` itself to these helpers would make every
/// relocation, on the fast path too, spill it to the stack.
#[derive(Clone, Copy)]
struct Full<'a> {
    cx: &'a FileCx<'a>,
    rela: &'a Rela,
    rtype: u32,
    si: usize,
    gidx: Option<GlobalId>,
    flags: u8,
}

impl Full<'_> {
    #[inline(always)]
    fn shared(&self) -> bool {
        self.cx.shared
    }

    #[inline(always)]
    fn interposable(&self) -> Option<GlobalId> {
        self.gidx.filter(|_| {
            self.flags & GF_INTERPOSABLE != 0
                && (self.flags & bald_reloc_scan::GF_IFUNC == 0 || self.rtype == R_X86_64_64)
        })
    }

    #[inline(always)]
    fn got_target(&self) -> GotTarget {
        target_of(self.gidx, InputSymbolId::new(self.cx.file, SymbolId::from_u32(self.rela.sym())))
    }
}

impl X86<'_> {
    /// Keep slots for disabled relaxation, non-PIC absolute symbols, or far targets.
    #[cold]
    #[inline(never)]
    fn keeps_slot(&self, s: Full<'_>) -> bool {
        let pic = self.options.pie || s.shared();
        !self.options.relax
            || (!pic
                && match s.gidx {
                    Some(_) => absolute_global(s.flags),
                    None => s.cx.obj.symbols[s.si].is_abs(),
                })
            || (self.options.far_got).is_some_and(|far| far.contains(&s.got_target()))
    }

    /// The classes that may need a GOT slot, a TLS rewrite or a PIE check.
    #[inline(always)]
    fn full(
        &self,
        s: Full<'_>,
        section: &X86Section<'_>,
        out: &mut Demands,
        site: Option<SectionRelocationId>,
    ) -> Result<usize> {
        if s.shared() && matches!(s.rtype, R_X86_64_TPOFF32 | R_X86_64_TPOFF64) {
            shared_local_exec(s.cx.obj, s.rela, s.cx.common.report_errors, s.cx.common.lld)?;
            return Ok(0);
        }
        if self.reject_pie_absolute(s)? {
            if let Some(global) = s.gidx {
                out.import(global, ImportKind::AbsRef);
            }
            return Ok(0);
        }
        if !s.shared()
            && !s.cx.common.lld
            && section.executable
            && s.flags & GF_UNDEFINED_WEAK != 0
            && matches!(s.rtype, R_X86_64_64 | R_X86_64_32 | R_X86_64_32S | R_X86_64_PC64)
            && let Some(global) = s.gidx
        {
            out.import(global, ImportKind::WeakCodeZero);
            return Ok(0);
        }
        if self.options.pie
            && matches!(
                s.rtype,
                R_X86_64_PC32
                    | R_X86_64_PLT32
                    | R_X86_64_PC64
                    | R_X86_64_PC16
                    | R_X86_64_PC8
                    | R_X86_64_GOTOFF64
                    | R_X86_64_PLTOFF64
            )
            && match s.gidx {
                Some(_) => absolute_global(s.flags),
                None => s.cx.obj.symbols.get(s.si).is_some_and(|sym| sym.is_abs()),
            }
        {
            bald_elf_error_policy::report(
                s.cx.common.report_errors.filter(|_| s.cx.common.lld),
                s.cx.common.lld,
                absolute_pc_error(rtype_name, s.cx.obj, s.rtype, s.si),
            )?;
        }
        if s.rtype == R_X86_64_PC64
            && let Some(global) = s.gidx
            && s.cx.x86_pc64_uses_plt(&self.options, global)
        {
            out.import(global, ImportKind::PltCall);
            return Ok(0);
        }
        if let Some(global) = s.interposable() {
            record_interposable_import(s, section, global, out, site)?;
        }
        self.record_got_need(s, section, out)
    }

    #[inline(always)]
    fn reject_pie_absolute(&self, s: Full<'_>) -> Result<bool> {
        if !self.options.pie || !matches!(s.rtype, R_X86_64_32 | R_X86_64_32S | R_X86_64_16 | R_X86_64_8) {
            return Ok(false);
        }
        let obj = s.cx.obj;
        // Copies/PLTs, preemptible exports and loader-bound weak values move;
        // narrow PIC fields cannot represent these addresses.
        let base_relative = match s.gidx {
            Some(_) => {
                s.flags & (GF_BASE_REL | GF_DYNAMIC) != 0
                    || s.shared() && s.flags & GF_INTERPOSABLE != 0
                    || s.flags & GF_UNDEFINED_WEAK != 0 && (!s.cx.common.lld || s.flags & GF_INTERPOSABLE != 0)
            }
            None => {
                s.si < obj.first_global && s.si < obj.symbols.len() && {
                    let symbol = &obj.symbols[s.si];
                    !symbol.is_undef() && !symbol.is_abs()
                }
            }
        };
        // GNU ld refuses even absolute constants in these narrow PIC fields.
        if base_relative || !s.cx.common.lld && matches!(s.rtype, R_X86_64_16 | R_X86_64_8) {
            bald_elf_error_policy::report(
                s.cx.common.report_errors.filter(|_| s.cx.common.lld),
                s.cx.common.lld,
                anyhow::anyhow!(
                    "{}: absolute relocation {} against `{}` cannot be used in a \
                 position-independent output (recompile with -fPIC or -fPIE)",
                    obj.name,
                    rtype_name(s.rtype),
                    symbol_name(obj, s.rela)
                ),
            )?;
            return Ok(true);
        }
        Ok(false)
    }

    #[inline(always)]
    fn scan_tls_need(&self, s: Full<'_>, section: &X86Section<'_>, out: &mut Demands) -> Result<Option<usize>> {
        let relocation = s.rela;
        let obj = s.cx.obj;
        let shared = s.shared();
        let interposable = s.interposable().is_some();
        let initial_exec = self.options.initial_exec.is_some_and(|targets| targets.contains(&s.got_target()));
        match s.rtype {
            // An executable's load of a local thread-local's TP offset needs
            // no slot: the apply pass writes the constant into the rewritten
            // instruction (the same predicate decides both).
            R_X86_64_GOTTPOFF | R_X86_64_CODE_4_GOTTPOFF
                if !shared
                    && !interposable
                    && gottpoff_relaxable(s.rtype, section.bytes, relocation.r_offset).is_some() => {}
            R_X86_64_GOTTPOFF | R_X86_64_CODE_4_GOTTPOFF | R_X86_64_CODE_5_GOTTPOFF | R_X86_64_CODE_6_GOTTPOFF => {
                out.got.push(GotEntry::TpOff(s.got_target()))
            }
            // Executable GD/LD uses scan_tls_call before the full path.
            R_X86_64_TLSGD => {
                debug_assert!(shared);
                out.got.push(GotEntry::TlsIndex(s.got_target()));
            }
            R_X86_64_TLSLD => {
                debug_assert!(shared);
                out.got.push(GotEntry::TlsLdIndex);
            }
            R_X86_64_GOTPC32_TLSDESC
            | R_X86_64_CODE_4_GOTPC32_TLSDESC
            | R_X86_64_CODE_5_GOTPC32_TLSDESC
            | R_X86_64_CODE_6_GOTPC32_TLSDESC
                if shared && !initial_exec =>
            {
                out.got.push(GotEntry::TlsDesc(s.got_target()));
            }
            // EVEX-encoded descriptors have no executable rewrite, in mold
            // or here: the instruction cannot become a plain `mov`.
            R_X86_64_CODE_5_GOTPC32_TLSDESC | R_X86_64_CODE_6_GOTPC32_TLSDESC => {
                bail!("{}: {} cannot be relaxed in an executable", obj.name, rtype_name(s.rtype))
            }
            R_X86_64_GOTPC32_TLSDESC | R_X86_64_CODE_4_GOTPC32_TLSDESC => {
                let apx = s.rtype == R_X86_64_CODE_4_GOTPC32_TLSDESC;
                if !tlsdesc_relaxable(section.bytes, relocation.r_offset, apx) {
                    bail!(
                        "{}: unrecognized TLSDESC code sequence for {} (cannot relax)",
                        obj.name,
                        symbol_name(obj, relocation)
                    );
                }
                if interposable || initial_exec {
                    out.got.push(GotEntry::TpOff(s.got_target()));
                }
            }
            R_X86_64_TLSDESC_CALL => {
                let offset = relocation.r_offset as usize;
                if (!shared || initial_exec)
                    && (offset + 2 > section.bytes.len() || section.bytes[offset..offset + 2] != [0xff, 0x10])
                {
                    bail!("{}: unrecognized TLSDESC call (expected `call *(%rax)`)", obj.name);
                }
            }
            _ => return Ok(None),
        }
        Ok(Some(0))
    }

    #[inline(always)]
    fn record_got_need(&self, s: Full<'_>, section: &X86Section<'_>, out: &mut Demands) -> Result<usize> {
        let relocation = s.rela;
        let obj = s.cx.obj;
        // The IPLT already owns a loader-filled address slot for an IFUNC.
        // In PIC, every GOT reference must load that resolver result.
        if s.cx.common.has_ifuncs
            && !s.cx.common.lld
            && (self.options.pie || s.shared())
            && ifunc_target(
                obj,
                s.cx.global_flags,
                s.gidx,
                InputSymbolId::new(s.cx.file, SymbolId::from_u32(s.rela.sym())),
            )
            .is_some()
            && matches!(
                s.rtype,
                R_X86_64_GOT32
                    | R_X86_64_GOT64
                    | R_X86_64_GOTPCREL64
                    | R_X86_64_GOTPLT64
                    | R_X86_64_GOTPCREL
                    | R_X86_64_GOTPCRELX
                    | R_X86_64_REX_GOTPCRELX
                    | R_X86_64_CODE_4_GOTPCRELX
                    | R_X86_64_CODE_5_GOTPCRELX
                    | R_X86_64_CODE_6_GOTPCRELX
            )
        {
            return Ok(0);
        }
        match s.rtype {
            R_X86_64_TPOFF32 | R_X86_64_TPOFF64 if s.shared() => bail!(
                "{}: local-exec TLS access against `{}` cannot be used in a shared \
                 library (recompile with -fPIC)",
                obj.name,
                symbol_name(obj, relocation)
            ),
            R_X86_64_NONE | R_X86_64_64 | R_X86_64_PC32 | R_X86_64_PLT32 | R_X86_64_32 | R_X86_64_32S | R_X86_64_16
            | R_X86_64_PC16 | R_X86_64_8 | R_X86_64_PC8 | R_X86_64_PC64 | R_X86_64_GOTPC32 | R_X86_64_GOTPC64
            | R_X86_64_GOTOFF64 | R_X86_64_PLTOFF64 | R_X86_64_TPOFF32 | R_X86_64_TPOFF64 | R_X86_64_DTPOFF32
            | R_X86_64_DTPOFF64 => Ok(0),
            R_X86_64_GOT32 | R_X86_64_GOT64 | R_X86_64_GOTPCREL64 | R_X86_64_GOTPLT64 => {
                out.got.push(GotEntry::Addr(s.got_target()));
                Ok(0)
            }
            relocation_type @ (R_X86_64_GOTPCREL
            | R_X86_64_GOTPCRELX
            | R_X86_64_REX_GOTPCRELX
            | R_X86_64_CODE_4_GOTPCRELX
            | R_X86_64_CODE_5_GOTPCRELX
            | R_X86_64_CODE_6_GOTPCRELX) => {
                out.relaxable_got = true;
                // Legacy GOTPCREL relaxes as GNU ld and Wild relax it, in LLD
                // mode too: rustc emits it for every call to another crate, and
                // keeping each target's slot cost Zed 500k GOT slots and as many
                // load-time relocations. `classify_gotpcrel` accepts only
                // complete call and mov forms in executable sections.
                let relaxable = (s.gidx.is_some() || s.si < obj.first_global)
                    && gotpcrel_relaxable(
                        s.gidx.map(|_| s.flags),
                        &obj.symbols[s.si],
                        self.options.pie || s.shared(),
                        s.cx.common.has_ifuncs,
                    );
                let form = if relaxable {
                    classify_gotpcrel_for(
                        relocation_type,
                        section.bytes,
                        relocation.r_offset,
                        relocation.r_addend,
                        section.executable,
                        s.cx.common.lld,
                    )
                } else {
                    GotUse::Slot
                };
                if form == GotUse::Slot
                    || matches!(form, GotUse::RelaxAluToImmediate | GotUse::RelaxAlu32ToImmediate)
                        && (self.options.pie || s.shared())
                    || (self.options.keep_slots && self.keeps_slot(s))
                {
                    out.got.push(GotEntry::Addr(s.got_target()));
                }
                Ok(0)
            }
            _ => match self.scan_tls_need(s, section, out)? {
                Some(consumed) => Ok(consumed),
                None => Err(unsupported_relocation(s.cx.obj, relocation)),
            },
        }
    }
}

pub fn scan_file_x86_64(
    inputs: &ScanCommonInputs<'_>,
    options: X86ScanOptions<'_>,
    file: FileId,
    object: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let cx = FileCx::new(inputs, file, object);
    // A local absolute symbol (`.set`) is checked in this file's PIC scan
    // too. Every object has an absolute STT_FILE, which nothing relocates
    // against: a nonzero one, which no assembler writes, is a symbol too.
    let has_absolute = options.has_absolute
        || options.pie
            && object.symbols[..object.first_global.min(object.symbols.len())]
                .iter()
                .any(|sym| sym.is_abs() && (sym.sym_type() != STT_FILE || sym.st_value != 0));
    let scan = X86 {
        placements,
        options,
        classes: &RCLASS[options.pie as usize][inputs.shared as usize]
            [(options.has_interposable || inputs.has_ifuncs || has_absolute && options.pie) as usize]
            [options.no_reloc_overflow as usize][has_absolute as usize],
    };
    // A fully static link has no interposable symbol, so no scan can record
    // an import: only then is the repeat filter worth its table.
    let new_demands = || {
        let mut demands = Demands::new();
        if options.has_interposable {
            demands.filter_imports();
        }
        demands
    };
    let ranges = split_sections(object, placements);
    if ranges.len() <= 1 {
        let mut demands = new_demands();
        scan_sections(&mut { scan }, &cx, placements, 0..placements.len(), &mut demands)?;
        return Ok(demands.finish());
    }
    // A single large object's section ranges scan in parallel; their demands
    // concatenate in section order, so `finish`'s first-occurrence dedup gives
    // the serial result.
    let parts = ranges
        .into_par_iter()
        .map(|sections| {
            let mut demands = new_demands();
            scan_sections(&mut { scan }, &cx, placements, sections, &mut demands)?;
            Ok(demands)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut demands = new_demands();
    for part in parts {
        demands.extend(part);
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
        .fold(0u64, |total, (index, placement)| total.saturating_add(weight(index, placement)));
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
