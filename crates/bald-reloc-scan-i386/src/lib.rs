//! i386 relocation demand scan.

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_types::{
    R_386_8, R_386_16, R_386_32, R_386_32PLT, R_386_GOT32, R_386_GOT32X, R_386_GOTOFF, R_386_GOTPC,
    R_386_NONE, R_386_PC8, R_386_PC16, R_386_PC32, R_386_PLT32, R_386_SIZE32, R_386_TLS_DESC_CALL,
    R_386_TLS_GD, R_386_TLS_GD_32, R_386_TLS_GD_CALL, R_386_TLS_GD_POP, R_386_TLS_GD_PUSH,
    R_386_TLS_GOTDESC, R_386_TLS_GOTIE, R_386_TLS_IE, R_386_TLS_IE_32, R_386_TLS_LDM,
    R_386_TLS_LDM_32, R_386_TLS_LDM_CALL, R_386_TLS_LDM_POP, R_386_TLS_LDM_PUSH, R_386_TLS_LDO_32,
    R_386_TLS_LE, R_386_TLS_LE_32, SHF_WRITE,
};
use bald_got_types::GotEntry;
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::ImportKind;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{
    GF_UNDEFINED_WEAK, ScanInputs, ScanResult, ifunc_target, scan_eh_frame_absolute,
};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{FileCx, Ifunc, RelocScan, Site, scan_file};

/// i386 relocation scan: what each relocation needs from the link — a GOT
/// slot, a PLT entry, a dynamic relocation — and a refusal, by name, for
/// every type bald's 32-bit target does not carry out.
///
/// The refusal is the point. A relocation type this pass lets through is a
/// relocation the writer has to get right, and an i386 image with a
/// mis-applied GOT reference is a program that runs until it does not.
pub fn scan_file_i386(
    context: &ScanInputs<'_>,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    scan_file(&mut I386, &context.common, file_idx, obj, placements)
}

struct I386;

/// The refusal for an `R_386_16`/`R_386_8` in PIC output, out of line so
/// the scan loop keeps its `Site` in registers.
#[cold]
#[inline(never)]
fn narrow_pic_error(obj: &ObjectFile, rtype: u32, si: usize) -> anyhow::Error {
    bald_reloc_scan::pic_error(
        bald_elf_i386::rtype_name,
        obj,
        rtype,
        si,
        "cannot be used in a position-independent output",
    )
}

#[cold]
#[inline(never)]
fn relative_ifunc_error(s: Site<'_>, rtype: u32) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{}: relocation {} against STT_GNU_IFUNC symbol `{}` isn't supported in a \
         position-independent output",
        s.cx.obj.name,
        bald_elf_i386::rtype_name(rtype),
        s.symbol_name()
    ))
}

impl RelocScan for I386 {
    type Class = u32;
    /// Whether the section is writable: an absolute word there to an
    /// import stays a symbolic dynamic relocation.
    type Section<'a> = bool;

    // Debug sections are not scanned: a reference from one needs nothing
    // from the link, and a PC-relative one there is no PIC hazard.
    const DEBUG: bool = false;
    // A reference to an STT_GNU_IFUNC symbol resolves to a canonical .iplt
    // stub whose .igot slot the resolver fills.
    const IFUNC: Ifunc = Ifunc::CollectAllocated;

    #[inline(always)]
    fn section(&self, cx: &FileCx<'_>, shndx: usize, _: &Relocations<'_>) -> Result<bool> {
        Ok(cx.obj.sections[shndx].sh_flags & SHF_WRITE != 0)
    }

    #[inline(always)]
    fn classify(&self, _: &FileCx<'_>, rela: &Rela, _: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        Ok(Some(rtype))
    }

    /// An absolute address baked into allocated data: base-relative in a
    /// PIC image (R_386_RELATIVE), symbolic when it names an import.
    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        rtype == R_386_32
    }

    #[inline(always)]
    fn scan(
        &mut self,
        rtype: u32,
        s: &Site<'_>,
        writable: &mut bool,
        out: &mut Demands,
    ) -> Result<usize> {
        let shared = s.shared();
        match rtype {
            R_386_NONE | R_386_GOTPC | R_386_TLS_LDO_32 => {}
            // A thread-local's offset from the thread pointer is known only
            // in an executable: a library's TLS block goes wherever the
            // loader puts it. lld refuses these; GNU ld would emit a
            // dynamic R_386_TLS_TPOFF for the code to read.
            R_386_TLS_LE | R_386_TLS_LE_32 if shared => {
                return Err(bald_reloc_scan::pic_error(
                    bald_elf_i386::rtype_name,
                    s.cx.obj,
                    rtype,
                    s.si(),
                    "cannot be used with -shared",
                ));
            }
            R_386_TLS_LE | R_386_TLS_LE_32 => s.local_exec(bald_elf_i386::rtype_name)?,
            // A PC- or GOT-relative address of this image's own IFUNC can
            // only be its `.iplt` stub, which in a PIC image jumps through
            // %ebx, so its words take the resolver's answer instead and the
            // two would differ: refused, as by GNU ld.
            R_386_GOTOFF | R_386_PC32 | R_386_PC16 | R_386_PC8
                if s.cx.common.pic
                    && ifunc_target(s.cx.obj, s.cx.global_flags, s.gidx(), s.target())
                        .is_some() =>
            {
                return Err(relative_ifunc_error(*s, rtype));
            }
            R_386_SIZE32 => out.size_word(s),
            // Non-PIC code's call to, or address of, a library's function in
            // a PIE: the PLT entry jumps through %ebx, which such code does
            // not set up, so the loader fills the word (a dynamic
            // R_386_PC32, a text relocation in code), as GNU ld and lld do.
            R_386_PC32
                if s.cx.common.pic
                    && !shared
                    && let Some(g) = s.dso()
                    && bald_reloc_scan::dynamic_pc32(s.cx.common.resolution, g) =>
            {
                out.loader_word(s, g);
            }
            // A shared library's R_386_PC32 to a symbol the loader may bind
            // elsewhere: the loader fills it (a dynamic R_386_PC32), as GNU
            // ld and lld do. In read-only bytes that is a text relocation,
            // refused under -z text (lld's default).
            R_386_PC32
                if shared
                    && s.alloc
                    && let Some(g) = s.interposable()
                    && s.cx.global_flags[g.index()] & GF_UNDEFINED_WEAK == 0 =>
            {
                out.loader_word(s, g);
            }
            // Relative to the PC, or to the GOT, which moves with the image
            // the same way. A PIC image cannot reach an absolute symbol
            // like this, nor a shared library a preemptible one through a
            // field no dynamic relocation fills (lld refuses both); an
            // executable gets a canonical PLT or a copy for an import.
            R_386_PC32
                if !shared
                    && !s.cx.common.lld
                    && s.cx.common.no_copy_reloc
                    && let Some(g) = s.dso()
                    && !bald_reloc_scan::dynamic_pc32(s.cx.common.resolution, g) =>
            {
                out.loader_word(s, g);
            }
            R_386_PC32 | R_386_PC16 | R_386_PC8 | R_386_GOTOFF => {
                out.pc_relative(s, bald_elf_i386::rtype_name)?;
            }
            // An absolute word naming an import or a preemptible export.
            // The loader binds it by name (a symbolic R_386_32) in a PIC
            // image, whose PLT entries are %ebx-relative and so no address
            // another module can call, and in writable data, as GNU ld
            // does. Only an executable's read-only reference takes the
            // linker's own address for an import: a canonical PLT entry
            // for a function, a copy for data.
            R_386_32 => {
                if s.cx.common.pic
                    || *writable
                    || (!s.cx.common.lld
                        && s.cx.common.no_copy_reloc
                        && s.dso().is_some_and(|g| {
                            !bald_reloc_scan::dynamic_pc32(s.cx.common.resolution, g)
                        }))
                {
                    out.absolute_word(s);
                } else if let Some(g) = s.dso() {
                    out.import(g, ImportKind::Direct);
                    out.import(g, ImportKind::AbsRef);
                }
            }
            // No dynamic relocation fills a narrow absolute field, so a PIC
            // image cannot point one at anything that moves (lld: "cannot be
            // used against local symbol").
            R_386_16 | R_386_8 => {
                if s.cx.common.pic && s.moves() {
                    return Err(narrow_pic_error(s.cx.obj, rtype, s.si()));
                }
                if let Some(g) = s.dso() {
                    out.import(g, ImportKind::Direct);
                }
            }
            // A call through the PLT: an import, or an export of this
            // library that the loader may interpose.
            R_386_PLT32 => {
                s.not_absolute(bald_elf_i386::rtype_name)?;
                out.call(s);
            }
            R_386_32PLT => out.call(s),
            // Without a base register (`movl foo@GOT, %eax`) the field is
            // the slot's absolute address, which a PIC image does not have.
            R_386_GOT32 | R_386_GOT32X => {
                if s.cx.common.pic
                    && !bald_elf_i386::got32_has_base(s.section_bytes()?, s.rela.r_offset)
                {
                    return Err(bald_reloc_scan::pic_error(
                        bald_elf_i386::rtype_name,
                        s.cx.obj,
                        rtype,
                        s.si(),
                        "without a base register cannot be used in a position-independent output",
                    ));
                }
                out.got_address(s)
            }
            // Initial-exec: a GOT slot holding the TP-relative offset,
            // filled by the loader for an imported thread-local. `@indntpoff`
            // names the slot by its absolute address, which a PIC image has
            // not got: an executable's own thread-local relaxes to
            // local-exec instead (GNU ld and lld), and lld refuses the rest.
            R_386_TLS_IE if !shared && s.interposable().is_none() => {}
            R_386_TLS_IE if s.cx.common.pic => {
                return Err(bald_reloc_scan::pic_error(
                    bald_elf_i386::rtype_name,
                    s.cx.obj,
                    rtype,
                    s.si(),
                    "cannot be used in a position-independent output",
                ));
            }
            R_386_TLS_IE | R_386_TLS_GOTIE => out.tp_offset(s),
            // `@gottpoff`: code subtracts the slot from the thread pointer,
            // so it holds the offset negated.
            R_386_TLS_IE_32 => out.slot(
                GotEntry::NegTpOff(s.got_target()),
                s.interposable(),
                ImportKind::Tls,
            ),
            // General dynamic: a two-word tls_index the loader fills,
            // read by __tls_get_addr.
            // An executable relaxes a local thread-local's sequence (and
            // any LD sequence) to local-exec: no slot, no call — and the
            // `___tls_get_addr` call that follows is gone. An imported
            // thread-local's GD sequence relaxes to initial-exec instead
            // (GNU ld and lld): a slot of the negated TP offset.
            // A weak undefined thread-local the loader may still supply keeps
            // its call: no TP offset exists until something defines it.
            R_386_TLS_GD | R_386_TLS_LDM
                if !shared
                    && (rtype == R_386_TLS_LDM
                        || s.interposable().is_none_or(|g| {
                            s.cx.global_flags[g.index()] & GF_UNDEFINED_WEAK == 0
                        }))
                    && bald_i386_tls::relaxable(
                        s.section_bytes()?,
                        s.relas,
                        s.index,
                        |symbol| {
                            s.cx.obj.symbols.get(symbol as usize).is_some_and(|symbol| {
                                let name = s.cx.obj.sym_name_tail(symbol);
                                name.starts_with(b"___tls_get_addr\0")
                                    || name.starts_with(b"___tls_get_addr@")
                            })
                        },
                    )
                    .is_some() =>
            {
                if rtype == R_386_TLS_GD && s.interposable().is_some() {
                    out.slot(
                        GotEntry::NegTpOff(s.got_target()),
                        s.interposable(),
                        ImportKind::Tls,
                    );
                }
                return Ok(1);
            }
            R_386_TLS_GD | R_386_TLS_GD_32 => out.tls_index(s),
            // Local dynamic: one tls_index for the module.
            R_386_TLS_LDM | R_386_TLS_LDM_32 => out.got.push(GotEntry::TlsLdIndex),
            // TLS descriptors (`-mtls-dialect=gnu2`): a two-word descriptor
            // the loader fills (R_386_TLS_DESC). An executable relaxes the
            // sequence, as GNU ld and lld do: to initial-exec, a slot of the
            // TP offset, for an import; to local-exec, no slot, for its own.
            R_386_TLS_GOTDESC if shared => out.slot(
                GotEntry::TlsDesc(s.got_target()),
                s.interposable(),
                ImportKind::Tls,
            ),
            R_386_TLS_GOTDESC if s.interposable().is_some() => out.tp_offset(s),
            R_386_TLS_GOTDESC => {}
            // The pieces of the GD/LD/TLSDESC call sequences that carry no
            // value of their own.
            R_386_TLS_GD_PUSH | R_386_TLS_GD_CALL | R_386_TLS_GD_POP | R_386_TLS_LDM_PUSH
            | R_386_TLS_LDM_CALL | R_386_TLS_LDM_POP | R_386_TLS_DESC_CALL => {}
            other => {
                return Err(bald_error::unsupported(format!(
                    "{}: {} is not implemented for i386",
                    s.cx.obj.name,
                    bald_elf_i386::rtype_name(other)
                )));
            }
        }
        Ok(0)
    }

    /// A non-PIC object's frames name their personality routine with an
    /// absolute word: an executable gives an imported one its own address.
    #[inline]
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame_absolute(
            cx.common,
            cx.common.pic,
            cx.obj,
            cx.file,
            shndx,
            R_386_32,
            &mut out.imports,
        )
    }
}
