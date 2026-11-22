//! What a file's relocations need from the link, as the scan collects it,
//! and the shapes of demand most targets share.
use crate::Site;
use anyhow::Result;
use bald_elf_types::{self as elf, SHF_WRITE};
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{GlobalId, SectionRelocationId};
use bald_layout_types::ImportKind;
use bald_reloc_scan::{ScanResult, TlsForm, import_filter::ImportFilter, pic_error, readonly_word_import, tls_form};
/// One file's demands, in relocation order.
#[allow(clippy::box_collection, reason = "an absent list is one pointer, keeping the asserted size")]
pub struct Demands {
    pub(crate) gnu_hidden_calls: Option<Box<Vec<(GlobalId, bald_input_types::InputSymbolId, bool)>>>,
    pub got: Vec<GotEntry>,
    pub gnu_relaxed_got: Option<Box<Vec<GlobalId>>>,
    pub relaxable_got: bool,
    pub narrow_got: bool,
    pub ifunc_targets: Vec<GotTarget>,
    pub(crate) canonical_ifuncs: Option<Box<Vec<GotTarget>>>,
    pub imports: Vec<(GlobalId, ImportKind)>,
    pub absolute: Vec<SectionRelocationId>,
    pub has_auth_data: bool,
    pub has_pc_relative_imports: bool,
    /// ppc64: a Power10 call goes through the PLT (`ScanResult::notoc_plt`).
    pub notoc_plt: bool,
    /// ppc64: a TOC-relative reference (`ScanResult::toc_base`).
    pub toc_base: bool,
    /// Imports a relaxation consumed (`ScanResult::relaxed_imports`).
    pub relaxed_imports: Vec<GlobalId>,
    filter: ImportFilter,
}
#[cfg(target_pointer_width = "64")]
const _: [(); 1184] = [(); std::mem::size_of::<Demands>()];
impl Default for Demands {
    fn default() -> Self {
        Self::new()
    }
}
impl Demands {
    #[inline(always)]
    pub fn new() -> Self {
        Demands {
            gnu_hidden_calls: None,
            got: Vec::new(),
            gnu_relaxed_got: None,
            relaxable_got: false,
            narrow_got: false,
            ifunc_targets: Vec::new(),
            canonical_ifuncs: None,
            imports: Vec::new(),
            absolute: Vec::new(),
            has_auth_data: false,
            has_pc_relative_imports: false,
            notoc_plt: false,
            toc_base: false,
            relaxed_imports: Vec::new(),
            filter: ImportFilter::off(),
        }
    }
    /// Suppress repeated imports; collisions only let a duplicate through.
    #[inline(always)]
    pub fn filter_imports(&mut self) {
        self.filter.enable();
    }
    pub fn extend(&mut self, other: Demands) {
        self.got.extend(other.got);
        if let Some(targets) = other.gnu_relaxed_got {
            self.gnu_relaxed_got.get_or_insert_with(Default::default).extend(*targets);
        }
        self.relaxable_got |= other.relaxable_got;
        self.narrow_got |= other.narrow_got;
        self.ifunc_targets.extend(other.ifunc_targets);
        if let Some(targets) = other.canonical_ifuncs {
            self.canonical_ifuncs.get_or_insert_with(Default::default).extend(*targets);
        }
        self.imports.extend(other.imports);
        self.absolute.extend(other.absolute);
        self.has_auth_data |= other.has_auth_data;
        self.has_pc_relative_imports |= other.has_pc_relative_imports;
        self.notoc_plt |= other.notoc_plt;
        self.toc_base |= other.toc_base;
        self.relaxed_imports.extend(other.relaxed_imports);
        if let Some(calls) = other.gnu_hidden_calls {
            self.gnu_hidden_calls.get_or_insert_with(Default::default).extend(*calls);
        }
    }
    /// The file's result, with repeats dropped.
    #[inline(always)]
    pub fn finish(self) -> ScanResult {
        ScanResult {
            gnu_hidden_calls: self.gnu_hidden_calls,
            got: self.got,
            gnu_relaxed_got: self.gnu_relaxed_got,
            deferred_global_addresses: false,
            relaxable_got: self.relaxable_got,
            narrow_got: self.narrow_got,
            ifunc_targets: self.ifunc_targets,
            canonical_ifuncs: self.canonical_ifuncs,
            imports: self.imports,
            absolute_sites: self.absolute,
            has_auth_data: self.has_auth_data,
            has_pc_relative_imports: self.has_pc_relative_imports,
            i386_tls_models: 0,
            notoc_plt: self.notoc_plt,
            toc_base: self.toc_base,
            relaxed_imports: self.relaxed_imports,
        }
        .deduped()
    }
    /// Layout's dense namespace can merge ordinary addresses in one pass.
    pub fn finish_for_got_merge(mut self, globals: usize) -> ScanResult {
        let pending = (bald_got_types::bounded_global_prefix(&self.got, globals)
            && self.got.iter().all(|key| matches!(key, GotEntry::Addr(GotTarget::Global(id)) if id.index() < globals)))
        .then(|| std::mem::take(&mut self.got));
        let mut result = self.finish();
        if let Some(got) = pending {
            result.got = got;
            result.deferred_global_addresses = true;
        }
        result
    }
    /// The loader binds `global` for a reference of `kind`.
    #[inline(always)]
    pub fn import(&mut self, global: GlobalId, kind: ImportKind) {
        if self.filter.on {
            let key = ((global.get() as u64) << 4) | kind as u64;
            let slot = (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 57) as usize;
            if self.filter.seen_or_insert(slot, key) {
                return;
            }
        }
        self.imports.push((global, kind));
    }
    /// `import`, for a global that may not be there.
    #[inline(always)]
    pub fn import_if(&mut self, global: Option<GlobalId>, kind: ImportKind) {
        if let Some(global) = global {
            self.import(global, kind);
        }
    }
    /// A GOT slot, loader-bound as `kind` when `bound` names a global.
    #[inline(always)]
    pub fn slot(&mut self, entry: GotEntry, bound: Option<GlobalId>, kind: ImportKind) {
        self.got.push(entry);
        self.import_if(bound, kind);
    }
    /// A symbol's GOT address slot: loader-bound when interposable.
    #[inline(always)]
    pub fn got_address(&mut self, site: &Site<'_>) {
        let bound = site.interposable().filter(|id| {
            site.flags() & (bald_reloc_scan::GF_IFUNC | bald_reloc_scan::GF_RELAXABLE)
                != (bald_reloc_scan::GF_IFUNC | bald_reloc_scan::GF_RELAXABLE)
                // GNU resolves exported protected IFUNC addresses
                // through GLOB_DAT even though calls bind to this image.
                || !site.cx.common.lld && site.shared()
                    && matches!(site.cx.obj.e_machine, bald_elf_types::EM_ARM | bald_elf_types::EM_S390 | bald_elf_types::EM_SPARCV9 | bald_elf_types::EM_LOONGARCH)
                    && site.cx.common.resolution.globals[id.index()].visibility() == 3
        });
        self.slot(GotEntry::Addr(site.got_target()), bound, ImportKind::Got);
    }
    /// A tls_index pair, for a general-dynamic access kept as compiled.
    #[inline(always)]
    pub fn tls_index(&mut self, site: &Site<'_>) {
        self.slot(GotEntry::TlsIndex(site.got_target()), site.interposable(), ImportKind::Tls);
    }
    /// A GOT slot holding the thread-pointer offset (initial-exec).
    #[inline(always)]
    pub fn tp_offset(&mut self, site: &Site<'_>) {
        self.slot(GotEntry::TpOff(site.got_target()), site.interposable(), ImportKind::Tls);
    }
    /// A data address: base-relative in PIC, symbolic when interposable.
    #[inline(always)]
    pub fn absolute_word(&mut self, site: &Site<'_>) {
        self.import_if(site.interposable(), ImportKind::AbsRef);
    }
    /// `absolute_word`, in an executable that may also give an import a
    /// canonical PLT entry or a copy: a word in writable data stays a
    /// symbolic dynamic relocation, as in lld and GNU ld (so a pointer to a
    /// library's protected function equals the library's own), while one
    /// in read-only data, where no dynamic relocation may write, needs the
    /// import's canonical address (Direct).
    #[inline(always)]
    pub fn absolute_word_or_canonical(&mut self, site: &Site<'_>) {
        self.absolute_word(site);
        if !site.shared()
            && !site.cx.common.notext_words
            && let Some(g) = site.dso()
            && site.cx.obj.sections[site.shndx].sh_flags & SHF_WRITE == 0
        {
            self.import(g, readonly_word_import(site.cx.common));
        }
    }
    /// A symbol's size: a dynamic record fills it when loader-bound.
    #[inline(always)]
    pub fn size_word(&mut self, site: &Site<'_>) {
        if let Some(global) = site.interposable().filter(|_| site.alloc) {
            self.absolute.push(SectionRelocationId::from_usize_unchecked(site.shndx, site.index));
            self.import(global, ImportKind::Size);
        }
    }

    /// A loader-filled typed word (an i386 PIE's R_386_PC32 to an imported function).
    #[cold]
    pub fn loader_word(&mut self, site: &Site<'_>, global: GlobalId) {
        self.absolute.push(SectionRelocationId::from_usize_unchecked(site.shndx, site.index));
        self.import(global, ImportKind::AbsRef);
    }

    #[inline(always)]
    pub fn local_call(&mut self, site: &Site<'_>) {
        if site.cx.common.gnu_hidden_calls
            && site.alloc
            && match site.cx.obj.e_machine {
                elf::EM_RISCV => matches!(site.rtype(), elf::R_RISCV_CALL | elf::R_RISCV_CALL_PLT | elf::R_RISCV_PLT32),
                elf::EM_AARCH64 => !matches!(site.rtype(), elf::R_AARCH64_CONDBR19 | elf::R_AARCH64_TSTBR14),
                elf::EM_386 => matches!(site.rtype(), elf::R_386_PLT32 | elf::R_386_32PLT),
                _ => true,
            }
        {
            bald_reloc_scan::record_hidden_call(
                &mut self.gnu_hidden_calls,
                site.cx.common,
                (site.gidx(), site.target()),
            );
        }
    }
    /// A call through the PLT when the loader may interpose.
    #[inline(always)]
    pub fn call(&mut self, site: &Site<'_>) {
        self.local_call(site);
        self.import_if(
            site.interposable().filter(|_| site.flags() & bald_reloc_scan::GF_RELAXABLE == 0),
            ImportKind::PltCall,
        );
    }

    /// A narrow or register-built absolute field cannot slide in a PIC image.
    /// Executable imports need a canonical PLT or copy; `name` diagnoses it.
    #[inline(always)]
    pub fn absolute_field(&mut self, site: &Site<'_>, pic: bool, name: fn(u32) -> String) -> Result<()> {
        if pic && (site.moves() || site.cx.common.lld && site.interposable().is_some()) {
            return Err(pic_error(
                name,
                site.cx.obj,
                site.rtype(),
                site.si(),
                "cannot be used in a position-independent output",
            ));
        }
        if let Some(g) = site.dso() {
            self.import(g, ImportKind::Direct);
            self.import(g, ImportKind::AbsRef);
        } else if site.cx.common.lld
            && let Some(global) = site.interposable()
            && site.flags() & bald_reloc_scan::GF_UNDEFINED_WEAK != 0
        {
            // LLD keeps a live declaration even when its absolute field is zero.
            self.relaxed_imports.push(global);
        }
        Ok(())
    }

    /// A PC-relative reference, or one relative to the GOT, which moves
    /// with the image the same way: an import reached this way from an
    /// executable needs a canonical PLT or a copy; a library cannot reach
    /// an interposable symbol without the GOT, nor a PIC image an absolute
    /// one at all.
    #[inline(always)]
    pub fn pc_relative(&mut self, site: &Site<'_>, name: fn(u32) -> String) -> Result<()> {
        let dso = site.pc_relative_dso(name)?;
        if let Some(global) = dso {
            self.address_import(global);
        }
        Ok(())
    }

    /// An import's canonical PLT or copy address, in first-demand order.
    #[inline(always)]
    pub fn address_import(&mut self, global: GlobalId) {
        if !self.filter.on {
            self.filter_imports();
        }
        self.import(global, ImportKind::Direct);
        self.import(global, ImportKind::AbsRef);
    }

    /// A TLS descriptor sequence's anchor: kept in a shared library,
    /// relaxed in an executable to initial-exec for a thread-local the
    /// loader places and to local-exec otherwise. An interposable
    /// thread-local needs a dynamic symbol either way.
    #[inline(always)]
    pub fn tls_descriptor(&mut self, site: &Site<'_>) {
        let interposable = site.interposable();
        if site.shared() {
            self.got.push(GotEntry::TlsDesc(site.got_target()));
        } else if interposable.is_some() {
            self.got.push(GotEntry::TpOff(site.got_target()));
        }
        self.import_if(interposable, ImportKind::Tls);
    }

    /// A general-dynamic access, with the form `tls_form` selects.
    #[inline(always)]
    pub fn general_dynamic(&mut self, site: &Site<'_>) -> TlsForm {
        let interposable = site.interposable();
        let form = tls_form(site.shared(), interposable.is_some());
        match form {
            TlsForm::GeneralDynamic => self.got.push(GotEntry::TlsIndex(site.got_target())),
            TlsForm::InitialExec => self.got.push(GotEntry::TpOff(site.got_target())),
            TlsForm::LocalExec => {}
        }
        self.import_if(interposable, ImportKind::Tls);
        form
    }
}
