use bald_args_elf::Bsymbolic;
use bald_args_elf::ElfArgs;
use bald_elf_types::{STB_GNU_UNIQUE, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_OBJECT, STT_TLS};
use bald_input_origin::archive_member_is_excluded;
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, Resolution};
use bald_version_script::{DynamicList, VersionScript};
use rustc_hash::FxHashSet;
#[derive(Clone, Copy)]
pub struct BindingPolicy<'a> {
    pub shared: bool,
    pub bsymbolic: Bsymbolic,
    pub dynamic_list: Option<&'a DynamicList>,
    pub dynamic_list_symbolic: bool,
    pub dynamic_data: bool,
    pub version_script: Option<&'a VersionScript>,
    pub exclude_libs: &'a [String],
    pub lld: bool,
    pub excluded_lto_symbols: &'a FxHashSet<Vec<u8>>,
}
impl<'a> BindingPolicy<'a> {
    pub fn from_args(args: &'a ElfArgs, excluded_lto_symbols: &'a FxHashSet<Vec<u8>>) -> Self {
        Self {
            shared: args.output_kind.is_shared(),
            bsymbolic: args.dynamic.bsymbolic,
            dynamic_list: args.dynamic.dynamic_list.as_ref(),
            dynamic_list_symbolic: args.dynamic.dynamic_list_symbolic,
            dynamic_data: args.dynamic.dynamic_data,
            version_script: args.dynamic.version_script.as_ref(),
            exclude_libs: &args.dynamic.exclude_libs,
            lld: args.linking.ld_lld,
            excluded_lto_symbols,
        }
    }
    #[cold]
    pub fn script_types_change_scan(
        &self,
        files: &[FileRef],
        resolution: &mut Resolution<'_>,
        before: &mut Vec<bald_resolve_types::ScriptSymbol>,
    ) -> bool {
        let mut changed = Vec::new();
        for symbol in &resolution.script_symbols {
            let old = before
                .binary_search_by_key(&symbol.global, |s| s.global)
                .ok()
                .map_or(0, |index| before[index].sym_type);
            if old == symbol.sym_type {
                continue;
            }
            let preemptible = self.shared && self.preemptible_export(files, resolution, symbol.global, true);
            if old == STT_TLS
                || symbol.sym_type == STT_TLS
                || !preemptible && (old == STT_GNU_IFUNC || symbol.sym_type == STT_GNU_IFUNC)
            {
                return true;
            }
            changed.push((symbol.global, preemptible));
        }
        if !self.shared || changed.is_empty() {
            return false;
        }
        let current = std::mem::replace(&mut resolution.script_symbols, std::mem::take(before));
        let affects_binding = changed
            .iter()
            .any(|&(global, preemptible)| self.preemptible_export(files, resolution, global, true) != preemptible);
        *before = std::mem::replace(&mut resolution.script_symbols, current);
        affects_binding
    }
    fn may_preempt(&self) -> bool {
        self.shared
            && (!(self.bsymbolic != Bsymbolic::Off || self.dynamic_list_symbolic)
                || self.dynamic_list.is_some()
                || self.dynamic_data
                || matches!(self.bsymbolic, Bsymbolic::Functions | Bsymbolic::NonWeak | Bsymbolic::NonWeakFunctions))
    }
    pub fn may_preempt_any(&self, files: &[FileRef]) -> bool {
        self.may_preempt() || (self.shared && !self.lld && files.iter().any(|f| f.name_flags.gnu()))
    }
    /// Classify a symbol already selected for the output's export table.
    #[inline]
    pub fn preemptible_export(
        &self,
        files: &[FileRef],
        resolution: &Resolution<'_>,
        id: GlobalId,
        has_plt: bool,
    ) -> bool {
        // Ordinary LLD exports interpose without consulting their input type.
        // Protected visibility still binds locally, including COMMON/script symbols.
        if self.lld && self.bsymbolic == Bsymbolic::Off && !self.dynamic_list_symbolic {
            return resolution.globals[id.index()].visibility() != 3;
        }
        self.preemptible_export_general(files, resolution, id, has_plt)
    }
    #[inline(never)]
    fn preemptible_export_general(
        &self,
        files: &[FileRef],
        resolution: &Resolution<'_>,
        id: GlobalId,
        has_plt: bool,
    ) -> bool {
        let global = &resolution.globals[id.index()];
        // Protection applies to COMMON too, before storage is assigned.
        if !self.lld && matches!(global.def, Definition::LinkerDefined) && resolution.start_stop_defined.contains(&id) {
            return false;
        }
        let symbol =
            global.def.section().map(|reference| &files[reference.file.index()].symbols[reference.sym.index()]);
        let sym_type = symbol.map(|symbol| symbol.sym_type()).or_else(|| {
            matches!(global.def, Definition::LinkerDefined)
                .then(|| resolution.script_symbol(id).map(|symbol| symbol.sym_type))
                .flatten()
        });
        // GNU AArch64 and x86 leave protected TLS and untyped data symbolic,
        // like their protected OBJECT/FUNC addresses. Other GNU backends
        // (notably PPC, LoongArch and m68k TLS) retain their local rules.
        let protected_address = matches!(sym_type, Some(STT_FUNC | STT_OBJECT | STT_GNU_IFUNC))
            || matches!(sym_type, Some(STT_TLS | bald_elf_types::STT_NOTYPE))
                && files.first().is_some_and(|file| {
                    matches!(
                        file.e_machine,
                        bald_elf_types::EM_AARCH64 | bald_elf_types::EM_X86_64 | bald_elf_types::EM_386
                    )
                });
        if !self.lld
            && global.visibility() == 3
            && sym_type == Some(STT_OBJECT)
            && files.first().is_some_and(|file| {
                matches!(
                    file.e_machine,
                    bald_elf_types::EM_PPC | bald_elf_types::EM_PPC64 | bald_elf_types::EM_LOONGARCH
                )
            })
        {
            return false;
        }
        if !self.lld
            && global.visibility() == 3
            && protected_address
            && self.bsymbolic == Bsymbolic::Off
            && !self.dynamic_list_symbolic
        {
            return true;
        }
        if global.visibility() == 3 && (self.lld || !protected_address) {
            return false;
        }
        if self.lld && self.dynamic_list_symbolic {
            let is_data = sym_type.is_some_and(|kind| matches!(kind, STT_OBJECT | STT_TLS))
                || matches!(global.def, Definition::Common { .. } | Definition::DiscardedCommon { .. });
            return (self.dynamic_data && is_data)
                || self.dynamic_list.is_some_and(|list| list.matches(global.name(), is_data));
        }
        let arm_ifunc = !self.lld
            && sym_type == Some(STT_GNU_IFUNC)
            && files.first().is_some_and(|file| file.e_machine == bald_elf_types::EM_ARM);
        // ARM binds IFUNCs like functions; other GNU backends have special lookup rules.
        // GNU leaves exported TLS and IFUNC lookup to the loader, including with a dynamic list; DT_SYMBOLIC supplies full symbolic binding.
        if !arm_ifunc && !self.lld && sym_type.is_some_and(|kind| matches!(kind, STT_TLS | STT_GNU_IFUNC)) {
            let explicit_list = self.dynamic_list.is_some_and(DynamicList::has_explicit_input);
            let local_tls = sym_type == Some(STT_TLS)
                && files.first().is_some_and(|file| {
                    matches!(
                        file.e_machine,
                        bald_elf_types::EM_ARM
                            | bald_elf_types::EM_PPC
                            | bald_elf_types::EM_PPC64
                            | bald_elf_types::EM_68K
                    ) || file.e_machine == bald_elf_types::EM_LOONGARCH && explicit_list
                });
            if !local_tls
                && (sym_type != Some(STT_GNU_IFUNC)
                    || has_plt && !files.first().is_some_and(|file| file.e_machine == bald_elf_types::EM_ARM)
                    || files.first().is_some_and(|file| {
                        file.e_machine == bald_elf_types::EM_S390
                            || file.e_machine == bald_elf_types::EM_LOONGARCH && !explicit_list
                    }))
            {
                return true;
            }
            if sym_type == Some(STT_GNU_IFUNC) {
                return self.dynamic_list.is_some_and(|list| list.matches(global.name(), false))
                    || (self.bsymbolic == Bsymbolic::Off && !self.dynamic_list_symbolic);
            }
            // These GNU backends exempt only explicitly listed TLS, and --dynamic-list-data covers OBJECT rather than TLS here.
            return self.dynamic_list.is_some_and(|list| list.matches(global.name(), false))
                || (self.bsymbolic == Bsymbolic::Off && !self.dynamic_list_symbolic)
                || symbol.is_some_and(|symbol| symbol.st_info >> 4 == STB_GNU_UNIQUE);
        }
        if matches!(self.bsymbolic, Bsymbolic::Functions | Bsymbolic::NonWeakFunctions)
            && sym_type.is_some_and(|sym_type| {
                sym_type == STT_TLS || (sym_type == STT_GNU_IFUNC && !arm_ifunc && self.dynamic_list.is_none())
            })
        {
            return true;
        }
        if self.lld
            && matches!(self.bsymbolic, Bsymbolic::Functions | Bsymbolic::NonWeakFunctions)
            && (matches!(global.def, Definition::LinkerDefined)
                || resolution.defsym_aliases.binary_search(&id).is_ok()
                || sym_type != Some(bald_elf_types::STT_FUNC))
        {
            return true;
        }
        let is_data = sym_type.is_some_and(|sym_type| matches!(sym_type, STT_OBJECT | STT_TLS))
            || matches!(global.def, Definition::Common { .. } | Definition::DiscardedCommon { .. });
        if (self.dynamic_data && is_data) || self.dynamic_list.is_some_and(|list| list.matches(global.name(), is_data))
        {
            return true;
        }
        // A --defsym alias of a weak body binds as GLOBAL.
        if !self.dynamic_list_symbolic
            && matches!(self.bsymbolic, Bsymbolic::NonWeak | Bsymbolic::NonWeakFunctions)
            && symbol.is_some_and(|symbol| global.defined_info(symbol.st_info) >> 4 == STB_WEAK)
        {
            return true;
        }
        (self.bsymbolic == Bsymbolic::Off && !self.dynamic_list_symbolic)
            || (!self.lld && symbol.is_some_and(|symbol| symbol.st_info >> 4 == STB_GNU_UNIQUE))
    }
    /// Classify a resolved definition before the export table exists. ICF
    /// must compare loader-bound references by symbol, even when their local
    /// definitions happen to occupy the same address or fold into one class.
    pub fn preemptible_definition(&self, files: &[FileRef], resolution: &Resolution<'_>, id: usize) -> bool {
        if !self.may_preempt() {
            return false;
        }
        let global = &resolution.globals[id];
        if global.visibility() != 0
            || !self.preemptible_export(files, resolution, GlobalId::from_usize_unchecked(id), true)
        {
            return false;
        }
        if let Definition::Section(reference) = global.def {
            let object = &files[reference.file.index()];
            if !(self.lld && resolution.is_defsym_alias(GlobalId::from_usize_unchecked(id)))
                && (archive_member_is_excluded(
                    object.name,
                    object.origin.archive_name_len(),
                    self.exclude_libs,
                    self.lld,
                ) || self.excluded_lto_symbols.contains(global.name()))
            {
                return false;
            }
        }
        self.lld
            && matches!(global.def, Definition::LinkerDefined)
            && bald_resolve_types::start_stop_suffix(global.name()).is_some()
            || !self
                .version_script
                .is_some_and(|script| script.classify_global(&resolution.globals, id, global.name(), false).is_none())
    }
}
