//! Symbolic binding shared by relocation scanning and identical-code folding.
use bald_args_elf::Bsymbolic;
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
    /// ld.lld matches `--exclude-libs` names exactly.
    pub lld: bool,
    pub excluded_lto_symbols: &'a FxHashSet<Vec<u8>>,
}

impl<'a> BindingPolicy<'a> {
    pub fn from_args(
        args: &'a bald_args_elf::ElfArgs,
        excluded_lto_symbols: &'a FxHashSet<Vec<u8>>,
    ) -> Self {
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

    /// Final script metadata may change binding or require TLS/IFUNC scanning.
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
            let preemptible =
                self.shared && self.preemptible_export(files, resolution, symbol.global);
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
        let affects_binding = changed.iter().any(|&(global, preemptible)| {
            self.preemptible_export(files, resolution, global) != preemptible
        });
        *before = std::mem::replace(&mut resolution.script_symbols, current);
        affects_binding
    }
    /// Whether any export can remain interposable under this policy.
    pub fn may_preempt(&self) -> bool {
        self.shared
            && (!(self.bsymbolic != Bsymbolic::Off || self.dynamic_list_symbolic)
                || self.dynamic_list.is_some()
                || self.dynamic_data
                || matches!(
                    self.bsymbolic,
                    Bsymbolic::NonWeak | Bsymbolic::NonWeakFunctions
                ))
    }

    /// [`Self::may_preempt`], or a GNU ld link with an input that may define
    /// an STB_GNU_UNIQUE symbol (the GNU OSABI marks those), which no
    /// symbolic binding binds locally: the loader keeps one copy per
    /// process. lld binds them like any other.
    pub fn may_preempt_any(&self, files: &[FileRef]) -> bool {
        self.may_preempt() || (self.shared && !self.lld && files.iter().any(|f| f.name_flags.gnu()))
    }

    /// Classify a symbol already selected for the output's export table.
    pub fn preemptible_export(
        &self,
        files: &[FileRef],
        resolution: &Resolution<'_>,
        id: GlobalId,
    ) -> bool {
        let global = &resolution.globals[id.index()];
        // Protection applies to every definition, including COMMON whose
        // storage has not yet been assigned to an input section.
        if !self.lld
            && matches!(global.def, Definition::LinkerDefined)
            && resolution.start_stop_defined.contains(&id)
        {
            return false;
        }
        let symbol = match global.def {
            Definition::Section(reference) => {
                Some(&files[reference.file.index()].symbols[reference.sym.index()])
            }
            Definition::Common { .. }
            | Definition::LinkerDefined
            | Definition::Absolute { .. }
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::Dynamic { .. }
            | Definition::DiscardedCommon { .. } => None,
        };
        // Script assignments can inherit OBJECT/TLS/IFUNC too. Their emitted
        // type determines binding just as an input symbol's does; they have
        // no backing input record to inspect.
        let sym_type = symbol.map(|symbol| symbol.sym_type()).or_else(|| {
            matches!(global.def, Definition::LinkerDefined)
                .then(|| resolution.script_symbol(id).map(|symbol| symbol.sym_type))
                .flatten()
        });
        if !self.lld
            && global.visibility() == 3
            && sym_type == Some(STT_FUNC)
            && self.bsymbolic == Bsymbolic::Off
            && !self.dynamic_list_symbolic
        {
            return true;
        }
        // GNU calls protected functions locally, but their address words
        // follow an executable's canonical PLT unless symbolic binding applies.
        if global.visibility() == 3 && (self.lld || sym_type != Some(STT_FUNC)) {
            return false;
        }
        if self.lld && self.dynamic_list_symbolic {
            let is_data = sym_type.is_some_and(|kind| matches!(kind, STT_OBJECT | STT_TLS))
                || matches!(
                    global.def,
                    Definition::Common { .. } | Definition::DiscardedCommon { .. }
                );
            return (self.dynamic_data && is_data)
                || self
                    .dynamic_list
                    .is_some_and(|list| list.matches(global.name, is_data));
        }
        // GNU leaves exported TLS and IFUNC lookup to the loader, including
        // with a dynamic list; DT_SYMBOLIC supplies full symbolic binding.
        if !self.lld && sym_type.is_some_and(|kind| matches!(kind, STT_TLS | STT_GNU_IFUNC)) {
            return true;
        }
        // Function-only binding leaves TLS interposable even when an
        // explicit list replaces its ordinary data exemption. IFUNCs also
        // retain their established implicit exemption.
        if matches!(
            self.bsymbolic,
            Bsymbolic::Functions | Bsymbolic::NonWeakFunctions
        ) && sym_type.is_some_and(|sym_type| {
            sym_type == STT_TLS || (sym_type == STT_GNU_IFUNC && self.dynamic_list.is_none())
        }) {
            return true;
        }
        if self.lld
            && matches!(
                self.bsymbolic,
                Bsymbolic::Functions | Bsymbolic::NonWeakFunctions
            )
            && sym_type != Some(bald_elf_types::STT_FUNC)
        {
            return true;
        }
        // TLS data must keep loader lookup too: binding its module/offset
        // locally under -Bsymbolic-functions would bypass interposition.
        let is_data = sym_type.is_some_and(|sym_type| matches!(sym_type, STT_OBJECT | STT_TLS))
            || matches!(
                global.def,
                Definition::Common { .. } | Definition::DiscardedCommon { .. }
            );
        if (self.dynamic_data && is_data)
            || self
                .dynamic_list
                .is_some_and(|list| list.matches(global.name, is_data))
        {
            return true;
        }
        // A --defsym alias of a weak body is emitted GLOBAL; its binding
        // policy must use that strength too, rather than the input body's.
        if matches!(
            self.bsymbolic,
            Bsymbolic::NonWeak | Bsymbolic::NonWeakFunctions
        ) && symbol.is_some_and(|symbol| global.defined_info(symbol.st_info) >> 4 == STB_WEAK)
        {
            return true;
        }
        (self.bsymbolic == Bsymbolic::Off && !self.dynamic_list_symbolic)
            || (!self.lld && symbol.is_some_and(|symbol| symbol.st_info >> 4 == STB_GNU_UNIQUE))
    }

    /// Classify a resolved definition before the export table exists. ICF
    /// must compare loader-bound references by symbol, even when their local
    /// definitions happen to occupy the same address or fold into one class.
    pub fn preemptible_definition(
        &self,
        files: &[FileRef],
        resolution: &Resolution<'_>,
        id: usize,
    ) -> bool {
        if !self.may_preempt() {
            return false;
        }
        let global = &resolution.globals[id];
        if global.visibility() != 0
            || !self.preemptible_export(files, resolution, GlobalId::from_usize_unchecked(id))
        {
            return false;
        }
        if let Definition::Section(reference) = global.def {
            let object = &files[reference.file.index()];
            if archive_member_is_excluded(
                object.name,
                object.origin.archive_name_len(),
                self.exclude_libs,
                self.lld,
            ) || self.excluded_lto_symbols.contains(global.name)
            {
                return false;
            }
        }
        self.lld
            && matches!(global.def, Definition::LinkerDefined)
            && bald_resolve_types::start_stop_suffix(global.name).is_some()
            || !self.version_script.is_some_and(|script| {
                script
                    .classify_global(&resolution.globals, id, global.name, false)
                    .is_none()
            })
    }
}
