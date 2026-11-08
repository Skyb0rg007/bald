#[derive(Clone, Copy)]
pub struct BinOptions<'a> {
    pub debug: bald_layout_bin_names::DebugOutput,
    pub notes: bald_layout_bin_names::NotePolicy,
    pub mode: bald_layout_default_names::LinkMode,
    pub fragment: Option<&'a bald_script_sections::Sections>,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub unique: Option<&'a bald_symbol_pattern::Pattern>,
    pub orphan_policy: bald_layout_orphan_diagnostics::CorePolicy,
    pub incremental: bool,
    pub page_size: u64,
    pub zero_to_bss: bool,
    pub relocatable_merge_sections: bool,
    pub keep_text_section_prefix: bool,
}
#[cfg(target_pointer_width = "64")]
const _: [(); 40] = [(); std::mem::size_of::<BinOptions<'static>>()];
impl BinOptions<'_> {
    #[inline]
    pub fn naming(self) -> bald_layout_bin_names::OrphanNaming {
        bald_layout_bin_names::OrphanNaming::of(self.keep_text_section_prefix, self.script, self.mode.lld())
            .with_shared(self.mode.shared())
            .with_relocatable(self.mode.relocatable())
            .with_merge_sections(self.mode.merge_sections())
    }
}
