//! Output choices shared by dynamic section sizing.
#[derive(Clone, Copy)]
pub struct DynamicOutputOptions<'a> {
    pub noinhibit_exec: bool,
    pub force_dynamic: bool,
    pub arch: bald_elf_types::Arch,
    pub lld: bool,
    pub shared: bool,
    pub pie: bool,
    pub interp: &'a str,
    pub interp_given: bool,
    pub pie_loader: bool,
    pub hash_style: bald_args_elf::HashStyle,
    pub android_relr_tags: bool,
    pub android_packed_relocs: bool,
    pub legacy_rpath: bool,
    pub mark_plt: bool,
    pub arm_long_plt: bool,
    pub arm_thumb: bool,
    pub ppc64_power10_stubs: bool,
    pub init: Option<&'a str>,
    pub fini: Option<&'a str>,
    pub bind_now: bool,
    pub symbolic: bool,
    pub dt_flags_1: u64,
    pub gnu_flags_1: u64,
    pub dt_flags: u64,
    pub text: bool,
    pub rodynamic: bool,
    pub ibt_plt: bool,
    pub pac_plt: bool,
    pub retpoline_plt: bool,
    pub spare_dynamic_tags: u64,
    /// DT_AARCH64_MEMTAG_MODE, HEAP and STACK values.
    pub memtag: Option<[bool; 3]>,
    pub placed_sections: bool,
}

#[derive(Clone, Copy)]
pub struct DynamicOptions<'a> {
    pub scan: bald_layout_dyn_scan::ScanOptions<'a>,
    pub selection: bald_layout_dyn_select::SelectionOptions<'a>,
    pub info: bald_layout_dyn_info::DynInfoOptions<'a>,
    pub output: DynamicOutputOptions<'a>,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub pack_relative_relocs: bool,
    pub pack_relative_relocs_glibc: bool,
}

impl DynamicOutputOptions<'_> {
    /// GNU shared-library TLSDESC records use JMPREL and a lazy resolver.
    pub fn lazy_tlsdesc(self, count: u32) -> u64 {
        if self.arch == bald_elf_types::Arch::X86_64
            && !self.lld
            && self.shared
            && !self.bind_now
            && !self.retpoline_plt
        {
            u64::from(count)
        } else {
            0
        }
    }
}
