//! Immutable context shared by dynamic relocation writers.
#![forbid(clippy::pub_use)]
use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_types::Arch;
use bald_got_types::GotTable;
use bald_input_types::{GlobalId, SectionRelocationId, SymbolValue};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement};
use bald_layout_types::{
    CopyAlias, CopyRelocation, DynsymMap, GlobalSet, IfuncSections, IpltTable,
};
use bald_output_plt::{RelAddends, put_reloc};
#[derive(Clone, Copy)]
pub struct RelocationLayout<'view, 'link> {
    pub route: Option<&'view bald_dynamic_reloc_inputs::Route<'view>>,
    pub compare_reused: bool,
    pub cet: Option<(
        &'view bald_relink_reuse::Session,
        [u8; 16],
        bald_input_cache_state::CacheRead<'link>,
    )>,
    pub arch: Arch,
    pub lld: bool,
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub got: &'view GotTable,
    pub got_addr: u64,
    pub got_sec: Option<OutputSectionId>,
    pub iplt_resolvers: &'view [u64],
    pub iplt: &'view IpltTable,
    pub ifunc_sections: Option<IfuncSections>,
    pub eh: Option<(OutputSectionId, &'view bald_layout_script_types::EhFrames)>,
    pub abs64_sites: &'view [Vec<SectionRelocationId>],
    pub auth_data_sites: Option<&'view bald_layout_types::AuthDataSites>,
    pub global_flags: &'view [u8],
    pub merge: &'view [FragMap<'link>],
    pub values: &'view [&'link [SymbolValue]],
    pub tls_base: u64,
    pub pie: bool,
    pub shared: bool,
    pub addends: &'view RelAddends,
    pub deletions: &'view Deletions,
}
impl RelocationLayout<'_, '_> {
    #[inline]
    pub fn note_input(&self, input: bald_input_types::InputSectionId, record: Rela) {
        if let Some(route) = self.route {
            route.note(input, record);
        }
    }
    #[inline]
    pub fn note_symbolic(
        &self,
        info: RelocationInfo<'_>,
        input: bald_input_types::InputSectionId,
        (address, global, kind, addend): (u64, u32, u32, i64),
    ) {
        if self.route.is_none() {
            return;
        }
        let symbol = if global == u32::MAX {
            Some(0)
        } else {
            info.dynsym_map
                .get(GlobalId::from_u32(global))
                .map(|s| s.get())
        };
        if let Some(symbol) = symbol {
            self.note_input(
                input,
                Rela {
                    r_offset: address,
                    r_info: (u64::from(symbol) << 32) | u64::from(kind),
                    r_addend: addend,
                },
            );
        }
    }
    #[inline]
    pub fn put(&self, out: &mut [u8], offset: &mut usize, relocation: Rela) -> Result<()> {
        let mut claimed;
        let offset = match self.route.and_then(|route| route.take(relocation)) {
            Some(Some(at)) => {
                claimed = usize::try_from(at)?;
                &mut claimed
            }
            Some(None) => return Ok(()),
            None => offset,
        };
        let addends = Some((self.outsecs, self.addends));
        Ok(put_reloc(out, self.arch, addends, offset, relocation)?)
    }
}
#[derive(Clone, Copy)]
pub struct RelocationInfo<'a> {
    pub auth_relr: bool,
    pub rela_dyn_sec: Option<OutputSectionId>,
    pub relr_dyn_sec: Option<OutputSectionId>,
    pub rela_plt_sec: Option<OutputSectionId>,
    pub relacount: u64,
    pub plt_symbol_count: usize,
    pub glob_dat: &'a [GlobalId],
    pub copies: &'a [CopyRelocation],
    pub copy_aliases: &'a [CopyAlias],
    pub preemptible: &'a GlobalSet,
    pub dynsym_map: &'a DynsymMap,
    /// With no loader, static PIE TLS uses module 1.
    pub loader: bool,
}
