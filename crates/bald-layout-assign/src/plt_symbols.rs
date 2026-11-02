//! Explicit debugger labels for the compact GNU x86-64 IBT PLT.
use bald_elf_abi::Sym;
use bald_input_storage::LinkStorage;
use bald_layout_assign_state::PreparedLayout;
use bald_resolve_types::Resolution;

pub(super) fn labels<'link>(
    storage: &'link LinkStorage,
    resolution: &Resolution<'link>,
    layout: &PreparedLayout<'link>,
    indices: &[u32],
) -> Option<&'link [(Sym, &'link [u8])]> {
    let Some(dynamic) = &layout.synthetic.dyn_info else {
        return None;
    };
    let Some(plt) = dynamic.layout.plt.entries().filter(|plt| plt.ibt) else {
        return None;
    };
    let (section, extended) = bald_layout_placement::symbol_section(indices[plt.code.index()]);
    let base = layout.sections.outsecs[plt.code].addr + plt.header_size;
    let mut records: Vec<(Sym, &'link [u8])> = Vec::with_capacity(dynamic.metadata.plt_syms.len());
    storage.with_arena(|arena| {
        for (index, global) in dynamic.metadata.plt_syms.iter().enumerate() {
            let name = resolution.globals[global.index()].name.split(|byte| *byte == b'@').next().unwrap();
            let label = arena.alloc(name.len() + 4);
            label[..name.len()].copy_from_slice(name);
            label[name.len()..].copy_from_slice(b"@plt");
            records.push((
                Sym {
                    st_name: extended,
                    st_info: bald_elf_types::STT_FUNC,
                    st_other: 0,
                    st_shndx: section,
                    st_value: base + index as u64 * plt.entry_size,
                    st_size: plt.entry_size,
                },
                label,
            ));
        }
    });
    // SAFETY: storage owns the symbol records and their arena-backed names;
    // metadata teardown drops containers without reading borrowed input.
    Some(unsafe { storage.retain_borrowed(records) }.as_slice())
}
