use bald_args_elf::{ElfArgs, LinkArgs};
use bald_dynamic::SharedObject;
use bald_elf_link_options::{LinkOptionsInputs, build};
use bald_layout_options::Options;

#[repr(align(8))]
struct Header([u8; 64]);

pub fn dso_link<T>(
    name: &str,
    machine: u16,
    flags: u32,
    big_endian: bool,
    configure: impl FnOnce(&mut ElfArgs),
    read: impl FnOnce(Options<'_>) -> T,
) -> anyhow::Result<T> {
    // Only normalized DSO target metadata participates in this selection.
    let mut header = Header([0; 64]);
    header.0[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    header.0[16..18].copy_from_slice(&bald_elf_types::ET_DYN.to_le_bytes());
    header.0[18..20].copy_from_slice(&machine.to_le_bytes());
    header.0[20..24].copy_from_slice(&1u32.to_le_bytes());
    header.0[48..52].copy_from_slice(&flags.to_le_bytes());
    header.0[52..54].copy_from_slice(&64u16.to_le_bytes());
    let storage = Default::default();
    let mut library = SharedObject::parse(&storage, name.into(), name, &header.0, false).unwrap();
    library.big_endian = big_endian;
    let libraries = [library];
    let std::ops::ControlFlow::Continue(mut parsed) = bald_args::parse([name].into_iter()).unwrap() else {
        panic!("expected link arguments")
    };
    configure(&mut parsed.elf);
    let args = LinkArgs { common: &parsed.common, elf: &parsed.elf };
    build(LinkOptionsInputs {
        diagnostics: &Default::default(),
        early_defined: None,
        tuning: Default::default(),
        args: &args,
        files: &[],
        dsos: &libraries,
        needed: &Default::default(),
        file_indices: &[],
        dso_indices: &[0],
        excluded_lto_symbols: &Default::default(),
        has_lto: false,
        rpath: None,
        merge_strings_checked: false,
    })
    .map(read)
}
