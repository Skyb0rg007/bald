use bald_elf_types::Arch;
use bald_input_libsearch::Target;

#[test]
fn existing_header_probe_retains_class_endian_and_machine_for_defaults() {
    for (arch, machine, class, endian) in [
        (Arch::X86_64, 62u16, 2, 1),
        (Arch::X86, 3, 1, 1),
        (Arch::Aarch64, 183, 2, 1),
        (Arch::Aarch64Be, 183, 2, 2),
        (Arch::Riscv32, 243, 1, 1),
        (Arch::Riscv64, 243, 2, 1),
        (Arch::Ppc64V1, 21, 2, 2),
    ] {
        let mut header = [0; 20];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = class;
        header[5] = endian;
        let encode = |value: u16| {
            if endian == 1 {
                value.to_le_bytes()
            } else {
                value.to_be_bytes()
            }
        };
        header[16..18].copy_from_slice(&encode(1));
        header[18..20].copy_from_slice(&encode(machine));
        assert_eq!(Target::of(&header).unwrap().arch(), Some(arch));
    }
}

#[test]
fn lld_selects_first_library_without_gnu_architecture_skipping() {
    use bald_input_libsearch::LibrarySearch;
    use bald_input_load::InputContext;
    use bald_input_storage::LinkStorage;
    let root = tempfile::tempdir().unwrap();
    let dirs = [root.path().join("i386"), root.path().join("x64")];
    for (directory, class, machine) in [(&dirs[0], 1, 3u16), (&dirs[1], 2, 62u16)] {
        std::fs::create_dir(directory).unwrap();
        let mut header = [0u8; 20];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = class;
        header[5] = 1;
        header[16..18].copy_from_slice(&1u16.to_le_bytes());
        header[18..20].copy_from_slice(&machine.to_le_bytes());
        std::fs::write(directory.join("libfoo.so"), header).unwrap();
    }
    let target = Target::of(&std::fs::read(dirs[1].join("libfoo.so")).unwrap()).unwrap();
    let storage = LinkStorage::new();
    for lld in [false, true] {
        let context =
            InputContext::new(&storage, Default::default(), false, false, None).with_lld(lld);
        let search = LibrarySearch::new(&dirs).with_target(Some(target));
        assert_eq!(
            search.find(&context, "foo", false).unwrap(),
            dirs[usize::from(!lld)].join("libfoo.so")
        );
    }
}
