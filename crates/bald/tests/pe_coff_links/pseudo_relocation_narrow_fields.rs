use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_pe::pe::{
    P, bald_msvc, has, header_field, hex, lld_link, pe_section, read_at_rva, run, run_err, tools,
};
use std::{path::Path, process::Command};

fn image_contract(image: &Path, expect_highlow: bool) -> Vec<u32> {
    let base = hex(&header_field(image, "ImageBase"));
    assert!(base > u64::from(u32::MAX));
    let (rva, data) = pe_section(image, b".data");
    let word64 = |offset| u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
    let begin = word64(0) - base;
    let end = word64(8) - base;
    let records = read_at_rva(image, begin, (end - begin) as usize);
    assert_eq!(&records[..12], &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
    let entries: Vec<_> = records[12..]
        .as_chunks::<12>()
        .0
        .iter()
        .map(|entry| [Le::get_at::<u32>(entry, 0), Le::get_at::<u32>(entry, 4), Le::get_at::<u32>(entry, 8)])
        .collect();
    let slot = word64(24) - base;
    assert_eq!(entries, [[slot as u32, rva as u32 + 16, 32], [slot as u32, rva as u32 + 20, 32]]);
    let initial = (base + slot) as u32;
    assert_eq!(Le::get_at::<u32>(&data, 16), initial.wrapping_add(12));
    assert_eq!(Le::get_at::<u32>(&data, 20), initial.wrapping_sub(4));
    // Apply MinGW's runtime equation independently, with a representable DLL
    // address. The narrow field is permitted to carry only the low word.
    let imported = 0x1200_0000u32;
    let correction = imported.wrapping_sub(initial);
    assert_eq!(Le::get_at::<u32>(&data, 16).wrapping_add(correction), imported + 12);
    assert_eq!(Le::get_at::<u32>(&data, 20).wrapping_add(correction), imported - 4);
    // Bald preserves its checked-address HIGHLOW contract on both machines.
    // Pinned LLD emits these on AMD64; its ARM64 base policy covers ADDR64 only.
    let relocations = run(Command::new("llvm-readobj").arg("--coff-basereloc").arg(image));
    for site in [rva + 16, rva + 20] {
        let highlow = relocations.split("Entry {").any(|entry| {
            entry.contains("Type: HIGHLOW")
                && entry
                    .lines()
                    .any(|line| line.trim().strip_prefix("Address:").is_some_and(|address| hex(address.trim()) == site))
        });
        assert_eq!(highlow, expect_highlow, "{relocations}");
    }
    if expect_highlow {
        // The loader rebases both the initial narrow value and the IAT cell's
        // address before the CRT subtracts that cell address. Exercise ASLR.
        let delta = 0x13_0000u32;
        let relocated_slot = initial.wrapping_add(delta);
        let correction = imported.wrapping_sub(relocated_slot);
        assert_eq!(Le::get_at::<u32>(&data, 16).wrapping_add(delta).wrapping_add(correction), imported + 12);
        assert_eq!(Le::get_at::<u32>(&data, 20).wrapping_add(delta).wrapping_add(correction), imported - 4);
    }
    vec![Le::get_at::<u32>(&data, 16).wrapping_sub(initial), Le::get_at::<u32>(&data, 20).wrapping_sub(initial)]
}

#[test]
fn runtime_owned_addr32_wraps_and_ordinary_addr32_stays_checked() {
    if !tools() || !has("llvm-lib") {
        return;
    }
    for (machine, triple) in [("x64", "x86_64-pc-windows-msvc"), ("arm64", "aarch64-pc-windows-msvc")] {
        let t = P::new();
        let def = t.path("provider.def");
        std::fs::write(&def, "LIBRARY provider.dll\nEXPORTS\nvalues DATA\n").unwrap();
        let library = t.path("provider.lib");
        run(Command::new("llvm-lib")
            .arg(format!("/machine:{machine}"))
            .arg(format!("/def:{}", def.display()))
            .arg(format!("/out:{}", library.display())));
        let root = t.cc_target(
            triple,
            "root.s",
            ".text\n.globl entry, _pei386_runtime_relocator\nentry:\n_pei386_runtime_relocator: ret\n\
             .data\n.p2align 3\n.quad __RUNTIME_PSEUDO_RELOC_LIST__\n.quad __RUNTIME_PSEUDO_RELOC_LIST_END__\n\
             .long values+12\n.long values-4\n.quad __imp_values\n",
        );
        let output = t.path("bald.exe");
        let reference = t.path("reference.exe");
        let mut link = bald_msvc("entry", &output);
        link.args(["/lldmingw", "/opt:noref"]).args([&root, &library]);
        let result = link.output().unwrap();
        let warning = String::from_utf8_lossy(&result.stderr);
        assert!(result.status.success(), "{machine}: {warning}");
        assert!(
            warning.contains("only 32 bits wide); this can fail at runtime depending on memory layout"),
            "{warning}"
        );
        run(lld_link("entry", &reference).args(["/lldmingw", "/opt:noref"]).args([&root, &library]));
        assert_eq!(image_contract(&output, true), image_contract(&reference, machine == "x64"));
        let disabled = run_err(
            bald_msvc("entry", &output)
                .args(["/lldmingw", "/opt:noref", "/runtime-pseudo-reloc:no"])
                .args([&root, &library]),
        );
        assert!(disabled.contains("requires runtime pseudo-relocations"), "{disabled}");
        // An explicit IAT reference has no runtime owner, even though it binds
        // to the same slot. A native definition also removes auto-import ownership.
        let explicit =
            t.cc_target(triple, "explicit.s", ".text\n.globl entry\nentry: ret\n.data\n.long __imp_values\n");
        let error = run_err(bald_msvc("entry", &output).args(["/lldmingw", "/opt:noref"]).args([&explicit, &library]));
        assert!(error.contains("ADDR32 relocation value") && error.contains("exceeds 32 bits"), "{error}");
        let native = t.cc_target(triple, "native.s", ".data\n.globl values\nvalues: .long 42\n");
        let error =
            run_err(bald_msvc("entry", &output).args(["/lldmingw", "/opt:noref"]).args([&root, &library, &native]));
        assert!(error.contains("ADDR32 relocation value") && error.contains("exceeds 32 bits"), "{error}");
    }
}
