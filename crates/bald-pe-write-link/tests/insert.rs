use bald_coff::CoffObject;
use bald_pe_write_plan::PeOptions;
use std::process::Command;

fn object() -> Vec<u8> {
    object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: leaq holder(%rip), %rax\nret\n.data\nholder: .quad begin, end\n.section .mydata,\"dw\"\n.long 11,22\n",
    )
}
fn object_from(assembly: &str) -> Vec<u8> {
    object_for(assembly, "x86_64-windows-gnu")
}
fn object_for(assembly: &str, triple: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input.s");
    let output = dir.path().join("input.o");
    std::fs::write(&source, assembly).unwrap();
    let mut assembler = match std::env::var_os("LLVM_MC") {
        Some(tool) => {
            let mut command = Command::new(tool);
            command.args(["-triple", triple, "-filetype=obj"]);
            command
        }
        None => bald_test_support_pe::pe::assembler(triple),
    };
    let result = assembler.arg("-o").arg(&output).arg(&source).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    std::fs::read(output).unwrap()
}
fn options(script: &str) -> PeOptions {
    PeOptions {
        gnu_ld: true,
        gnu_symbols: true,
        entry: "mainCRTStartup".into(),
        script_sections: bald_script_parse::parse(script).unwrap().sections,
        ..PeOptions::default()
    }
}
fn link(bytes: &[u8], opts: &PeOptions) -> anyhow::Result<Vec<u8>> {
    let objects = [CoffObject::parse("input.o", bytes)?];
    let mut timer = bald_timing::Timer::new(false, false, std::time::Instant::now(), None, None);
    Ok(bald_pe_write_link::link_with_pdb_timed(&objects, &[], opts, &mut timer, None)?.image)
}
fn section(image: &[u8], name: &[u8]) -> (u64, usize, usize) {
    let pe = u32::from_le_bytes(image[60..64].try_into().unwrap()) as usize;
    let n = u16::from_le_bytes(image[pe + 6..pe + 8].try_into().unwrap()) as usize;
    let optional = u16::from_le_bytes(image[pe + 20..pe + 22].try_into().unwrap()) as usize;
    for i in 0..n {
        let h = pe + 24 + optional + i * 40;
        if image[h..h + 8].split(|&b| b == 0).next().unwrap() == name {
            let rva = u32::from_le_bytes(image[h + 12..h + 16].try_into().unwrap());
            let off = u32::from_le_bytes(image[h + 20..h + 24].try_into().unwrap());
            return (u64::from(rva), off as usize, i);
        }
    }
    panic!("missing section")
}
#[test]
fn insert_places_real_data_and_resolves_boundary_relocations() {
    let bytes = object();
    for (direction, before) in [("AFTER", false), ("BEFORE", true)] {
        let opts = options(&format!(
            "SECTIONS {{ .mydata BLOCK(__section_alignment__) : {{ begin = .; KEEP(*(.mydata)) end = .; }} }} INSERT {direction} .data;"
        ));
        let image = link(&bytes, &opts).unwrap();
        let mut gc = options(&format!(
            "SECTIONS {{ .mydata : {{ begin = .; KEEP(*(.mydata)) end = .; }} }} INSERT {direction} .data;"
        ));
        gc.gc_sections = true;
        let gc_image = link(&bytes, &gc).unwrap();
        let (gc_rva, gc_file, _) = section(&gc_image, b".mydata");
        assert_ne!(gc_rva, 0);
        assert_eq!(&gc_image[gc_file..gc_file + 8], &[11, 0, 0, 0, 22, 0, 0, 0]);
        let (rva, file, index) = section(&image, b".mydata");
        let (_, data, data_index) = section(&image, b".data");
        assert_eq!(index < data_index, before);
        assert_eq!(&image[file..file + 8], &[11, 0, 0, 0, 22, 0, 0, 0]);
        for (i, delta) in [(0, 0), (8, 8)] {
            let pointer = u64::from_le_bytes(image[data + i..data + i + 8].try_into().unwrap());
            assert_eq!(pointer, opts.image_base + rva + delta);
        }
    }
}
#[test]
fn insert_rejects_missing_anchor_and_unimplemented_effects() {
    let bytes = object();
    for script in [
        "SECTIONS { .mydata : { begin = .; *(.mydata) end = .; } } INSERT AFTER .missing;",
        "SECTIONS { .mydata : { begin = .; *(.mydata) . = 0; end = .; } } INSERT AFTER .data;",
    ] {
        assert!(link(&bytes, &options(script)).is_err());
    }
}

#[test]
#[cfg(target_os = "linux")]
fn real_insert_agrees_with_gnu_pe_reference() {
    let bytes = object();
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.o");
    let script = dir.path().join("insert.x");
    let output = dir.path().join("gnu.exe");
    std::fs::write(&input, &bytes).unwrap();
    let text = "SECTIONS { .mydata BLOCK(__section_alignment__) : { begin = .; KEEP(*(.mydata)) end = .; } } INSERT AFTER .data;";
    std::fs::write(&script, text).unwrap();
    let opts = options(text);
    let tool = std::env::var_os("GNU_PE_LD").unwrap_or_else(|| "ld".into());
    let result = Command::new(tool)
        .args(["-m", "i386pep", "-e", "mainCRTStartup", "--image-base"])
        .arg(format!("{}", opts.image_base))
        .arg("-T")
        .arg(&script)
        .arg(&input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let reference = std::fs::read(output).unwrap();
    let candidate = link(&bytes, &opts).unwrap();
    for image in [&reference, &candidate] {
        let (rva, file, index) = section(image, b".mydata");
        let (_, data, data_index) = section(image, b".data");
        assert_eq!(index, data_index + 1);
        assert_eq!(&image[file..file + 8], &[11, 0, 0, 0, 22, 0, 0, 0]);
        for (offset, delta) in [(0, 0), (8, 8)] {
            let value = u64::from_le_bytes(image[data + offset..data + offset + 8].try_into().unwrap());
            assert_eq!(value, opts.image_base + rva + delta);
        }
    }
}

#[test]
fn script_order_changes_invalidate_image_policy() {
    let before = options("SECTIONS { .mydata : { begin = .; *(.mydata) end = .; } } INSERT BEFORE .data;");
    let after = options("SECTIONS { .mydata : { begin = .; *(.mydata) end = .; } } INSERT AFTER .data;");
    assert_ne!(bald_pe_guid_policy::fingerprint(&before), bald_pe_guid_policy::fingerprint(&after));
}

#[test]
#[cfg(target_os = "linux")]
fn gnu_default_replacement_script_generates_tables_and_bounds() {
    let bytes = object();
    let reference = Command::new("ld").args(["-m", "i386pep", "--verbose"]).output().unwrap();
    assert!(reference.status.success());
    let output = String::from_utf8(reference.stdout).unwrap();
    let default = output.split("==================================================").nth(1).unwrap();
    let text = format!("{default}\nbegin = ADDR(.mydata); end = ADDR(.mydata) + SIZEOF(.mydata);\n");
    let opts = options(&text);
    let image = link(&bytes, &opts).unwrap();
    let (rva, file, _) = section(&image, b".mydata");
    let (_, data, _) = section(&image, b".data");
    assert_eq!(&image[file..file + 8], &[11, 0, 0, 0, 22, 0, 0, 0]);
    assert_eq!(u64::from_le_bytes(image[data..data + 8].try_into().unwrap()), opts.image_base + rva);
    assert_eq!(u64::from_le_bytes(image[data + 8..data + 16].try_into().unwrap()), opts.image_base + rva + 8);
    // The constructor list, then the destructor list, each empty.
    let lists = [[255; 8], [0; 8], [255; 8], [0; 8]].concat();
    let (_, contents) = raw(&image, ctor_section(default));
    assert!(contents.windows(32).any(|window| window == lists), "no empty constructor lists");
}

/// The output section the default script's `__CTOR_LIST__` is in: `.text`
/// in binutils 2.42, `.rdata` in newer releases (2.46).
#[cfg(target_os = "linux")]
fn ctor_section(script: &str) -> &'static [u8] {
    let at = script.find("__CTOR_LIST__ = .").expect("default script defines __CTOR_LIST__");
    let rdata = script.find(".rdata BLOCK").expect("default script has .rdata");
    if rdata < at { b".rdata" } else { b".text" }
}

/// A section's RVA and raw contents.
#[cfg(target_os = "linux")]
fn raw<'a>(image: &'a [u8], name: &[u8]) -> (u64, &'a [u8]) {
    let (rva, file, index) = section(image, name);
    let pe = u32::from_le_bytes(image[60..64].try_into().unwrap()) as usize;
    let optional = u16::from_le_bytes(image[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let h = pe + 24 + optional + index * 40;
    let size = u32::from_le_bytes(image[h + 16..h + 20].try_into().unwrap()) as usize;
    (rva, &image[file..file + size])
}

#[cfg(target_os = "linux")]
fn reference_image(bytes: &[u8], text: &str, base: u64) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.o");
    let script = dir.path().join("script.x");
    let output = dir.path().join("output.exe");
    std::fs::write(&input, bytes).unwrap();
    std::fs::write(&script, text).unwrap();
    let result = Command::new("ld")
        .args(["-m", "i386pep", "-e", "mainCRTStartup", "--image-base"])
        .arg(base.to_string())
        .arg("-T")
        .arg(script)
        .arg(input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    std::fs::read(output).unwrap()
}
#[test]
#[cfg(target_os = "linux")]
fn replacement_renames_inputs_and_generates_aligned_expression_data() {
    let text = "SECTIONS { . = __image_base__ + 0x2000; .text : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .packed ALIGN(0x1000) : { begin = .; LONG(0x11223344) . = ALIGN(16); *(SORT_BY_NAME(.mydata*)) end = .; QUAD(end - begin) QUAD(begin) SHORT(0x5566) BYTE(0x77) } }";
    let bytes = object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.quad begin,end\n.section .mydata.z,\"dw\"\n.long 22\n.section .mydata.a,\"dw\"\n.long 11\n",
    );
    let opts = options(text);
    let candidate = link(&bytes, &opts).unwrap();
    let reference = reference_image(&bytes, text, opts.image_base);
    assert_eq!(base_relocations(&candidate), base_relocations(&reference));
    for image in [&reference, &candidate] {
        let (rva, file, _) = section(image, b".packed");
        let (_, data, _) = section(image, b".data");
        assert_eq!(&image[file..file + 4], &[0x44, 0x33, 0x22, 0x11]);
        assert_eq!(&image[file + 16..file + 24], &[11, 0, 0, 0, 22, 0, 0, 0]);
        assert_eq!(u64::from_le_bytes(image[file + 24..file + 32].try_into().unwrap()), 24);
        assert_eq!(u64::from_le_bytes(image[data..data + 8].try_into().unwrap()), opts.image_base + rva);
        assert_eq!(u64::from_le_bytes(image[data + 8..data + 16].try_into().unwrap()), opts.image_base + rva + 24);
        assert_eq!(section(image, b".text").0, 0x2000);
        assert_eq!(&image[file + 40..file + 43], &[0x66, 0x55, 0x77]);
        assert_eq!(u64::from_le_bytes(image[file + 32..file + 40].try_into().unwrap()), opts.image_base + rva);
    }
}
#[test]
#[cfg(target_os = "linux")]
fn default_script_preserves_native_import_directory_and_iat() {
    let bytes = object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section .idata$2,\"dw\"\n.rva lookup\n.long 0,0\n.rva dll\n.rva iat\n.section .idata$4,\"dw\"\nlookup: .rva hint\n.long 0\n.quad 0\n.section .idata$5,\"dw\"\niat: .rva hint\n.long 0\n.quad 0\n.section .idata$6,\"dw\"\nhint: .short 0\n.asciz \"example\"\n.section .idata$7,\"dw\"\ndll: .asciz \"example.dll\"\n",
    );
    let verbose = Command::new("ld").args(["-m", "i386pep", "--verbose"]).output().unwrap();
    let text = String::from_utf8(verbose.stdout).unwrap();
    let script = text.split("==================================================").nth(1).unwrap();
    let opts = options(script);
    let candidate = link(&bytes, &opts).unwrap();
    let reference = reference_image(&bytes, script, opts.image_base);
    for (label, image) in [("reference", &reference), ("candidate", &candidate)] {
        let pe = u32::from_le_bytes(image[60..64].try_into().unwrap()) as usize;
        let directories = pe + 24 + 112;
        let import = u32::from_le_bytes(image[directories + 8..directories + 12].try_into().unwrap()) as u64;
        let iat = u32::from_le_bytes(image[directories + 96..directories + 100].try_into().unwrap()) as u64;
        let (rva, file, _) = section(image, b".idata");
        assert_eq!(import, rva);
        assert!(iat > rva);
        assert_eq!(&image[file + 20..file + 40], &[0; 20]);
        let slot = file + (iat - rva) as usize;
        let hint_rva = u64::from_le_bytes(image[slot..slot + 8].try_into().unwrap());
        assert!(hint_rva >= rva, "{label}: IAT entry {hint_rva:#x} precedes import section {rva:#x}, slot {slot:#x}");
        let hint = file + (hint_rva - rva) as usize;
        assert_eq!(&image[hint + 2..hint + 10], b"example\0");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn default_script_bounds_include_common_storage_and_runtime_lists() {
    let bytes = object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.comm pool,12,3\n.data\n.quad __bss_start__, __bss_end__, pool, __CTOR_LIST__\n",
    );
    let verbose = Command::new("ld").args(["-m", "i386pep", "--verbose"]).output().unwrap();
    let text = String::from_utf8(verbose.stdout).unwrap();
    let script = text.split("==================================================").nth(1).unwrap();
    let opts = options(script);
    let candidate = link(&bytes, &opts).unwrap();
    let reference = reference_image(&bytes, script, opts.image_base);
    for image in [&reference, &candidate] {
        let (bss, _, _) = section(image, b".bss");
        let (lists, contents) = raw(image, ctor_section(script));
        let (_, data, _) = section(image, b".data");
        let pointers: Vec<_> =
            (0..4).map(|i| u64::from_le_bytes(image[data + i * 8..data + i * 8 + 8].try_into().unwrap())).collect();
        assert_eq!(pointers[0], opts.image_base + bss);
        assert_eq!(pointers[1], opts.image_base + bss + 12);
        assert_eq!(pointers[2], opts.image_base + bss);
        // `__CTOR_LIST__` addresses the list's -1 sentinel.
        let ctor = usize::try_from(pointers[3] - opts.image_base - lists).unwrap();
        assert_eq!(&contents[ctor..ctor + 8], &[255; 8]);
    }
}

#[cfg(target_os = "linux")]
fn base_relocations(image: &[u8]) -> Vec<u64> {
    let pe = u32::from_le_bytes(image[60..64].try_into().unwrap()) as usize;
    let start = pe + 24 + 112 + 40;
    let directory = u32::from_le_bytes(image[start..start + 4].try_into().unwrap()) as u64;
    let size = u32::from_le_bytes(image[start + 4..start + 8].try_into().unwrap()) as usize;
    if directory == 0 {
        return Vec::new();
    }
    let (rva, file, _) = section(image, b".reloc");
    let mut offset = file + (directory - rva) as usize;
    let end = offset + size;
    let mut slots = Vec::new();
    while offset < end {
        let page = u32::from_le_bytes(image[offset..offset + 4].try_into().unwrap()) as u64;
        let size = u32::from_le_bytes(image[offset + 4..offset + 8].try_into().unwrap()) as usize;
        assert!(size >= 8);
        for item in image[offset + 8..offset + size].as_chunks::<2>().0 {
            let v = u16::from_le_bytes(*item);
            if v >> 12 != 0 {
                slots.push(page + u64::from(v & 0xfff));
            }
        }
        offset += size;
    }
    slots.sort_unstable();
    slots
}

#[test]
#[cfg(target_os = "linux")]
fn replacement_can_select_common_into_a_named_output() {
    let bytes = object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.comm pool,12,3\n.data\n.quad begin,end,pool\n",
    );
    let text = "SECTIONS { . = __image_base__ + 0x1000; .text : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .arena ALIGN(0x1000) : { begin = .; *(COMMON) end = .; } }";
    let opts = options(text);
    let candidate = link(&bytes, &opts).unwrap();
    let reference = reference_image(&bytes, text, opts.image_base);
    for image in [&reference, &candidate] {
        let (rva, _, _) = section(image, b".arena");
        let (_, file, _) = section(image, b".data");
        let expected = [rva, rva + 12, rva];
        for (i, value) in expected.iter().enumerate() {
            assert_eq!(
                u64::from_le_bytes(image[file + i * 8..file + i * 8 + 8].try_into().unwrap()),
                opts.image_base + value
            );
        }
    }
}

#[test]
#[cfg(target_os = "linux")]
fn script_code_alignment_uses_executable_nop_padding() {
    let bytes = object_from(".text\n.globl mainCRTStartup\nmainCRTStartup: nop\n.section .fini,\"xr\"\nret\n");
    let text = "SECTIONS { . = __image_base__ + 0x1000; .text : { *(.text) . = ALIGN(8); *(.fini) } }";
    let opts = options(text);
    let image = link(&bytes, &opts).unwrap();
    let (_, file, _) = section(&image, b".text");
    assert_eq!(&image[file..file + 8], &[0x90; 8]);
    assert_eq!(image[file + 8], 0xc3);
    let reference = reference_image(&bytes, text, opts.image_base);
    let (_, ref_file, _) = section(&reference, b".text");
    assert_eq!(reference[ref_file + 8], 0xc3);
}

#[test]
fn provide_reads_script_expressions_and_data() {
    let bytes = object_from(".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n");
    let image = link(
        &bytes,
        &options("SECTIONS { .text : { *(.text) } PROVIDE(a = 7); PROVIDE(b = a + 8); .check : { LONG(b) } }"),
    )
    .unwrap();
    let (_, off, _) = section(&image, b".check");
    assert_eq!(&image[off..off + 4], &15u32.to_le_bytes());
}

#[test]
fn gnu_output_section_start_stop() {
    let bytes = object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: leaq holder(%rip), %rax\nret\n.section myset,\"dr\"\n.long 1,2\n.data\nholder: .quad __start_myset, __stop_myset\n",
    );
    for script in ["SECTIONS { .text : { *(.text) } myset : { *(myset) LONG(3) } .data : { *(.data) } }", ""] {
        let mut opts = options(script);
        if script.is_empty() {
            opts.script_sections = None;
        }
        opts.gc_sections = true;
        let image = link(&bytes, &opts).unwrap();
        let (rva, _, _) = section(&image, b"myset");
        let (_, off, _) = section(&image, b".data");
        let end = if script.is_empty() { 8 } else { 12 };
        assert_eq!(u64::from_le_bytes(image[off..off + 8].try_into().unwrap()), opts.image_base + rva);
        assert_eq!(u64::from_le_bytes(image[off + 8..off + 16].try_into().unwrap()), opts.image_base + rva + end);
    }
}

#[test]
fn generated_reloc_obeys_script_addresses_and_bounds() {
    let bytes = object_from(".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.quad rs, re, image_end\n");
    let opts = options(
        "SECTIONS { .text : { *(.text) } .data : { *(.data) } .reloc ALIGN(0x10000) : { rs = .; *(.reloc) re = .; } image_end = .; sz = SIZEOF(.reloc); .after : { LONG(sz) } }",
    );
    let image = link(&bytes, &opts).unwrap();
    let (rva, _, _) = section(&image, b".reloc");
    assert_eq!(rva, 0x10000);
    let (_, data, _) = section(&image, b".data");
    let (_, after, _) = section(&image, b".after");
    let size = u32::from_le_bytes(image[after..after + 4].try_into().unwrap()) as u64;
    assert!(size >= 12);
    for (i, delta) in [(0, 0), (8, size), (16, size)] {
        assert_eq!(
            u64::from_le_bytes(image[data + i..data + i + 8].try_into().unwrap()),
            opts.image_base + rva + delta
        );
    }
}

#[test]
fn generated_exports_precede_script_data_and_define_bounds() {
    let bytes = object_from(".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.quad es, ee\n");
    let mut opts = options(
        "SECTIONS { .text : { *(.text) } .data : { *(.data) } .exports ALIGN(0x10000) : { es = .; *(.edata) ee = .; LONG(0x12345678) } .check : { LONG(SIZEOF(.exports)) } }",
    );
    opts.dll = true;
    opts.export_all_symbols = true;
    let image = link(&bytes, &opts).unwrap();
    let (rva, off, _) = section(&image, b".exports");
    assert_eq!(rva, 0x10000);
    let (_, data, _) = section(&image, b".data");
    let end = u64::from_le_bytes(image[data + 8..data + 16].try_into().unwrap());
    let size = (end - opts.image_base - rva) as usize;
    assert!(size > 40);
    assert_eq!(&image[off + size..off + size + 4], &0x12345678u32.to_le_bytes());
    assert_eq!(u64::from_le_bytes(image[data..data + 8].try_into().unwrap()), opts.image_base + rva);
}

#[test]
fn pseudo_reloc_input_brackets_table_and_precedes_following_inputs() {
    let bytes = object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: movq dv(%rip), %rax\nret\n.globl _pei386_runtime_relocator\n_pei386_runtime_relocator: ret\n.section .rdata,\"dr\"\n.quad ps, pe\n.section .tail,\"dr\"\n.long 0x12345678\n",
    );
    let mut opts = options(
        "SECTIONS { .text : { *(.text) } .rdata : { *(.rdata) ps = .; KEEP(*(.rdata_runtime_pseudo_reloc)) pe = .; *(.tail) LONG(pe - ps) } }",
    );
    opts.auto_import = true;
    opts.runtime_pseudo_reloc = true;
    opts.auto_import_symbols.push("dv".into());
    let imports = [bald_coff_archive::ShortImport {
        direct_dll: false,
        machine: 0x8664,
        dll: "data.dll".into(),
        name: "dv".into(),
        import_name: "dv".into(),
        import_type: 1,
        name_type: 1,
        ordinal_or_hint: 0,
        library: String::new(),
        member: (0, 0),
    }];
    let alias = object_from(".weak dv\n.set dv, __imp_dv\n");
    let objects = [CoffObject::parse("input.o", &bytes).unwrap(), CoffObject::parse("alias.o", &alias).unwrap()];
    let mut timer = bald_timing::Timer::new(false, false, std::time::Instant::now(), None, None);
    let image = bald_pe_write_link::link_with_pdb_timed(&objects, &imports, &opts, &mut timer, None).unwrap().image;
    let (rva, off, _) = section(&image, b".rdata");
    let start = u64::from_le_bytes(image[off..off + 8].try_into().unwrap());
    let end = u64::from_le_bytes(image[off + 8..off + 16].try_into().unwrap());
    assert_eq!(start, opts.image_base + rva + 16);
    assert_eq!(end - start, 24);
    assert_eq!(&image[off + 40..off + 44], &0x12345678u32.to_le_bytes());
    assert_eq!(&image[off + 44..off + 48], &24u32.to_le_bytes());
}

#[test]
fn i386_generated_reloc_and_identifier_bounds() {
    let bytes = object_for(
        ".text\n.globl _mainCRTStartup\n_mainCRTStartup: movl $holder, %eax\nret\n.data\nholder: .long ___start_myset, ___stop_myset, rs, re\n.section myset,\"dr\"\n.long 1,2\n",
        "i686-windows-gnu",
    );
    let mut opts = options(
        "SECTIONS { .text : { *(.text) } .data : { *(.data) } myset : { *(myset) } .reloc ALIGN(0x10000) : { rs = .; *(.reloc) re = .; } .check : { LONG(SIZEOF(.reloc)) } }",
    );
    opts.machine = 0x14c;
    opts.image_base = 0x400000;
    opts.entry = "_mainCRTStartup".into();
    opts.gc_sections = true;
    let image = link(&bytes, &opts).unwrap();
    let (set, _, _) = section(&image, b"myset");
    let (reloc, _, _) = section(&image, b".reloc");
    let (_, off, _) = section(&image, b".data");
    let (_, check, _) = section(&image, b".check");
    let size = u32::from_le_bytes(image[check..check + 4].try_into().unwrap()) as u64;
    for (i, rva) in [(0, set), (4, set + 8), (8, reloc), (12, reloc + size)] {
        assert_eq!(u32::from_le_bytes(image[off + i..off + i + 4].try_into().unwrap()) as u64, opts.image_base + rva);
    }
}

#[test]
fn insert_accepts_empty_default_descriptions_for_both_pe_emulations() {
    for (triple, machine) in [("x86_64-windows-gnu", 0x8664), ("i686-windows-gnu", 0x14c)] {
        let bytes = object_for(".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n", triple);
        for dll in [false, true] {
            for anchor in [".eh_frame", ".debug_gdb_scripts", ".zdebug_info", ".zdebug_gdb_scripts"] {
                for side in ["BEFORE", "AFTER"] {
                    let mut opts = options(&format!("SECTIONS {{ .extra : {{ LONG(1) }} }} INSERT {side} {anchor};"));
                    opts.machine = machine;
                    opts.image_base = 0x400000;
                    opts.dll = dll;
                    let image =
                        link(&bytes, &opts).unwrap_or_else(|e| panic!("{triple} dll={dll} {side} {anchor}: {e:#}"));
                    let (_, file, _) = section(&image, b".extra");
                    assert_eq!(&image[file..file + 4], &[1, 0, 0, 0]);
                }
            }
        }
    }
}

fn direct_import(dll: &str, symbol: &str, library: &str) -> bald_coff_archive::ShortImport {
    bald_coff_archive::ShortImport {
        machine: 0x8664,
        dll: dll.into(),
        name: symbol.into(),
        import_name: symbol.into(),
        import_type: 0,
        name_type: 1,
        direct_dll: true,
        ordinal_or_hint: 0,
        library: library.into(),
        member: (0, 0),
    }
}
fn import_dlls(image: &[u8]) -> Vec<String> {
    let (rva, file, _) = section(image, b".idata");
    let mut result = Vec::new();
    for descriptor in image[file..].as_chunks::<20>().0 {
        let name = u32::from_le_bytes(descriptor[12..16].try_into().unwrap()) as u64;
        if name == 0 {
            break;
        }
        let at = file + usize::try_from(name - rva).unwrap();
        let end = image[at..].iter().position(|&b| b == 0).unwrap();
        result.push(String::from_utf8(image[at..at + end].to_vec()).unwrap());
    }
    result
}
#[test]
fn direct_dll_order_uses_the_sanitized_synthetic_object_name() {
    let bytes = object_from(".text\n.globl mainCRTStartup\nmainCRTStartup: call alpha\ncall zeta\nret\n");
    let objects = [CoffObject::parse("input.o", &bytes).unwrap()];
    let imports = [direct_import("zeta.dll", "zeta", "a/zeta.dll"), direct_import("alpha.dll", "alpha", "z/alpha.dll")];
    let mut opts = PeOptions { gnu_ld: true, ..PeOptions::default() };
    for script in
        [None, bald_script_parse::parse("SECTIONS { .text : { *(.text) } .idata : { *(.idata$*) } }").unwrap().sections]
    {
        opts.script_sections = script;
        let mut timer = bald_timing::Timer::new(false, false, std::time::Instant::now(), None, None);
        let image = bald_pe_write_link::link_with_pdb_timed(&objects, &imports, &opts, &mut timer, None).unwrap().image;
        assert_eq!(import_dlls(&image), ["alpha.dll", "zeta.dll"]);
    }
}
#[test]
fn scripted_mixed_imports_keep_native_and_synthetic_reservations() {
    let bytes = object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: call extra\nret\n.section .idata$2,\"dw\"\n.rva ilt\n.long 0,0\n.rva dllname,iat\n.section .idata$4,\"dw\"\nilt: .rva hint\n.long 0\n.quad 0\n.section .idata$5,\"dw\"\niat: .rva hint\n.long 0\n.quad 0\n.section .idata$6,\"dw\"\nhint: .short 0\n.asciz \"native\"\n.section .idata$7,\"dw\"\ndllname: .asciz \"native.dll\"\n",
    );
    let objects = [CoffObject::parse("lib2.a(native.o)", &bytes).unwrap()];
    let imports = [direct_import("lib.dll", "extra", "z/lib.dll")];
    for padding in ["", "LONG(0x12345678)"] {
        let opts = options(&format!(
            "SECTIONS {{ .text : {{ *(.text) }} .idata : {{ {padding} KEEP(SORT(*)(.idata$2)) KEEP(SORT(*)(.idata$3)) LONG(0); LONG(0); LONG(0); LONG(0); LONG(0); . = ALIGN(8); KEEP(SORT(*)(.idata$4)) __IAT_start__ = .; SORT(*)(.idata$5) __IAT_end__ = .; KEEP(SORT(*)(.idata$6)) KEEP(SORT(*)(.idata$7)) }} }}"
        ));
        let mut timer = bald_timing::Timer::new(false, false, std::time::Instant::now(), None, None);
        let image = bald_pe_write_link::link_with_pdb_timed(&objects, &imports, &opts, &mut timer, None).unwrap().image;
        let (rva, file, _) = section(&image, b".idata");
        let shift = if padding.is_empty() { 0 } else { 4 };
        let first = u32::from_le_bytes(image[file + shift + 12..file + shift + 16].try_into().unwrap()) as u64;
        let at = file + (first - rva) as usize;
        assert_eq!(&image[at..at + 11], b"native.dll\0");
        let second = u32::from_le_bytes(image[file + shift + 32..file + shift + 36].try_into().unwrap()) as u64;
        let at = file + (second - rva) as usize;
        assert_eq!(&image[at..at + 8], b"lib.dll\0");
    }
}
