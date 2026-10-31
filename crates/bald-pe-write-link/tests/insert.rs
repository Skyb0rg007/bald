use bald_coff::CoffObject;
use bald_pe_write_plan::PeOptions;
use std::process::Command;

fn object() -> Vec<u8> {
    object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: leaq holder(%rip), %rax\nret\n.data\nholder: .quad begin, end\n.section .mydata,\"dw\"\n.long 11,22\n",
    )
}
fn object_from(assembly: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input.s");
    let output = dir.path().join("input.o");
    std::fs::write(&source, assembly).unwrap();
    let tool = std::env::var_os("LLVM_MC").unwrap_or_else(|| "llvm-mc".into());
    let result = Command::new(tool)
        .args(["-triple=x86_64-windows-gnu", "-filetype=obj"])
        .arg(&source)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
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
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let reference = std::fs::read(output).unwrap();
    let candidate = link(&bytes, &opts).unwrap();
    for image in [&reference, &candidate] {
        let (rva, file, index) = section(image, b".mydata");
        let (_, data, data_index) = section(image, b".data");
        assert_eq!(index, data_index + 1);
        assert_eq!(&image[file..file + 8], &[11, 0, 0, 0, 22, 0, 0, 0]);
        for (offset, delta) in [(0, 0), (8, 8)] {
            let value =
                u64::from_le_bytes(image[data + offset..data + offset + 8].try_into().unwrap());
            assert_eq!(value, opts.image_base + rva + delta);
        }
    }
}

#[test]
fn script_order_changes_invalidate_image_policy() {
    let before =
        options("SECTIONS { .mydata : { begin = .; *(.mydata) end = .; } } INSERT BEFORE .data;");
    let after =
        options("SECTIONS { .mydata : { begin = .; *(.mydata) end = .; } } INSERT AFTER .data;");
    assert_ne!(
        bald_pe_guid_policy::fingerprint(&before),
        bald_pe_guid_policy::fingerprint(&after)
    );
}

#[test]
fn gnu_default_replacement_script_generates_tables_and_bounds() {
    let bytes = object();
    let reference = Command::new("ld")
        .args(["-m", "i386pep", "--verbose"])
        .output()
        .unwrap();
    assert!(reference.status.success());
    let output = String::from_utf8(reference.stdout).unwrap();
    let default = output
        .split("==================================================")
        .nth(1)
        .unwrap();
    let text =
        format!("{default}\nbegin = ADDR(.mydata); end = ADDR(.mydata) + SIZEOF(.mydata);\n");
    let opts = options(&text);
    let image = link(&bytes, &opts).unwrap();
    let (rva, file, _) = section(&image, b".mydata");
    let (_, data, _) = section(&image, b".data");
    assert_eq!(&image[file..file + 8], &[11, 0, 0, 0, 22, 0, 0, 0]);
    assert_eq!(
        u64::from_le_bytes(image[data..data + 8].try_into().unwrap()),
        opts.image_base + rva
    );
    assert_eq!(
        u64::from_le_bytes(image[data + 8..data + 16].try_into().unwrap()),
        opts.image_base + rva + 8
    );
    let (_, rdata, _) = section(&image, b".rdata");
    assert_eq!(
        &image[rdata..rdata + 32],
        &[
            255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255,
            255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0
        ]
    );
}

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
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    std::fs::read(output).unwrap()
}
#[test]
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
        assert_eq!(
            u64::from_le_bytes(image[file + 24..file + 32].try_into().unwrap()),
            24
        );
        assert_eq!(
            u64::from_le_bytes(image[data..data + 8].try_into().unwrap()),
            opts.image_base + rva
        );
        assert_eq!(
            u64::from_le_bytes(image[data + 8..data + 16].try_into().unwrap()),
            opts.image_base + rva + 24
        );
        assert_eq!(section(image, b".text").0, 0x2000);
        assert_eq!(&image[file + 40..file + 43], &[0x66, 0x55, 0x77]);
        assert_eq!(
            u64::from_le_bytes(image[file + 32..file + 40].try_into().unwrap()),
            opts.image_base + rva
        );
    }
}
#[test]
fn default_script_preserves_native_import_directory_and_iat() {
    let bytes = object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section .idata$2,\"dw\"\n.rva lookup\n.long 0,0\n.rva dll\n.rva iat\n.section .idata$4,\"dw\"\nlookup: .rva hint\n.long 0\n.quad 0\n.section .idata$5,\"dw\"\niat: .rva hint\n.long 0\n.quad 0\n.section .idata$6,\"dw\"\nhint: .short 0\n.asciz \"example\"\n.section .idata$7,\"dw\"\ndll: .asciz \"example.dll\"\n",
    );
    let verbose = Command::new("ld")
        .args(["-m", "i386pep", "--verbose"])
        .output()
        .unwrap();
    let text = String::from_utf8(verbose.stdout).unwrap();
    let script = text
        .split("==================================================")
        .nth(1)
        .unwrap();
    let opts = options(script);
    let candidate = link(&bytes, &opts).unwrap();
    let reference = reference_image(&bytes, script, opts.image_base);
    for image in [&reference, &candidate] {
        let pe = u32::from_le_bytes(image[60..64].try_into().unwrap()) as usize;
        let directories = pe + 24 + 112;
        let import =
            u32::from_le_bytes(image[directories + 8..directories + 12].try_into().unwrap()) as u64;
        let iat = u32::from_le_bytes(
            image[directories + 96..directories + 100]
                .try_into()
                .unwrap(),
        ) as u64;
        let (rva, file, _) = section(image, b".idata");
        assert_eq!(import, rva);
        assert!(iat > rva);
        assert_eq!(&image[file + 20..file + 40], &[0; 20]);
        let slot = file + (iat - rva) as usize;
        let hint_rva = u64::from_le_bytes(image[slot..slot + 8].try_into().unwrap());
        let hint = file + (hint_rva - rva) as usize;
        assert_eq!(&image[hint + 2..hint + 10], b"example\0");
    }
}

#[test]
fn default_script_bounds_include_common_storage_and_runtime_lists() {
    let bytes = object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.comm pool,12,3\n.data\n.quad __bss_start__, __bss_end__, pool, __CTOR_LIST__\n",
    );
    let verbose = Command::new("ld")
        .args(["-m", "i386pep", "--verbose"])
        .output()
        .unwrap();
    let text = String::from_utf8(verbose.stdout).unwrap();
    let script = text
        .split("==================================================")
        .nth(1)
        .unwrap();
    let opts = options(script);
    let candidate = link(&bytes, &opts).unwrap();
    let reference = reference_image(&bytes, script, opts.image_base);
    for image in [&reference, &candidate] {
        let (bss, _, _) = section(image, b".bss");
        let (rdata, _, _) = section(image, b".rdata");
        let (_, data, _) = section(image, b".data");
        let pointers: Vec<_> = (0..4)
            .map(|i| u64::from_le_bytes(image[data + i * 8..data + i * 8 + 8].try_into().unwrap()))
            .collect();
        assert_eq!(pointers[0], opts.image_base + bss);
        assert_eq!(pointers[1], opts.image_base + bss + 12);
        assert_eq!(pointers[2], opts.image_base + bss);
        assert_eq!(pointers[3], opts.image_base + rdata);
    }
}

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
fn script_code_alignment_uses_executable_nop_padding() {
    let bytes = object_from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: nop\n.section .fini,\"xr\"\nret\n",
    );
    let text =
        "SECTIONS { . = __image_base__ + 0x1000; .text : { *(.text) . = ALIGN(8); *(.fini) } }";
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
    let image = link(&bytes, &options("SECTIONS { .text : { *(.text) } PROVIDE(a = 7); PROVIDE(b = a + 8); .check : { LONG(b) } }")).unwrap();
    let (_, off, _) = section(&image, b".check");
    assert_eq!(&image[off..off+4], &15u32.to_le_bytes());
}

#[test]
fn gnu_output_section_start_stop() {
    let bytes = object_from(".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section myset,\"dr\"\n.long 1,2\n.data\n.quad __start_myset, __stop_myset\n");
    for script in ["SECTIONS { .text : { *(.text) } myset : { *(myset) LONG(3) } .data : { *(.data) } }", ""] {
        let mut opts = options(script);
        if script.is_empty() { opts.script_sections = None; }
        let image = link(&bytes, &opts).unwrap();
        let (rva, _, _) = section(&image, b"myset");
        let (_, off, _) = section(&image, b".data");
        let end = if script.is_empty() { 8 } else { 12 };
        assert_eq!(u64::from_le_bytes(image[off..off+8].try_into().unwrap()), opts.image_base+rva);
        assert_eq!(u64::from_le_bytes(image[off+8..off+16].try_into().unwrap()), opts.image_base+rva+end);
    }
}
