use bald_coff::CoffObject;
use bald_pe_write_plan::PeOptions;
use std::process::Command;

fn object() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input.s");
    let output = dir.path().join("input.o");
    std::fs::write(&source, ".text\n.globl mainCRTStartup\nmainCRTStartup: leaq holder(%rip), %rax\nret\n.data\nholder: .quad begin, end\n.section .mydata,\"dw\"\n.long 11,22\n").unwrap();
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
        "SECTIONS { .mydata : { begin = .; *(.mydata) end = .; BYTE(7) } } INSERT AFTER .data;",
        "SECTIONS { .mydata : { begin = .; end = .; } } INSERT AFTER .data;",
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
