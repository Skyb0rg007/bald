//! Symbol tables whose string table is declared empty: nameless symbols
//! link through archives and partial stages, and a nonzero name offset is
//! rejected rather than read from the bytes that follow the table.

use bald_test_support_base::i386;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;

const WIDE: &str = ".text\nmov .Lpointer(%rip),%rax\nmov (%rax),%edi\nmov $60,%eax\nsyscall\n\
    .data\n.Lpointer: .quad .Lvalue\n.Lvalue: .long 42\n.section .note.GNU-stack,\"\",@progbits\n";
const NARROW: &str = ".text\nmov .Lpointer,%eax\nmov (%eax),%ebx\nmov $1,%eax\nint $0x80\n\
    .data\n.Lpointer: .long .Lvalue\n.Lvalue: .long 42\n.section .note.GNU-stack,\"\",@progbits\n";

fn get(bytes: &[u8], at: usize, size: usize) -> u64 {
    bytes[at..at + size].iter().rev().fold(0, |value, byte| value << 8 | u64::from(*byte))
}

fn put(bytes: &mut [u8], at: usize, size: usize, value: u64) {
    bytes[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
}

/// The fixture; when `execute`, only with GNU ld 2.44 on a host that runs
/// i386 programs.
fn ready(execute: bool) -> Option<AsmLinks> {
    let t = AsmLinks::ready(&["clang", "ar"], execute)?;
    if !execute {
        return Some(t);
    }
    t.obj_for("probe", "i386-linux-gnu", &[], ".globl _start\n_start: mov $1,%eax\nxor %ebx,%ebx\nint $0x80\n");
    t.link_to_ok(&gnu_ld(), "probe", &["-m", "elf_i386", "probe.o"], false);
    if !i386::run(&t.path("probe")).is_ok_and(|output| output.status.success()) {
        eprintln!("skipping: host cannot run 32-bit x86 programs");
        return None;
    }
    Some(t)
}

/// `empty.o`, which reads a word through a pointer in `.data` with only
/// unnamed symbols and exits with it.
fn object(t: &AsmLinks, wide: bool) -> String {
    if wide { t.obj("empty", WIDE) } else { t.obj_for("empty", "i386-linux-gnu", &[], NARROW) }
}

fn emulation(wide: bool) -> &'static [&'static str] {
    if wide { &[] } else { &["-m", "elf_i386"] }
}

fn exit_code(path: &Path) -> Option<i32> {
    i386::output(path, |_| {}).unwrap().status.code()
}

/// Give `object`'s `.symtab` a separate declared empty string table followed
/// by a valid NUL-terminated payload, and when `bad` is given store it as the
/// name of symbol 1, or of the last symbol made global when `global`.
fn mutate(t: &AsmLinks, object: &str, bad: Option<u32>, global: bool) {
    let path = t.path(object);
    let image = Image::read(&path);
    let mut data = std::fs::read(&path).unwrap();
    let wide = data[4] == 2;
    let (shoff, shentsize, shnum) = if wide {
        (get(&data, 40, 8) as usize, get(&data, 58, 2) as usize, get(&data, 60, 2) as usize)
    } else {
        (get(&data, 32, 4) as usize, get(&data, 46, 2) as usize, get(&data, 48, 2) as usize)
    };
    let symtab = image.sections.iter().position(|section| section.name == ".symtab").unwrap();
    let sym = &image.sections[symtab];
    let entries = (sym.offset as usize..(sym.offset + sym.size) as usize).step_by(sym.entsize as usize);
    for at in entries {
        assert_eq!(get(&data, at, 4), 0, "{object}: a named symbol");
    }
    let payload = data.len() as u64;
    data.extend_from_slice(b"\0following\0");
    let table = data.len();
    data.extend_from_slice(&std::fs::read(&path).unwrap()[shoff..shoff + shnum * shentsize]);
    let mut header = vec![0; shentsize];
    put(&mut header, 4, 4, 3);
    if wide {
        put(&mut header, 24, 8, payload);
        put(&mut header, 48, 8, 1);
    } else {
        put(&mut header, 16, 4, payload);
        put(&mut header, 32, 4, 1);
    }
    data.extend_from_slice(&header);
    let symtab_header = table + symtab * shentsize;
    put(&mut data, symtab_header + if wide { 40 } else { 24 }, 4, shnum as u64);
    if wide {
        put(&mut data, 40, 8, table as u64);
        put(&mut data, 60, 2, shnum as u64 + 1);
    } else {
        put(&mut data, 32, 4, table as u64);
        put(&mut data, 48, 2, shnum as u64 + 1);
    }
    if let Some(bad) = bad {
        let index = if global { sym.size / sym.entsize - 1 } else { 1 };
        let at = (sym.offset + index * sym.entsize) as usize;
        put(&mut data, at, 4, u64::from(bad));
        if global {
            data[at + if wide { 4 } else { 12 }] = 0x10;
            put(&mut data, symtab_header + if wide { 44 } else { 28 }, 4, index);
        }
    }
    std::fs::write(path, data).unwrap();
}

#[test]
fn nameless_relocations_execute_directly_from_archives_and_through_two_partial_stages() {
    let Some(t) = ready(true) else { return };
    let lld = reference_lld_path(Flavor::LdLld);
    for wide in [true, false] {
        let obj = object(&t, wide);
        let emulation = emulation(wide);
        for reference in [gnu_ld(), lld.clone()] {
            t.link_to_ok(
                &reference,
                "reference-control",
                &[emulation, &["--defsym=_start=ADDR(.text)", &obj]].concat(),
                false,
            );
            assert_eq!(exit_code(&t.path("reference-control")), Some(42), "{}", reference.display());
        }
        mutate(&t, &obj, None, false);
        std::fs::remove_file(t.path("empty.a")).ok();
        let archive = t.archive("empty", &[&obj]);
        let rejected = t.link_to(&lld, "lld-rejected", &[emulation, &["-r", &obj]].concat(), false);
        assert!(!rejected.status.success(), "LLD accepted a nameless partial link");
        for linker in [gnu_ld(), t.bald("ld.bfd"), t.bald("ld.lld")] {
            let direct = [obj.as_str()];
            let archived = ["--whole-archive", &archive, "--no-whole-archive"];
            for original in [&direct[..], &archived[..]] {
                for stages in 0..3 {
                    let mut inputs: Vec<String> = original.iter().map(|arg| (*arg).to_owned()).collect();
                    for stage in 0..stages {
                        let out = format!("partial-{stage}.o");
                        let args: Vec<&str> = inputs.iter().map(String::as_str).collect();
                        let bytes = t.link_to_ok(&linker, &out, &[emulation, &["-r"], &args].concat(), false);
                        let copy = format!("input-{stage}.o");
                        std::fs::write(t.path(&copy), bytes).unwrap();
                        inputs = vec![copy];
                    }
                    let args: Vec<&str> = inputs.iter().map(String::as_str).collect();
                    let flags = [emulation, &["--defsym=_start=ADDR(.text)"], &args].concat();
                    t.link_to_ok(&linker, "image", &flags, false);
                    let why = format!("wide {wide} {} {original:?} stages {stages}", linker.display());
                    assert_eq!(exit_code(&t.path("image")), Some(42), "{why}");
                }
            }
        }
    }
}

/// bald as GNU removes a failed link's output; as LLD it keeps it.
fn rejects_string_table(t: &AsmLinks, args: &[&str], output: &str, publication: bool) {
    for (personality, preserved) in [("ld.bfd", false), ("ld.lld", true)] {
        std::fs::write(t.path(output), b"previous output").unwrap();
        let result = t.link_to(&t.bald(personality), output, args, false);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success(), "{personality} {args:?}");
        assert!(stderr.contains("string table"), "{personality} {args:?}: {stderr}");
        if publication {
            let after = std::fs::read(t.path(output)).ok();
            assert_eq!(after, preserved.then(|| b"previous output".to_vec()), "{personality} {args:?}");
        }
    }
}

#[test]
fn nonzero_names_in_an_empty_string_table_reject_direct_and_archived_inputs() {
    let Some(t) = ready(false) else { return };
    for wide in [true, false] {
        for bad in [1, 2, u32::MAX] {
            let obj = object(&t, wide);
            mutate(&t, &obj, Some(bad), false);
            std::fs::remove_file(t.path("bad.a")).ok();
            t.tool("ar", &["rcS", "bad.a", &obj]);
            for inputs in [&[obj.as_str()][..], &["--whole-archive", "bad.a"]] {
                rejects_string_table(&t, &[&["-r"], inputs].concat(), "preserved", true);
            }
        }
    }
}

/// Missing and empty indexes have earlier GNU diagnostic and skip paths, so
/// the archive gets a valid index entry pointing at its member; the index's
/// own name is independent of the member's empty symbol string table.
#[test]
fn archive_index_probing_rejects_invalid_global_names() {
    let Some(t) = ready(false) else { return };
    for wide in [true, false] {
        for bad in [1, 2, u32::MAX] {
            let obj = object(&t, wide);
            mutate(&t, &obj, Some(bad), true);
            std::fs::remove_file(t.path("summary.a")).ok();
            t.tool("ar", &["rcS", "summary.a", &obj]);
            let contents = std::fs::read(t.path("summary.a")).unwrap();
            assert_eq!(&contents[..8], b"!<arch>\n");
            let name = b"following\0";
            let size = 8 + name.len();
            let member = 8 + 60 + size + (size & 1);
            let mut archive = contents[..8].to_vec();
            archive.extend_from_slice(format!("{:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", "/", 0, 0, 0, 0).as_bytes());
            archive.extend_from_slice(&1u32.to_be_bytes());
            archive.extend_from_slice(&(member as u32).to_be_bytes());
            archive.extend_from_slice(name);
            if size & 1 == 1 {
                archive.push(b'\n');
            }
            archive.extend_from_slice(&contents[8..]);
            assert_eq!(&archive[member..member + 60], &contents[8..68]);
            std::fs::write(t.path("summary.a"), archive).unwrap();
            rejects_string_table(&t, &["-r", "--start-group", "summary.a", "--end-group"], "partial", false);
        }
    }
}

#[test]
fn shared_library_with_an_empty_dynstr_links_only_with_null_names() {
    let Some(t) = ready(false) else { return };
    let lld = reference_lld_path(Flavor::LdLld);
    let source = ".text\n.globl exported\nexported: ret\n";
    for wide in [true, false] {
        let obj = if wide { t.obj("dso", source) } else { t.obj_for("dso", "i386-linux-gnu", &[], source) };
        t.link_to_ok(&lld, "libempty.so", &[emulation(wide), &["-shared", &obj]].concat(), false);
        let image = Image::read(&t.path("libempty.so"));
        let mut data = std::fs::read(t.path("libempty.so")).unwrap();
        let (shoff, shentsize) =
            if wide { (get(&data, 40, 8), get(&data, 58, 2)) } else { (get(&data, 32, 4), get(&data, 46, 2)) };
        let sym = image.sections.iter().find(|section| section.name == ".dynsym").unwrap();
        let strings = (shoff + u64::from(sym.link) * shentsize) as usize;
        put(&mut data, strings + if wide { 32 } else { 20 }, if wide { 8 } else { 4 }, 0);
        for at in (sym.offset..sym.offset + sym.size).step_by(sym.entsize as usize) {
            put(&mut data, at as usize, 4, 0);
        }
        for bad in [0, 1, 2, u32::MAX] {
            let mut changed = data.clone();
            put(&mut changed, (sym.offset + sym.entsize) as usize, 4, u64::from(bad));
            std::fs::write(t.path("libempty.so"), changed).unwrap();
            for personality in ["ld.bfd", "ld.lld"] {
                let result = t.link_to(&t.bald(personality), "consumer.so", &["-shared", "libempty.so"], false);
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert_eq!(result.status.success(), bad == 0, "wide {wide} {personality} name {bad}: {stderr}");
            }
        }
    }
}
