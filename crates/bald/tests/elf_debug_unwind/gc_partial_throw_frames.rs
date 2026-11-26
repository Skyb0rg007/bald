//! A C++ throw through a destructor caught after `--gc-sections`, with the
//! throwing object linked whole or after two partial links (bald, then LLD),
//! by LLD and by bald as `ld.lld`.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use std::path::Path;
use std::process::Command;

/// `.eh_frame_hdr`'s table, which must point at `.eh_frame` and list every
/// FDE (from `readelf`) as sorted `(pc, FDE address)` pairs; the FDE pcs.
fn checked_search_table(image: &Path) -> Vec<u64> {
    let elf = Image::read(image);
    let frames = elf.expect(".eh_frame");
    let output = Command::new("readelf").arg("--debug-dump=frames").arg(image).output().unwrap();
    let mut fdes: Vec<(u64, u64)> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.contains(" FDE "))
        .map(|line| {
            let offset = u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap();
            let pc = line.split_once("pc=").unwrap().1.split_once("..").unwrap().0;
            (u64::from_str_radix(pc, 16).unwrap(), frames.addr + offset)
        })
        .collect();
    fdes.sort();
    let header = elf.expect(".eh_frame_hdr");
    let bytes = elf.contents(header);
    assert_eq!(bytes[0], 1);
    let mut at = 4;
    let mut read = |encoding: u8| {
        let field = header.addr + at as u64;
        let raw = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        at += 4;
        let value = match encoding & 15 {
            3 => u64::from(raw),
            11 => raw as i32 as i64 as u64,
            form => panic!("pointer form {form:#x}"),
        };
        match encoding & 0x70 {
            0 => value,
            0x10 => field.wrapping_add(value),
            0x30 => header.addr.wrapping_add(value),
            application => panic!("pointer application {application:#x}"),
        }
    };
    assert_eq!(read(bytes[1]), frames.addr);
    let count = read(bytes[2]);
    let table: Vec<(u64, u64)> = (0..count).map(|_| (read(bytes[3]), read(bytes[3]))).collect();
    assert_eq!(table, fdes);
    fdes.iter().map(|&(pc, _)| pc).collect()
}

#[test]
fn throw_through_gc_and_partial_links_unwinds_from_a_searchable_table() {
    let Some(links) = AsmLinks::ready(&["clang++", "readelf"], false) else { return };
    links.write(
        "frames.cc",
        "struct Guard { int *p; ~Guard(){++*p;} };\n\
         extern \"C\" __attribute__((noinline)) void keep(int *p){Guard g{p}; throw 42;}\n\
         extern \"C\" __attribute__((noinline)) void drop(int *p){Guard g{p}; throw 17;}\n",
    );
    links.write(
        "main.cc",
        "extern \"C\" void keep(int*); int main(){int n=0; \
         try{keep(&n);}catch(int value){return value==42 && n==1 ? 0:91;}return 92;}\n",
    );
    for name in ["frames", "main"] {
        let flags = ["-ffunction-sections", "-fdata-sections", "-O1", "-c"];
        links.tool("clang++", &[&flags[..], &[format!("{name}.cc").as_str(), "-o", &format!("{name}.o")]].concat());
    }
    let [lld, bald] = links.lld_pair(bald_test_support_lld::Flavor::LdLld);
    for partial in [false, true] {
        let mut object = "frames.o";
        if partial {
            links.link_to_ok(&bald, "partial.o", &["-r", "frames.o"], false);
            links.link_to_ok(&lld, "partial2.o", &["-r", "partial.o"], false);
            object = "partial2.o";
        }
        for linker in [&lld, &bald] {
            let mut args = vec![format!("--ld-path={}", linker.display())];
            if linker == &bald {
                args.push("-Wl,--no-fork,--threads=1".into());
            }
            args.extend(["-Wl,--gc-sections,--eh-frame-hdr", "main.o", object, "-o", "throw"].map(String::from));
            let output =
                Command::new("clang++").current_dir(links.path("")).env("BALD_CACHE", "0").args(&args).output();
            let output = output.unwrap();
            assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(links.exit_code("throw"), Some(0), "{args:?}");
            let pcs = checked_search_table(&links.path("throw"));
            let symbols = Image::read(&links.path("throw")).symbols();
            assert!(pcs.contains(&symbols["keep"]), "{args:?}");
            assert!(!symbols.contains_key("drop"), "{args:?}");
        }
    }
}
