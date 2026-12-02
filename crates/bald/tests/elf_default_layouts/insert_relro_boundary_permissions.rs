#![cfg(target_os = "linux")]
//! GNU `INSERT` groups follow the eager/lazy RELRO boundary: GCC-driven PIEs
//! linked by GNU ld 2.44 and bald protect the same inserted data, and
//! retained links that move the group across `.data` match fresh ones.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, Section};
use bald_test_support_host_tools::elf_symbols::PT_GNU_RELRO;
use bald_test_support_host_tools::gcc_links::GccLinks;
use bald_test_support_host_tools::{gnu_ld, have};
use std::os::unix::process::ExitStatusExt;
use std::process::Command;

const SIGSEGV: i32 = 11;

fn relro_covers(image: &Image, section: &Section) -> bool {
    image
        .segments
        .iter()
        .any(|p| p.kind == PT_GNU_RELRO && p.vaddr <= section.addr && section.addr + section.size <= p.vaddr + p.memsz)
}

/// `BEFORE .data` belongs to RELRO only with eager binding; `AFTER .data`
/// stays writable; `AFTER .got` is still before the eager boundary.
#[test]
fn inserted_sections_take_the_relro_protection_of_their_anchor() {
    if !elf_x86_64_host() || !have(&["gcc"]) || !gnu_ld().is_file() {
        eprintln!("skipping: needs gcc and GNU ld 2.44 on an x86-64 Linux ELF host");
        return;
    }
    let t = GccLinks::new();
    t.write(
        "main.c",
        "__attribute__((section(\".mylist\"),used)) volatile int items[4]={1,2,3,4};\n\
         int main(int argc,char **argv){if(argc>1)items[1]=9;return items[1]==2?42:43;}\n",
    );
    let linkers = [
        (t.linker_dir("gnu", "ld.bfd", Some(&gnu_ld())), &[][..]),
        (t.linker_dir("bald", "ld.bfd", None), &["-Wl,--no-fork,--threads=1"][..]),
    ];
    let cases = [
        ("BEFORE .data", true, true, true),
        ("AFTER .data", true, true, false),
        ("AFTER .got", true, true, true),
        ("BEFORE .data", false, true, false),
        ("BEFORE .data", true, false, false),
        ("AFTER .anchor", true, true, true),
    ];
    for (anchor, eager, relro, protected) in cases {
        let prefix =
            if anchor == "AFTER .anchor" { "SECTIONS { .anchor : { BYTE(0) } } INSERT BEFORE .data; " } else { "" };
        t.write("insert.ld", &format!("{prefix}SECTIONS {{ .mylist : {{ KEEP(*(.mylist)) }} }} INSERT {anchor};"));
        let binding = if eager { "-Wl,-z,now" } else { "-Wl,-z,lazy" };
        let relro_flag = if relro { "-Wl,-z,relro" } else { "-Wl,-z,norelro" };
        for (folder, extra) in &linkers {
            let what = format!("{anchor} eager={eager} relro={relro} {}", folder.display());
            let args = [&["-O1", "-fPIE", "-pie", "main.c", "-Wl,-T,insert.ld", binding, relro_flag], *extra].concat();
            t.link(folder, "bfd", &args, "app");
            let image = Image::read(&t.path("app"));
            let section = image.expect(".mylist");
            assert_eq!(image.contents(section), b"\x01\0\0\0\x02\0\0\0\x03\0\0\0\x04\0\0\0", "{what}");
            assert_eq!(relro_covers(&image, section), protected, "{what}: {:?}", image.segments);
            let data = image.expect(".data");
            let data_protected = image
                .segments
                .iter()
                .any(|p| p.kind == PT_GNU_RELRO && p.vaddr <= data.addr && data.addr < p.vaddr + p.memsz);
            assert!(!data_protected, "{what}");
            let run = |args: &[&str]| Command::new(t.path("app")).args(args).status().unwrap();
            assert_eq!(run(&[]).code(), Some(42), "{what}");
            let write = run(&["write"]);
            if protected {
                assert_eq!(write.signal(), Some(SIGSEGV), "{what}: {write:?}");
            } else {
                assert_eq!(write.code(), Some(43), "{what}");
            }
        }
    }
}

#[test]
fn retained_links_moving_an_insert_across_data_match_fresh_ones() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        eprintln!("skipping: needs clang on an x86-64 Linux ELF host");
        return;
    }
    let t = AsmLinks::new();
    let bald = t.bald("ld.bfd");
    let obj = t.obj(
        "start",
        ".text\n.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n.data\n.quad 9\n.section .extra,\"aw\"\n.quad 17\n",
    );
    for side in ["BEFORE", "AFTER", "BEFORE"] {
        t.write("insert.ld", &format!("SECTIONS {{ .extra : {{ *(.extra) }} }} INSERT {side} .data;"));
        let args = ["-pie", "--no-dynamic-linker", "-z", "now", "-z", "relro", "-T", "insert.ld", &obj];
        t.incremental_pair(&bald, &args, true);
        let image = Image::read(&t.path("out"));
        assert_eq!(relro_covers(&image, image.expect(".extra")), side == "BEFORE", "{side}");
        assert_eq!(t.exit_code("out"), Some(42), "{side}");
    }
}
