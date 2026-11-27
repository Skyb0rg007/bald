#![cfg(target_os = "linux")]
//! Output section characteristics of `$`-grouped inputs with differing
//! permissions, with and without `/merge:`, compared with lld-link and
//! ld.lld's MinGW driver; and GNU constructor lists merged into `.rdata`.

use crate::lld_link_fixture::Image;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use bald_test_support_pe::pe::pe_command;

/// Each section's (name, characteristics, initialized bytes) whose name is
/// in `names`, sorted.
fn sections(t: &AsmLinks, names: &[&[u8]]) -> Vec<(Vec<u8>, u32, Vec<u8>)> {
    let image = Image::read(&t.path("out"));
    let mut rows: Vec<_> = image
        .sections
        .iter()
        .filter(|section| names.contains(&&section.name[..]))
        .map(|section| {
            let at = section.offset as usize;
            let bytes = image.data[at..at + section.size.min(section.raw) as usize].to_vec();
            (section.name.clone(), section.characteristics, bytes)
        })
        .collect();
    rows.sort();
    rows
}

#[test]
fn grouped_sections_keep_their_output_characteristics() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let flags = ["xr", "dr", "dw", "dws", "xrw"];
    let groups: String =
        flags.iter().enumerate().map(|(i, flag)| format!(".section mix${i},\"{flag}\"\n.long {}\n", i + 1)).collect();
    let object = t.obj_for("win", "x86_64-windows-msvc", &[], &format!(".text\n.globl entry\nentry: ret\n{groups}"));
    for mingw in [false, true] {
        let pair = t.lld_pair(if mingw { Flavor::LdLld } else { Flavor::LldLink });
        let merges: &[&str] = if mingw { &[""] } else { &["", "mix=target", "mix=new", "mix=.rdata", "mix=.pdata"] };
        for merge in merges {
            let mut names: Vec<&[u8]> = vec![b"mix", b"target", b"new"];
            let mut options = if mingw {
                vec!["-m", "i386pep", "-e", "entry", "--subsystem", "console", "-o", "out"]
            } else {
                vec!["/entry:entry", "/subsystem:console", "/nodefaultlib", "/out:out"]
            };
            let flag = format!("/merge:{merge}");
            if !merge.is_empty() {
                options.push(&flag);
                names.push(merge.split_once('=').unwrap().1.as_bytes());
            }
            options.push(&object);
            let observed: Vec<_> = pair
                .iter()
                .map(|linker| {
                    t.run_ok(linker, &options);
                    sections(&t, &names)
                })
                .collect();
            assert_eq!(observed[0], observed[1], "mingw={mingw} merge={merge}");
            if merge.is_empty() {
                let mut rows = observed[0].clone();
                assert_eq!(rows.len(), 5, "mingw={mingw}");
                rows.sort_by(|a, b| a.2.cmp(&b.2));
                let characteristics: Vec<u32> = rows.iter().map(|row| row.1).collect();
                assert_eq!(
                    characteristics,
                    [0x6000_0020, 0x4000_0040, 0xc000_0040, 0xd000_0040, 0xe000_0020],
                    "mingw={mingw}"
                );
            }
        }
    }
}

#[test]
fn gnu_constructor_lists_stay_contiguous_across_merges() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    t.write(
        "ctors.c",
        r#"
extern void *__CTOR_LIST__[], *__DTOR_LIST__[];
#pragma section(".ctors",read)
#pragma section(".dtors",read)
int value;
void one(void) { value+=20; }
void two(void) { value+=22; }
__declspec(allocate(".ctors")) void (*ctor)(void)=one;
__declspec(allocate(".dtors")) void (*dtor)(void)=two;
int entry(void) {
 if (__CTOR_LIST__[0]!=(void*)-1 || __CTOR_LIST__[2]!=0) return 1;
 if (__DTOR_LIST__[0]!=(void*)-1 || __DTOR_LIST__[2]!=0) return 2;
 ((void(*)(void))__CTOR_LIST__[1])(); ((void(*)(void))__DTOR_LIST__[1])();
 return value;
}
"#,
    );
    t.tool("clang", &["--target=x86_64-windows-msvc", "-O1", "-c", "ctors.c", "-o", "ctors.obj"]);
    let lld_link = t.bald("lld-link");
    for merge in [false, true] {
        let flags: &[&str] = if merge { &["/merge:.ctors=.rdata", "/merge:.dtors=.rdata"] } else { &[] };
        let args = ["/lldmingw", "/entry:entry", "/subsystem:console", "/nodefaultlib", "/out:out", "ctors.obj"];
        t.run_ok(&lld_link, &[&args[..], flags].concat());
        match pe_command(&t.path("out")) {
            Some(mut command) => assert_eq!(command.status().unwrap().code(), Some(42), "merge={merge}"),
            None => eprintln!("skipping: no PE runner for the constructor-list program"),
        }
        if merge {
            let image = Image::read(&t.path("out"));
            assert!(image.find(b".ctors").is_none() && image.find(b".dtors").is_none());
        }
    }
}
