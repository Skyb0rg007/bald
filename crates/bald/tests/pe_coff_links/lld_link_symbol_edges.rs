//! lld-link names with special meaning: the load configuration's spelling per
//! machine, constructor lists merged into code, an explicit `_start` entry
//! and locals of discarded COMDATs.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;

#[test]
fn load_config_spelling_depends_on_the_machine() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let (good, wrong) = if arch == Arch::I386 {
            ("__load_config_used", "_load_config_used")
        } else {
            ("_load_config_used", "__load_config_used")
        };
        let entry = f.entry(arch, &format!(".section .rdata,\"dr\"\n.globl {wrong}\n{wrong}:.long 4\n"));
        assert_eq!(f.link(Linker::Bald, "wrongcfg", &[&entry], &[]).0.directory(10), (0, 0), "{arch:?}");
        let entry = f.entry(
            arch,
            &format!(".section .rdata,\"dr\"\n.globl {wrong},{good}\n{wrong}:.long 4\n{good}:.long 8,0\n"),
        );
        let (image, _) = f.link(Linker::Bald, "rightcfg", &[&entry], &[]);
        assert_eq!(image.directory(10), (image.find(b".rdata").unwrap().rva + 4, 8), "{arch:?}");
    }
}

#[test]
fn constructor_lists_merged_into_code_keep_their_sentinels() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, ".data\n.quad __CTOR_LIST__\n.section .ctors,\"dw\"\n.quad entry\n");
    let (image, _) = f.link(Linker::Bald, "ctor", &[&entry], &["/lldmingw", "/merge:.ctors=.text"]);
    let list = image.data_pointer(8, 0);
    assert_eq!(image.bytes(list, 8), [0xff; 8]);
    assert_eq!(image.bytes(list + 16, 8), [0; 8]);
}

#[test]
fn an_explicit_start_entry_is_not_replaced_by_a_default() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let object = f.cc("start", ".text\n.globl _start\n_start:ret\n", Arch::X64);
    for linker in LINKERS {
        let (image, _) = f.link(linker, "start", &[&object], &["/entry:_start"]);
        assert_eq!(image.entry, image.find(b".text").unwrap().rva, "{linker:?}");
    }
}

#[test]
fn a_discarded_comdats_local_cannot_bind_an_unrelated_global() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, "");
    let winner = f.cc("winner", ".section .text$f,\"xr\",discard,f\n.globl f\nf:ret\n", Arch::X64);
    let loser = f.cc(
        "loser",
        ".section .text$f,\"xr\",discard,f\n.globl f\nf:ret\n.def collision;.scl 3;.type 0;.endef\ncollision:ret\n.data\n.quad collision\n",
        Arch::X64,
    );
    let real = f.cc("real", ".data\n.globl collision\ncollision:.quad 42\n", Arch::X64);
    for linker in LINKERS {
        let out = f.path("discarded.exe");
        std::fs::write(&out, b"previous image").unwrap();
        let stderr = f.link_fails(linker, "discarded", &[&entry, &winner, &loser, &real], &[]);
        assert!(stderr.contains("discarded section"), "{linker:?}: {stderr}");
        if linker == Linker::Bald {
            assert_eq!(std::fs::read(&out).unwrap(), b"previous image");
        }
    }
}
