//! Exception, TLS and PDB tables and library inputs, against lld-link.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::le;
use crate::lld_link_fixture::u32_at;
use bald_test_support_pe::pe::contains_bytes;

#[test]
fn i386_pdata_is_not_an_x64_exception_table() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let table: Vec<u8> = [9u32, 1, 2, 3, 4, 5].iter().flat_map(|word| word.to_le_bytes()).collect();
    for payload in [vec![0x55; 4], table] {
        let bytes: Vec<String> = payload.iter().map(u8::to_string).collect();
        let entry = f.entry(Arch::I386, &format!(".section .pdata,\"dr\"\n.byte {}\n", bytes.join(",")));
        for linker in LINKERS {
            let (image, _) = f.link(linker, "pdata", &[&entry], &[]);
            assert_eq!(image.section(b".pdata"), payload, "{linker:?}");
            assert_eq!(image.directory(3), (image.find(b".pdata").unwrap().rva, payload.len() as u32), "{linker:?}");
        }
    }
}

#[test]
fn local_absolute_weak_fallback_resolves_other_objects() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let provider = f.cc(&format!("weak-{}", arch.name()), ".weak foo\n.set foo,42\n", arch);
        let mut data = std::fs::read(&provider).unwrap();
        let symbols = u32_at(&data, 8) as usize;
        let weak = (0..u32_at(&data, 12) as usize)
            .map(|i| symbols + i * 18)
            .find(|&at| data[at + 16] == 105)
            .expect("assembler emitted no weak external");
        let fallback = u32_at(&data, weak + 18) as usize;
        data[symbols + fallback * 18 + 16] = 3;
        std::fs::write(&provider, data).unwrap();
        let entry = f.entry(arch, &format!(".data\n{} foo\n", arch.word()));
        for linker in LINKERS {
            let (image, _) = f.link(linker, "weak", &[&entry, &provider], &["/include:foo"]);
            assert_eq!(le(image.section(b".data")), 42, "{arch:?} {linker:?}");
        }
    }
}

#[test]
fn default_library_prefers_the_working_directory() {
    if !available(&["llvm-lib"]) {
        return;
    }
    let f = Fixture::new();
    std::fs::create_dir(f.path("search")).unwrap();
    for (directory, value) in [("", 33), ("search", 11)] {
        let provider =
            f.cc(&format!("provider-{value}"), &format!(".text\n.globl foo\nfoo:mov ${value},%eax\nret\n"), Arch::X64);
        let out = format!("/out:{}", f.path(directory).join("choice.lib").display());
        f.tool("llvm-lib", &[out.as_ref(), provider.as_os_str()]);
    }
    let entry = f.entry(Arch::X64, ".text\ncall foo\n.section .drectve,\"yn\"\n.ascii \" /defaultlib:choice\"\n");
    let libpath = format!("/libpath:{}", f.path("search").display());
    for linker in LINKERS {
        let (image, _) = f.link(linker, "search", &[&entry], &[&libpath]);
        let text = image.section(b".text");
        assert!(contains_bytes(text, b"\xb8\x21\0\0\0\xc3"), "{linker:?}");
        assert!(!contains_bytes(text, b"\xb8\x0b\0\0\0\xc3"), "{linker:?}");
    }
}

#[test]
fn bsd_and_darwin_archives_extract_named_members() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, ".text\ncall foo\n");
    let provider = f.cc("a-long-member-name", ".text\n.globl foo\nfoo:mov $73,%eax\nret\n", Arch::X64);
    for format in ["bsd", "darwin"] {
        let library = f.path(&format!("{format}.lib"));
        f.tool(
            "llvm-ar",
            &[format!("--format={format}").as_ref(), "rcs".as_ref(), library.as_os_str(), provider.as_os_str()],
        );
        for linker in LINKERS {
            let (image, _) = f.link(linker, "archive", &[&entry, &library], &[]);
            assert!(contains_bytes(image.section(b".text"), b"\xb8\x49\0\0\0\xc3"), "{format} {linker:?}");
        }
    }
}

#[test]
fn import_only_pdb_keeps_import_publics() {
    if !available(&["llvm-pdbutil"]) {
        return;
    }
    let f = Fixture::new();
    let provider = f.cc("provider", ".text\n.globl api\napi:ret\n", Arch::X64);
    let status = f
        .command(Linker::Lld)
        .args(["/dll", "/noentry", "/export:api", "/out:provider.dll", "/implib:provider.lib"])
        .arg(&provider)
        .status()
        .unwrap();
    assert!(status.success());
    for linker in LINKERS {
        let flags = ["/machine:x64", "/entry:api", "/debug:full", "/pdb:import.pdb"];
        f.link(linker, "import", &[f.path("provider.lib")], &flags);
        let dump = f.tool("llvm-pdbutil", &["dump", "-publics", "import.pdb"]);
        let dump = String::from_utf8_lossy(&dump.stdout);
        for name in ["`api`", "`__imp_api`"] {
            assert!(dump.contains(name), "{linker:?} {name}: {dump}");
        }
    }
}

/// LLD also accepts this malformed directory. Check storage bounds and
/// failure atomicity directly; it must not patch the following bytes.
#[test]
fn tls_directory_cannot_overwrite_the_next_contribution() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let tls = if arch == Arch::I386 { "__tls_used" } else { "_tls_used" };
        let entry = f.entry(
            arch,
            &format!(
                ".section .rdata$A,\"dr\"\n.globl {tls}\n{tls}:.long 0\n.section .rdata$B,\"dr\"\n.space 64,0x77\n.section .tls$,\"dw\"\n.byte 0\n"
            ),
        );
        std::fs::write(f.path("tls.exe"), "previous image").unwrap();
        let stderr = f.link_fails(Linker::Bald, "tls", &[&entry], &[]);
        assert!(stderr.contains("TLS directory") && !stderr.contains("panicked"), "{arch:?}: {stderr}");
        assert_eq!(std::fs::read(f.path("tls.exe")).unwrap(), b"previous image");
    }
}
