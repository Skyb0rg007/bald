//! `/wholearchive` over short import objects, whole import libraries and
//! mixed LTO archives, fresh and warm, against lld-link.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::byte_object;
use crate::lld_link_fixture::le;
use std::ffi::OsStr;

#[test]
fn whole_archive_import_objects_follow_scope_and_gc_for_every_kind() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let name = format!("{}api", arch.prefix());
        for kind in [0, 1, 2] {
            for linker in LINKERS {
                let entry = f.entry(arch, "");
                let one = f.imp(&name, "one.dll", arch, kind);
                let two = f.imp(&name, "two.dll", arch, kind);
                for scope in ["/wholearchive".to_owned(), format!("/wholearchive:{}", one.display())] {
                    for (gc, imports) in [("/opt:ref", 0), ("/opt:noref", 1)] {
                        let (image, _) = f.link(linker, "eager", &[&entry, &one], &[&scope, gc]);
                        assert_eq!(image.imports(), imports, "{arch:?} {kind} {linker:?} {scope} {gc}");
                    }
                }
                let stderr = f.link_fails(linker, "duplicate", &[&entry, &one, &two], &["/wholearchive", "/opt:ref"]);
                assert!(stderr.to_lowercase().contains("duplicate"), "{stderr}");
            }
        }
    }
}

#[test]
fn mixed_lto_archives_keep_import_policy_when_warm() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    std::fs::write(f.path("ir.c"), "int ir_value(void) { return 42; }").unwrap();
    for arch in ARCHES {
        let prefix = arch.prefix();
        let entry = f.entry(arch, &format!(".data\n{} {prefix}ir_value,{prefix}native_value\n", arch.word()));
        let native = f.cc("native", &format!(".text\n.globl {prefix}native_value\n{prefix}native_value:ret\n"), arch);
        for lto in ["full", "thin"] {
            let target = format!("{}-windows-msvc", arch.name());
            f.tool("clang", &["-target", &target, "-O2", &format!("-flto={lto}"), "-c", "ir.c", "-o", "ir.obj"]);
            let short = f.imp(&format!("{prefix}api"), "mixed.dll", arch, 0).with_extension("obj");
            let mixed = f.path("mixed.lib");
            let _ = std::fs::remove_file(&mixed);
            f.tool(
                "llvm-ar",
                &["rcs".as_ref(), "mixed.lib".as_ref(), native.as_os_str(), "ir.obj".as_ref(), short.as_os_str()],
            );
            for (whole, gc) in [(false, true), (true, false), (true, true), (false, false), (true, false)] {
                let whole_flag = format!("/wholearchive:{}", mixed.display());
                let mut flags = if whole { vec![whole_flag.as_str()] } else { vec![] };
                flags.extend([if gc { "/opt:ref" } else { "/opt:noref" }, "/incremental"]);
                let mut counts = Vec::new();
                for (linker, cached) in [(Linker::Lld, false), (Linker::Bald, false), (Linker::Bald, true)] {
                    f.cache = cached.then(|| f.path(&format!("mixed-cache-{}-{lto}", arch.name())));
                    let mut all = flags.clone();
                    if linker == Linker::Bald {
                        all.extend(["--no-fork", "--threads=1"]);
                    }
                    let name = if cached { "mixed-image-cached" } else { "mixed-image-fresh" };
                    let (image, _) = f.link(linker, name, &[&entry, &mixed], &all);
                    counts.push(image.imports());
                    let data = image.section(b".data");
                    for pointer in data[..2 * arch.width()].chunks(arch.width()) {
                        assert!(le(pointer) > image.base, "{arch:?} {lto} {linker:?}");
                    }
                }
                assert_eq!(counts, [usize::from(whole && !gc); 3], "{arch:?} {lto} whole={whole} gc={gc}");
            }
        }
    }
}

/// A DATA member defines only its IAT spelling; a bare reference can still
/// pull a real data definition from another archive.
#[test]
fn whole_archive_data_imports_leave_bare_names_to_other_archives() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let data = f.imp("item", "data.dll", Arch::X64, 1);
    let provider = f.cc("data-provider", ".data\n.globl item\nitem:.quad 42\n", Arch::X64);
    let archive = f.path("data-provider.lib");
    f.tool("llvm-ar", &[OsStr::new("rcs"), archive.as_os_str(), provider.as_os_str()]);
    let entry = f.entry(Arch::X64, ".data\n.quad item\n");
    let whole = format!("/wholearchive:{}", data.display());
    for linker in LINKERS {
        let (image, _) = f.link(linker, "whole-data", &[&entry, &archive], &[&whole]);
        assert_eq!(le(image.bytes(image.data_pointer(8, 0), 8)), 42, "{linker:?}");
    }
}

/// `/wholearchive` over a whole import library from either producer keeps
/// raw, space, quote and backslash export names under `/opt:ref` and
/// `/opt:noref`, fresh and retained.
#[test]
fn whole_import_libraries_keep_byte_identities_under_ref_and_noref() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    let provider = f.path("p.obj");
    byte_object(&provider, &[(b"foo", 17)], None, false);
    let entry = f.path("c.obj");
    byte_object(&entry, &[(b"entry", 1)], None, false);
    for name in [&b"ascii"[..], b"a\xffb", b"a space", b"a\"quote", b"slash\\\"quote\\"] {
        let spelling = if name.contains(&b'"') { name.to_vec() } else { [b"\"", name, b"\""].concat() };
        std::fs::write(f.path("x.def"), [b"EXPORTS ", spelling.as_slice(), b"=foo\n"].concat()).unwrap();
        for producer in LINKERS {
            f.cache = None;
            let output = f
                .command(producer)
                .args(["/dll", "/noentry", "/nodefaultlib"])
                .arg(&provider)
                .args(["/def:x.def", "/out:x.dll", "/implib:x.lib"])
                .output()
                .unwrap();
            assert!(output.status.success(), "{producer:?}: {}", String::from_utf8_lossy(&output.stderr));
            let exports: Vec<_> = Image::read(&f.path("x.dll")).export_entries().into_iter().map(|(n, _)| n).collect();
            assert_eq!(exports, [name], "{producer:?}");
            for (gc, expected) in [("/opt:ref", vec![]), ("/opt:noref", vec![(b"x.dll".to_vec(), name.to_vec())])] {
                let flags = ["/nodefaultlib", "/wholearchive:x.lib", gc];
                for consumer in LINKERS {
                    let runs: &[bool] = if consumer == Linker::Bald { &[false, true, true, false] } else { &[false] };
                    for &retained in runs {
                        f.cache = retained.then(|| f.path("cache"));
                        let flags = [&flags[..], if retained { &["/incremental"] } else { &[] }].concat();
                        let (image, _) = f.link(consumer, "whole-import", &[&entry], &flags);
                        assert_eq!(
                            image.import_entries(),
                            expected,
                            "{producer:?} {consumer:?} {gc} {name:?} {retained}"
                        );
                    }
                }
            }
        }
    }
}
