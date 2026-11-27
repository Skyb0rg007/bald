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

/// Exception records of `width` bytes, each its key then `fill` repeated.
fn records(keys: &[u32], width: usize, fill: impl Fn(u32) -> u8) -> Vec<u8> {
    keys.iter().flat_map(|&key| [key.to_le_bytes().to_vec(), vec![fill(key); width - 4]].concat()).collect()
}

/// `.pdata` records sort by key, stably; i386 has no exception table format
/// and keeps odd-sized input bytes.
#[test]
fn exception_records_sort_stably_by_their_machine_width() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let stable: Vec<u8> = [0x3000u32, 0x1000, 0x1000, 0x2000]
        .iter()
        .flat_map(|&v| [v, v + 1, v + 1].iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<_>>())
        .collect();
    for (arch, width) in [(Arch::I386, 4), (Arch::X64, 12), (Arch::Arm64, 8)] {
        let mut payloads = vec![records(&[9, 1, 5], width, |key| key as u8)];
        if arch == Arch::I386 {
            payloads.push(vec![9, 8, 7, 6, 5]);
        } else {
            let words = width / 4;
            payloads.push(stable.chunks(12).flat_map(|record| record[..words * 4].to_vec()).collect());
        }
        for payload in payloads {
            let mut expected = payload.clone();
            if arch != Arch::I386 {
                let mut sorted: Vec<_> = payload.chunks(width).collect();
                sorted.sort_by_key(|record| u32_at(record, 0));
                expected = sorted.concat();
            }
            let bytes: Vec<String> = payload.iter().map(u8::to_string).collect();
            for suffix in ["", "$A"] {
                let entry = f.entry(arch, &format!(".section .pdata{suffix},\"dr\"\n.byte {}\n", bytes.join(",")));
                for flags in [&[][..], &["/incremental"]] {
                    for linker in LINKERS {
                        let (image, _) = f.link(linker, "records", &[&entry], flags);
                        let (rva, size) = image.directory(3);
                        assert_eq!(size as usize, payload.len(), "{arch:?} {suffix} {flags:?} {linker:?}");
                        assert_eq!(image.bytes(rva, payload.len()), expected, "{arch:?} {suffix} {flags:?} {linker:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn warm_exception_record_edits_match_fresh_links() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    for (arch, width) in [(Arch::X64, 12), (Arch::Arm64, 8)] {
        for value in [0x3000u32, 0x1000, 0x5000] {
            let words: Vec<String> =
                (0..width / 4).map(|i| (if i == 0 { value } else { value + 4 }).to_string()).collect();
            let entry = f.entry(arch, &format!(".section .pdata,\"dr\"\n.long {}\n", words.join(",")));
            let table = |f: &Fixture, name: &str| {
                let (image, _) = f.link(Linker::Bald, name, &[&entry], &["/incremental", "/debug"]);
                let (rva, size) = image.directory(3);
                image.bytes(rva, size as usize).to_vec()
            };
            f.cache = Some(f.path("cache"));
            let warm = table(&f, "cached");
            f.cache = None;
            assert_eq!(warm, table(&f, "cold"), "{arch:?} {value:#x}");
        }
    }
}

#[test]
fn compiler_unwind_records_are_sorted_and_associated() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in [Arch::X64, Arch::Arm64] {
        let mut source = String::new();
        for (name, section) in [("entry", "B"), ("second", "A")] {
            source += &format!(".section .text${section},\"xr\"\n.globl {name}\n.seh_proc {name}\n{name}:\n");
            source += if arch == Arch::X64 {
                "push %rbp\n.seh_pushreg %rbp\n.seh_endprologue\npop %rbp\nret\n"
            } else {
                ".seh_endprologue\nret\n"
            };
            source += ".seh_endproc\n";
        }
        let object = f.cc("unwind", &source, arch);
        let width = if arch == Arch::X64 { 12 } else { 8 };
        for linker in LINKERS {
            let (image, _) = f.link(linker, "unwind", &[&object], &["/opt:noref"]);
            let pdata = image.section(b".pdata");
            assert_eq!(pdata.len(), width * 2, "{arch:?} {linker:?}");
            let text = image.find(b".text").unwrap();
            let text_end = text.rva + text.size;
            let mut starts = Vec::new();
            for record in pdata.chunks(width) {
                let start = u32_at(record, 0);
                starts.push(start);
                assert!(text.rva <= start && start < text_end, "{arch:?} {linker:?}");
                let unwind = if arch == Arch::X64 {
                    let end = u32_at(record, 4);
                    assert!(start < end && end <= text_end, "{arch:?} {linker:?}");
                    u32_at(record, 8)
                } else {
                    u32_at(record, 4)
                };
                if arch == Arch::X64 || unwind & 3 == 0 {
                    let unwind_data = image.sections.iter().any(|s| {
                        [&b".rdata"[..], b".xdata"].contains(&s.name.as_slice())
                            && s.rva <= unwind
                            && unwind < s.rva + s.size
                    });
                    assert!(unwind_data, "{arch:?} {linker:?} {unwind:#x}");
                }
            }
            assert!(starts.is_sorted(), "{arch:?} {linker:?}");
        }
    }
}

#[test]
fn tls_directory_truncations_are_refused_without_borrowing() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for (arch, size) in [(Arch::I386, 24), (Arch::X64, 40), (Arch::Arm64, 40)] {
        let tls = if arch == Arch::I386 { "__tls_used" } else { "_tls_used" };
        for fill in [0, 0x77] {
            for length in 0..=size {
                let entry = f.entry(
                    arch,
                    &format!(".section .rdata$A,\"dr\"\n.globl {tls}\n{tls}:\n.space {length}\n.section .rdata$B,\"dr\"\n.space 64,{fill}\n"),
                );
                std::fs::write(f.path("truncated.exe"), "previous").unwrap();
                let (image, output) = f.try_link(Linker::Bald, "truncated", &[&entry], &[]);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(!stderr.contains("panicked"), "{stderr}");
                let Some(image) = image else {
                    assert!(length < size && stderr.contains("TLS directory"), "{arch:?} {length}: {stderr}");
                    assert_eq!(std::fs::read(f.path("truncated.exe")).unwrap(), b"previous");
                    continue;
                };
                assert_eq!(length, size, "{arch:?}");
                let (rva, extent) = image.directory(9);
                assert_eq!(extent, size, "{arch:?}");
                assert!(image.bytes(rva, size as usize).iter().all(|&b| b == 0), "{arch:?} {fill}");
            }
        }
    }
}

#[test]
fn complete_tls_directories_address_template_index_and_callbacks() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let tls = if arch == Arch::I386 { "__tls_used" } else { "_tls_used" };
        let (word, prefix) = (arch.word(), arch.prefix());
        let fields = format!("{word} begin,end,index,callbacks\n.long 0,0\n");
        let split = |template: &str| {
            format!(
                ".section .rdata$T,\"dr\"\n.globl {tls}\n{tls}:\n{fields}.section .data,\"dw\"\nindex:.long 0\n\
                 .section .rdata$C,\"dr\"\ncallbacks:{word} {prefix}entry,0\n.section .tls$A,\"dw\"\n.byte 99\nbegin:\n{template}end:\n"
            )
        };
        let inline = format!(
            ".section .tls$A,\"dw\"\nbegin:.long 0x12345678\nend:\n.data\nindex:.long 0\n.section .rdata,\"dr\"\n\
             callbacks:{word} {prefix}entry,0\n.globl {tls}\n{tls}:\n{fields}"
        );
        for (source, template) in
            [(split(".byte 42,43\n"), &[42u8, 43][..]), (split(""), &[]), (inline, &[0x78, 0x56, 0x34, 0x12])]
        {
            let entry = f.entry(arch, &source);
            for linker in LINKERS {
                let (image, _) = f.link(linker, "tls-valid", &[&entry], &[]);
                let (rva, size) = image.directory(9);
                let width = arch.width();
                assert_eq!(size as usize, width * 4 + 8, "{arch:?} {linker:?}");
                let field = |i: usize| (le(image.bytes(rva + (i * width) as u32, width)) - image.base) as u32;
                let (start, end, index, callbacks) = (field(0), field(1), field(2), field(3));
                assert_eq!((end - start) as usize, template.len(), "{arch:?} {linker:?}");
                if !template.is_empty() {
                    assert_eq!(image.bytes(start, template.len()), template, "{arch:?} {linker:?}");
                }
                assert_eq!(image.u32(index), 0, "{arch:?} {linker:?}");
                let pointers = [le(image.bytes(callbacks, width)), le(image.bytes(callbacks + width as u32, width))];
                assert_eq!(pointers, [image.base + u64::from(image.entry), 0], "{arch:?} {linker:?}");
            }
        }
    }
}
