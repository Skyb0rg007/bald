//! Mixed ABS/COMMON selection follows the full resolver and exact live users.
use bald_pe_incr_model::Resolved;
use bald_pe_incr_pseudo_state::View;
use bald_pe_incr_state::state::State;
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, read_at_rva, run, tools};
use std::process::Command;
#[test]
fn mixed_nonsection_providers_coalesce_select_retire_and_restore_imports() {
    if !tools() || !has("llvm-dlltool") {
        return;
    }
    for (target, machine, dll_machine, base, pointer, width) in [
        ("x86_64-w64-windows-gnu", "x64", "i386:x86-64", "values", ".quad", 8usize),
        ("i686-w64-windows-gnu", "x86", "i386", "_values", ".long", 4),
        ("aarch64-pc-windows-msvc", "arm64", "arm64", "values", ".quad", 8),
    ] {
        let runtime = if machine == "x86" { "__pei386_runtime_relocator" } else { "_pei386_runtime_relocator" };
        for (derived, pdb) in [(false, false), (true, false), (false, true), (true, true)] {
            for merged in [None::<&str>] {
                for absolute_first in [false, true] {
                    for start_common in [false, true] {
                        if pdb && !has("llvm-pdbutil") {
                            continue;
                        }
                        let t = P::new();
                        std::fs::write(t.path("provider.def"), "LIBRARY provider.dll\nEXPORTS\nvalues DATA\n").unwrap();
                        run(Command::new("llvm-dlltool")
                            .args(["-m", dll_machine, "-d"])
                            .arg(t.path("provider.def"))
                            .arg("-l")
                            .arg(t.path("provider.lib")));
                        let compile = |name: &str, source: String| {
                            std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
                            run(Command::new("clang")
                                .args(["-target", target, "-c"])
                                .arg(t.path(&format!("{name}.s")))
                                .arg("-o")
                                .arg(t.path(&format!("{name}.obj"))));
                        };
                        let source = if derived { "alias" } else { base };
                        compile(
                            "consumer",
                            format!(
                                ".text\n.globl entry,{runtime}\nentry:\n{runtime}: ret\n.data\n.globl pointer\npointer: {pointer} {source}+12\n"
                            ),
                        );
                        compile(
                            "unchanged",
                            ".data\n.globl sentinel\nsentinel: .quad 0x123456789abcdef0\n.zero 65536\n".into(),
                        );
                        let link = |fresh: bool| {
                            let prefix = if fresh { "fresh" } else { "warm" };
                            if fresh {
                                let _ = std::fs::remove_file(t.path("fresh.cache"));
                                let _ = std::fs::remove_file(t.path("fresh.cache.pe-incr"));
                            }
                            let mut command = Command::new(bald_executable());
                            command
                                .args([
                                    "--no-fork",
                                    "--threads=1",
                                    "--stats",
                                    "--enable-auto-import",
                                    "/incremental",
                                    "/nodefaultlib",
                                    "/entry:entry",
                                    "/subsystem:console",
                                    "/opt:noref",
                                    "/safeseh:no",
                                ])
                                .arg(format!("/machine:{machine}"))
                                .arg(format!("/out:{}", t.path(&format!("{prefix}.exe")).display()))
                                .arg(t.path("consumer.obj"));
                            if absolute_first {
                                command.arg(t.path("absolute.obj"));
                            }
                            command
                                .arg(t.path("definition.obj"))
                                .arg(t.path("peer.obj"))
                                .arg(t.path("unchanged.obj"))
                                .arg(t.path("provider.lib"));
                            if !absolute_first {
                                command.arg(t.path("absolute.obj"));
                            }

                            command.env("BALD_CACHE", t.path(&format!("{prefix}.cache")));
                            if let Some(merged) = merged {
                                command.arg(format!("/merge:{merged}"));
                            }
                            if derived {
                                command.arg(format!("/alternatename:alias={base}"));
                            }
                            if pdb {
                                command
                                    .arg("/debug:full")
                                    .arg(format!("/pdb:{}", t.path(&format!("{prefix}.pdb")).display()));
                            }
                            let output = command.output().unwrap();
                            assert!(
                                output.status.success(),
                                "{target} derived={derived} pdb={pdb}: {}",
                                String::from_utf8_lossy(&output.stderr)
                            );
                            String::from_utf8(output.stderr).unwrap()
                        };
                        // Include a smaller coalesced provider, an alignment-only change,
                        // and removals which leave another provider or restore the DLL.
                        let mut old_span = None;
                        for (generation, (one, two, alignment, absolute)) in [
                            (None, None, 4, None),
                            (Some(64), None, 4, Some(0x123456u64)),
                            (Some(8192), Some(32), 4, Some(0x123456)),
                            (Some(16), Some(32), 1024, None),
                            (None, Some(32), 1024, Some(0x123456)),
                            (None, None, 4, Some(0x123456)),
                            (Some(128), Some(64), 4, Some(0x123456)),
                            (Some(32), Some(64), 4, None),
                            (None, None, 4, None),
                        ]
                        .into_iter()
                        .skip(usize::from(start_common))
                        .enumerate()
                        {
                            for (name, size) in [("definition", one), ("peer", two)] {
                                let common = size.map_or_else(String::new, |size| {
                                format!(".comm {base},{size},2\n.section .drectve,\"yn\"\n.ascii \" -aligncomm:{base},{}\"\n", u64::trailing_zeros(alignment))
                            });
                                compile(name, format!(".data\n.long {generation}\n{common}"));
                            }
                            let binding = absolute
                                .map_or_else(String::new, |value| format!(".globl {base}\n.set {base},{value}\n"));
                            compile("absolute", format!(".data\n.long {generation}\n{binding}"));
                            let log = link(false);
                            assert!(
                                generation == 0 || log.contains("patch-link:"),
                                "{target} derived={derived} pdb={pdb} merged={merged:?} start_common={start_common} generation={generation}: {log}"
                            );
                            link(true);
                            let bytes = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
                            let state = State::decode(&bytes).unwrap();
                            let fresh_bytes = std::fs::read(t.path("fresh.cache.pe-incr")).unwrap();
                            let fresh_state = State::decode(&fresh_bytes).unwrap();
                            let import = format!("__imp_{base}");
                            assert_eq!(
                                state.resolve(import.as_bytes()).is_some(),
                                fresh_state.resolve(import.as_bytes()).is_some(),
                                "{target} generation={generation} derived={derived} absolute_first={absolute_first}: IAT binding membership"
                            );
                            let imports = |prefix: &str| {
                                let output = Command::new("llvm-readobj")
                                    .arg("--coff-imports")
                                    .arg(t.path(&format!("{prefix}.exe")))
                                    .output()
                                    .unwrap();
                                assert!(output.status.success());
                                String::from_utf8(output.stdout)
                                    .unwrap()
                                    .lines()
                                    .map(str::trim)
                                    .filter(|line| line.starts_with("Name:") || line.starts_with("Symbol:"))
                                    .map(str::to_owned)
                                    .collect::<Vec<_>>()
                            };
                            assert_eq!(
                                imports("warm"),
                                imports("fresh"),
                                "{target} generation={generation} derived={derived} absolute_first={absolute_first}: loader import membership"
                            );
                            let size = one.into_iter().chain(two).max();
                            let view = View::parse(state.pseudo.as_deref().unwrap()).unwrap();
                            assert_eq!(view.table.used, u32::from(size.is_none() && absolute.is_none()));
                            for (prefix, selected) in [("warm", &state), ("fresh", &fresh_state)] {
                                let expected = match (selected.resolve(source.as_bytes()), size, absolute) {
                                    (Some(Resolved::Defined { rva, out }), Some(size), _) => {
                                        let output = &selected.outputs[out as usize];
                                        assert!(rva >= output.rva && rva + size <= output.rva + output.size);
                                        assert!(rva.is_multiple_of(size.next_power_of_two().clamp(1, 16)));
                                        assert!(
                                            rva.is_multiple_of(alignment),
                                            "{target} {prefix} generation={generation} derived={derived} pdb={pdb} merged={merged:?} start_common={start_common}: selected RVA {rva:#x} /ALIGNCOMM {alignment} is stale"
                                        );
                                        assert_eq!(
                                            selected.resolve(source.as_bytes()),
                                            selected.resolve(base.as_bytes()),
                                            "{target} {prefix} generation={generation} derived={derived} pdb={pdb} merged={merged:?} start_common={start_common}: stale source alias"
                                        );
                                        if merged.is_some() {
                                            assert_eq!(
                                                read_at_rva(&t.path(&format!("{prefix}.exe")), rva, size as usize),
                                                vec![0; size as usize],
                                                "{prefix}: newly exposed COMMON bytes must be zero"
                                            );
                                        }
                                        selected.image_base + rva + 12
                                    }
                                    (Some(Resolved::Address(rva)), None, None) => {
                                        let imports = Command::new("llvm-readobj")
                                            .arg("--coff-imports")
                                            .arg(t.path(&format!("{prefix}.exe")))
                                            .output()
                                            .unwrap();
                                        let text = String::from_utf8_lossy(&imports.stdout);
                                        let iat = text
                                            .lines()
                                            .find_map(|line| line.trim().strip_prefix("ImportAddressTableRVA:"))
                                            .map(str::trim)
                                            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                                            .unwrap();
                                        assert_eq!(rva, iat);
                                        selected.image_base + rva + 12
                                    }
                                    (Some(Resolved::Absolute(value)), None, Some(expected)) => {
                                        assert_eq!(value, expected);
                                        value + 12
                                    }
                                    other => panic!("{prefix} COMMON binding class {other:?}"),
                                };
                                let Some(Resolved::Defined { rva, .. }) = selected.resolve(b"pointer") else {
                                    panic!("missing consumer");
                                };
                                assert_eq!(
                                    read_at_rva(&t.path(&format!("{prefix}.exe")), rva, width),
                                    &expected.to_le_bytes()[..width]
                                );
                            }
                            for (prefix, selected) in [("warm", &state), ("fresh", &fresh_state)] {
                                let Some(Resolved::Defined { rva, .. }) = selected.resolve(b"sentinel") else {
                                    panic!("missing sentinel");
                                };
                                assert_eq!(
                                    read_at_rva(&t.path(&format!("{prefix}.exe")), rva, 8),
                                    0x123456789abcdef0u64.to_le_bytes()
                                );
                                let Some(Resolved::Defined { rva, .. }) = selected.resolve(b"entry") else {
                                    panic!("missing entry");
                                };
                                let expected: &[u8] =
                                    if machine == "arm64" { &[0xc0, 0x03, 0x5f, 0xd6] } else { &[0xc3] };
                                assert_eq!(
                                    read_at_rva(&t.path(&format!("{prefix}.exe")), rva, expected.len()),
                                    expected
                                );
                            }
                            let span = match (state.resolve(base.as_bytes()), size) {
                                (Some(Resolved::Defined { rva, .. }), Some(size)) => Some((rva, size)),
                                _ => None,
                            };
                            if pdb {
                                let actual = pdb_publics(&t.path("warm.pdb"), &t.path("warm.exe"));
                                let expected = pdb_publics(&t.path("fresh.pdb"), &t.path("fresh.exe"));
                                assert_eq!(
                                    actual.keys().collect::<Vec<_>>(),
                                    expected.keys().collect::<Vec<_>>(),
                                    "{target} generation={generation}: PDB public membership"
                                );
                                for (name, (rva, flags)) in &actual {
                                    if let Some(Resolved::Defined { rva: target, .. } | Resolved::Address(target)) =
                                        state.resolve(name.as_bytes())
                                    {
                                        assert_eq!(*rva, target, "{name}: stale COMMON public");
                                    }
                                    assert_eq!(
                                        *flags, expected[name].1,
                                        "{target} generation={generation} derived={derived} merged={merged:?} start_common={start_common}: {name} PDB public flags"
                                    );
                                }
                                let contributions = pdb_contributions(&t.path("warm.pdb"), &t.path("warm.exe"));
                                if let Some(span) = span {
                                    assert!(
                                        contributions.contains(&span),
                                        "{target} generation={generation}: absent COMMON contribution {span:?}"
                                    );
                                }
                                if let Some(old) = old_span.filter(|old| Some(*old) != span) {
                                    assert!(
                                        !contributions.contains(&old),
                                        "{target} generation={generation}: stale COMMON contribution {old:?}"
                                    );
                                }
                            }
                            old_span = span;
                            let before = std::fs::read(t.path("warm.exe")).unwrap();
                            assert!(link(false).contains("null-link:"));
                            assert_eq!(std::fs::read(t.path("warm.exe")).unwrap(), before);
                        }
                    }
                }
            }
        }
    }
}
fn pdb_contributions(pdb: &std::path::Path, image: &std::path::Path) -> Vec<(u64, u64)> {
    let bytes = std::fs::read(pdb).unwrap();
    let reader = bald_pdb_msf::msf::Reader::new(&bytes).unwrap();
    let dbi = reader.stream(3).unwrap().unwrap();
    let word16 = |b: &[u8], at| u16::from_le_bytes(b[at..at + 2].try_into().unwrap());
    let word32 = |b: &[u8], at| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let image = std::fs::read(image).unwrap();
    let pe = word32(&image, 0x3c) as usize;
    let sections = pe + 24 + usize::from(word16(&image, pe + 20));
    let start = 64 + word32(&dbi, 24) as usize;
    let end = start + word32(&dbi, 28) as usize;
    dbi[start + 4..end]
        .as_chunks::<28>()
        .0
        .iter()
        .map(|row| {
            let number = word16(row, 0);
            let base = word32(&image, sections + (usize::from(number) - 1) * 40 + 12);
            (u64::from(base) + u64::from(word32(row, 4)), u64::from(word32(row, 8)))
        })
        .collect()
}

fn pdb_publics(pdb: &std::path::Path, image: &std::path::Path) -> std::collections::BTreeMap<String, (u64, u32)> {
    run(Command::new("llvm-pdbutil").args(["dump", "-summary", "-publics"]).arg(pdb));
    let bytes = std::fs::read(pdb).unwrap();
    let reader = bald_pdb_msf::msf::Reader::new(&bytes).unwrap();
    let info = reader.stream(1).unwrap().unwrap();
    let dbi = reader.stream(3).unwrap().unwrap();
    let word16 = |data: &[u8], at| u16::from_le_bytes(data[at..at + 2].try_into().unwrap());
    let word32 = |data: &[u8], at| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let publics = reader.stream(word16(&dbi, 16) as usize).unwrap().unwrap();
    let records = reader.stream(word16(&dbi, 20) as usize).unwrap().unwrap();
    let image_bytes = std::fs::read(image).unwrap();
    let pe = word32(&image_bytes, 0x3c) as usize;
    let optional = pe + 24;
    let pe32 = word16(&image_bytes, optional) == 0x10b;
    let sections = optional + usize::from(word16(&image_bytes, pe + 20));
    let section_count = word16(&image_bytes, pe + 6);
    let debug = optional + if pe32 { 96 } else { 112 } + 6 * 8;
    let directory =
        read_at_rva(image, u64::from(word32(&image_bytes, debug)), word32(&image_bytes, debug + 4) as usize);
    let codeview = directory.as_chunks::<28>().0.iter().find(|row| word32(*row, 12) == 2).unwrap();
    let rsds = word32(codeview, 24) as usize;
    assert_eq!(&image_bytes[rsds..rsds + 4], b"RSDS");
    assert_eq!(&image_bytes[rsds + 4..rsds + 20], &info[12..28], "image/PDB GUID mismatch");
    assert_eq!(&image_bytes[rsds + 20..rsds + 24], &info[8..12], "image/PDB age mismatch");
    let start = 28 + word32(&publics, 0) as usize;
    let map = &publics[start..start + word32(&publics, 4) as usize];
    let mut result = std::collections::BTreeMap::new();
    for entry in map.as_chunks::<4>().0 {
        let at = word32(entry, 0) as usize;
        let record = &records[at..at + 2 + usize::from(word16(&records, at))];
        assert_eq!(word16(record, 2), 0x110e);
        let section = word16(record, 12);
        assert!(section <= section_count);
        let base = if section == 0 { 0 } else { word32(&image_bytes, sections + (usize::from(section) - 1) * 40 + 12) };
        let name = &record[14..];
        let name = std::str::from_utf8(&name[..name.iter().position(|&b| b == 0).unwrap()]).unwrap().to_owned();
        assert!(result.insert(name, (u64::from(base) + u64::from(word32(record, 8)), word32(record, 4))).is_none());
    }
    result
}

#[test]
fn late_common_provider_preserves_warm_cold_import_consistency() {
    late_real_provider_import_consistency(true);
}

#[test]
fn late_section_provider_preserves_warm_cold_import_consistency() {
    late_real_provider_import_consistency(false);
}

fn late_real_provider_import_consistency(common: bool) {
    if !tools() || !has("llvm-dlltool") || !has("llvm-pdbutil") {
        return;
    }
    for (target, machine, dll_machine, base, pointer, width) in [
        ("x86_64-w64-windows-gnu", "x64", "i386:x86-64", "values", ".quad", 8usize),
        ("i686-w64-windows-gnu", "x86", "i386", "_values", ".long", 4),
        ("aarch64-pc-windows-msvc", "arm64", "arm64", "values", ".quad", 8),
    ] {
        let t = P::new();
        std::fs::write(t.path("provider.def"), "LIBRARY provider.dll\nEXPORTS\nvalues DATA\n").unwrap();
        run(Command::new("llvm-dlltool")
            .args(["-m", dll_machine, "-d"])
            .arg(t.path("provider.def"))
            .arg("-l")
            .arg(t.path("provider.lib")));
        let compile = |name: &str, source: String| {
            std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
            run(Command::new("clang")
                .args(["-target", target, "-c"])
                .arg(t.path(&format!("{name}.s")))
                .arg("-o")
                .arg(t.path(&format!("{name}.obj"))));
        };
        let runtime = if machine == "x86" { "__pei386_runtime_relocator" } else { "_pei386_runtime_relocator" };
        compile(
            "consumer",
            format!(
                ".text\n.globl entry,{runtime}\nentry:\n{runtime}: ret\n.data\n.globl pointer\npointer: {pointer} {base}+12\n.zero 65536\n"
            ),
        );
        let link = |fresh: bool| {
            let prefix = if fresh { "fresh" } else { "warm" };
            if fresh {
                let _ = std::fs::remove_file(t.path("fresh.cache"));
                let _ = std::fs::remove_file(t.path("fresh.cache.pe-incr"));
            }
            let output = Command::new(bald_executable())
                .args([
                    "--no-fork",
                    "--threads=1",
                    "--stats",
                    "--enable-auto-import",
                    "/incremental",
                    "/nodefaultlib",
                    "/entry:entry",
                    "/subsystem:console",
                    "/opt:noref",
                    "/safeseh:no",
                    "/debug:full",
                ])
                .arg(format!("/machine:{machine}"))
                .arg(format!("/out:{}", t.path(&format!("{prefix}.exe")).display()))
                .arg(format!("/pdb:{}", t.path(&format!("{prefix}.pdb")).display()))
                .arg(t.path("consumer.obj"))
                .arg(t.path("provider.lib"))
                // This real provider arrives after the import archive.
                .arg(t.path("late.obj"))
                .env("BALD_CACHE", t.path(&format!("{prefix}.cache")))
                .output()
                .unwrap();
            assert!(output.status.success(), "{target} common={common}: {}", String::from_utf8_lossy(&output.stderr));
            String::from_utf8(output.stderr).unwrap()
        };
        let imports = |prefix: &str| {
            let output = Command::new("llvm-readobj")
                .arg("--coff-imports")
                .arg(t.path(&format!("{prefix}.exe")))
                .output()
                .unwrap();
            assert!(output.status.success());
            String::from_utf8(output.stdout)
                .unwrap()
                .lines()
                .map(str::trim)
                .filter(|line| line.starts_with("Name:") || line.starts_with("Symbol:"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        for generation in 0..2 {
            let binding = if generation == 0 {
                String::new()
            } else if common {
                format!(".comm {base},64,2\n")
            } else {
                format!(".globl {base}\n{base}: {pointer} 0\n")
            };
            compile("late", format!(".data\n.long {generation}\n{binding}"));
            let log = link(false);
            assert!(generation == 0 || log.contains("patch-link:"), "{target} common={common}: {log}");
            link(true);
            let warm = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
            let fresh = std::fs::read(t.path("fresh.cache.pe-incr")).unwrap();
            let warm = State::decode(&warm).unwrap();
            let fresh = State::decode(&fresh).unwrap();
            let import = format!("__imp_{base}");
            assert_eq!(
                warm.resolve(import.as_bytes()).is_some(),
                fresh.resolve(import.as_bytes()).is_some(),
                "{target} common={common} generation={generation}: IAT membership"
            );
            assert_eq!(
                imports("warm"),
                imports("fresh"),
                "{target} common={common} generation={generation}: loader import membership"
            );
            let publics = pdb_publics(&t.path("warm.pdb"), &t.path("warm.exe"));
            let expected = pdb_publics(&t.path("fresh.pdb"), &t.path("fresh.exe"));
            assert_eq!(
                publics.keys().collect::<Vec<_>>(),
                expected.keys().collect::<Vec<_>>(),
                "{target} common={common} generation={generation}: PDB public membership"
            );
            for (prefix, state, symbols) in [("warm", &warm, &publics), ("fresh", &fresh, &expected)] {
                for (name, (rva, flags)) in symbols {
                    if let Some(Resolved::Defined { rva: binding, .. } | Resolved::Address(binding)) =
                        state.resolve(name.as_bytes())
                    {
                        assert_eq!(*rva, binding, "{target} {prefix}: stale public {name}");
                    }
                    assert_eq!(*flags, expected[name].1, "{target} {prefix}: public flags {name}");
                }
                let value = match state.resolve(base.as_bytes()).unwrap() {
                    Resolved::Defined { rva, .. } | Resolved::Address(rva) => state.image_base + rva + 12,
                    other @ Resolved::Absolute(_) | other @ Resolved::Gone => {
                        panic!("{target}: unexpected provider {other:?}")
                    }
                };
                let Some(Resolved::Defined { rva, .. }) = state.resolve(b"pointer") else { panic!("missing pointer") };
                assert_eq!(read_at_rva(&t.path(&format!("{prefix}.exe")), rva, width), &value.to_le_bytes()[..width]);
            }
            let before = std::fs::read(t.path("warm.exe")).unwrap();
            assert!(link(false).contains("null-link:"));
            assert_eq!(std::fs::read(t.path("warm.exe")).unwrap(), before);
        }
    }
}
