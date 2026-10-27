//! The native auto-import record must describe the emitted MinGW v2 table.
use bald_pe_incr_model::Resolved;
use bald_pe_incr_pseudo_state::{View, runtime_table};
use bald_pe_incr_state::state::{State, name_key};
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, read_at_rva, run, tools};
use std::process::Command;

// Fresh links are also the oracle for loader effects: matching pseudo rows
// alone would miss retaining a DLL after its last generated import disappeared.
fn loader_imports(path: &std::path::Path) -> std::collections::BTreeMap<String, Vec<String>> {
    let output = Command::new("llvm-readobj")
        .arg("--coff-imports")
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut imports = std::collections::BTreeMap::<String, Vec<String>>::new();
    let mut dll = None;
    for line in String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::trim)
    {
        if let Some(name) = line.strip_prefix("Name: ") {
            dll = Some(name.to_owned());
            imports.entry(name.to_owned()).or_default();
        } else if let Some(symbol) = line.strip_prefix("Symbol: ") {
            imports
                .get_mut(dll.as_ref().unwrap())
                .unwrap()
                .push(symbol.to_owned());
        }
    }
    for symbols in imports.values_mut() {
        symbols.sort_unstable();
    }
    imports
}

#[test]
fn native_records_preserve_exact_pseudo_sources_and_bound_ownership() {
    if !tools() || !has("llvm-dlltool") {
        return;
    }
    for (target, machine, dll_machine, imported, pointer) in [
        (
            "x86_64-w64-windows-gnu",
            "x64",
            "i386:x86-64",
            "values",
            ".quad",
        ),
        ("i686-w64-windows-gnu", "x86", "i386", "_values", ".long"),
        (
            "aarch64-pc-windows-msvc",
            "arm64",
            "arm64",
            "values",
            ".quad",
        ),
    ] {
        for mode in ["empty", "direct", "derived", "explicit-iat", "bounds"] {
            let t = P::new();
            std::fs::write(
                t.path("provider.def"),
                "LIBRARY provider.dll\nEXPORTS\nvalues DATA\n",
            )
            .unwrap();
            run(Command::new("llvm-dlltool")
                .args(["-m", dll_machine, "-d"])
                .arg(t.path("provider.def"))
                .arg("-l")
                .arg(t.path("provider.lib")));
            let bounds = if mode == "bounds" {
                ".globl __rt_psrelocs_start, __rt_psrelocs_end, __rt_psrelocs_size\n.set __rt_psrelocs_start, 101\n.set __rt_psrelocs_end, 103\n.set __rt_psrelocs_size, 2\n"
            } else {
                ""
            };
            let source = if matches!(mode, "derived" | "explicit-iat") {
                "alias"
            } else {
                imported
            };
            let body = if mode == "empty" {
                ".long 0\n".into()
            } else {
                format!("{pointer} {source}+12\n.long {source}-.-4\n")
            };
            std::fs::write(t.path("input.s"),format!(".text\n.globl entry, _pei386_runtime_relocator\nentry:\n_pei386_runtime_relocator: ret\n.data\n{body}{bounds}")).unwrap();
            run(Command::new("clang")
                .args(["-target", target, "-c"])
                .arg(t.path("input.s"))
                .arg("-o")
                .arg(t.path("input.obj")));
            let output = t.path("out.exe");
            let mut command = Command::new(bald_executable());
            command
                .args([
                    "--no-fork",
                    "--threads=1",
                    "--enable-auto-import",
                    "/incremental",
                    "/nodefaultlib",
                    "/entry:entry",
                    "/subsystem:console",
                    "/opt:noref",
                    "/safeseh:no",
                ])
                .arg(format!("/machine:{machine}"))
                .arg(format!("/out:{}", output.display()))
                .arg(t.path("input.obj"))
                .arg(t.path("provider.lib"))
                .env("BALD_CACHE", t.path("cache"));
            if mode == "derived" {
                command.arg(format!("/alternatename:alias={imported}"));
            }
            if mode == "explicit-iat" {
                command.arg(format!("/alternatename:alias=__imp_{imported}"));
            }
            run(&mut command);
            let encoded = std::fs::read(t.path("cache.pe-incr")).unwrap();
            let state = State::decode(&encoded).unwrap();
            let ledger = View::parse(state.pseudo.as_deref().unwrap()).unwrap();
            let sites = matches!(mode, "direct" | "derived" | "bounds");
            assert_eq!(
                ledger.owned,
                if mode == "bounds" { 15 } else { 127 },
                "{target} {mode}"
            );
            assert_eq!(
                ledger.table.used,
                if sites { 2 } else { 0 },
                "{target} {mode}"
            );
            assert_eq!(ledger.table.capacity, ledger.table.used);
            let aliases = ledger.aliases();
            if sites {
                let alias = aliases.get(name_key(source.as_bytes())).unwrap();
                assert_eq!(alias.base, name_key(imported.as_bytes()));
                assert_eq!(
                    alias.import,
                    name_key(format!("__imp_{imported}").as_bytes())
                );
                assert!(alias.owned);
                assert_eq!(
                    aliases.rows().count(),
                    if mode == "derived" { 2 } else { 1 }
                );
            } else if mode == "empty" {
                assert!(!aliases.get(name_key(imported.as_bytes())).unwrap().owned);
            } else {
                assert!(
                    aliases.get(name_key(source.as_bytes())).is_none(),
                    "{target} {mode}"
                );
            }
            let owners: Vec<_> = ledger.owners().collect();
            assert_eq!(owners.len(), usize::from(sites));
            let mut rows = Vec::new();
            for owner in owners {
                assert!(state.objects[owner as usize].name.ends_with("input.obj"));
                rows.extend(ledger.sites(owner).unwrap());
            }
            for row in &rows {
                assert_eq!(row.source, name_key(source.as_bytes()));
                assert_eq!(row.import, name_key(format!("__imp_{imported}").as_bytes()));
                assert_eq!(row.section, name_key(b".data\0#0"));
                assert_eq!(row.ordinal, 1);
            }
            if sites {
                assert_eq!(
                    rows.iter().map(|r| (r.offset, r.bits)).collect::<Vec<_>>(),
                    if pointer == ".quad" {
                        vec![(0, 64), (8, 32)]
                    } else {
                        vec![(0, 32), (4, 32)]
                    }
                );
            }
            let bytes = runtime_table(&rows, |key| match state.resolve_key(key)? {
                Resolved::Defined { rva, .. } | Resolved::Address(rva) => u32::try_from(rva).ok(),
                Resolved::Absolute(_) | Resolved::Gone => None,
            })
            .unwrap();
            assert_eq!(
                bytes,
                read_at_rva(&output, u64::from(ledger.table.rva), bytes.len())
            );
        }
    }
}

#[test]
fn native_auto_import_rows_grow_shrink_and_replay_table_bound_consumers() {
    auto_import_lifecycle(None);
}

#[test]
fn archived_auto_import_sites_preserve_sources_through_table_changes() {
    if !has("llvm-ar") {
        return;
    }
    for thin in [false, true] {
        auto_import_lifecycle(Some(thin));
    }
}

#[expect(clippy::wildcard_enum_match_arm)]
fn auto_import_lifecycle(archive: Option<bool>) {
    if !tools() || !has("llvm-dlltool") {
        return;
    }
    for (target, machine, dll_machine, imported, pointer, width) in [
        (
            "x86_64-w64-windows-gnu",
            "x64",
            "i386:x86-64",
            "values",
            ".quad",
            8usize,
        ),
        ("i686-w64-windows-gnu", "x86", "i386", "_values", ".long", 4),
        (
            "aarch64-pc-windows-msvc",
            "arm64",
            "arm64",
            "values",
            ".quad",
            8,
        ),
    ] {
        for (derived, cached_iat, cfg, pdb) in [
            (false, false, false, false),
            (false, true, false, false),
            (true, false, false, false),
            (false, false, true, false),
            (true, false, true, false),
            (false, false, false, true),
            (true, false, false, true),
            (false, false, true, true),
            (true, false, true, true),
        ] {
            if pdb && !has("llvm-pdbutil") {
                continue;
            }
            let t = P::new();
            std::fs::write(
                t.path("provider.def"),
                "LIBRARY provider.dll\nEXPORTS\nvalues DATA\n",
            )
            .unwrap();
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
            compile(
                "bounds",
                format!(
                    ".data\n.globl table_begin,table_end,table_size\ntable_begin: {pointer} __RUNTIME_PSEUDO_RELOC_LIST__\ntable_end: {pointer} __RUNTIME_PSEUDO_RELOC_LIST_END__\ntable_size: {pointer} __rt_psrelocs_size\n"
                ),
            );
            // Keep the closure below the intentional changed-byte cost limit.
            compile("unchanged", ".data\n.zero 65536\n".into());
            if cfg {
                let config = if width == 4 {
                    ".section .rdata,\"dr\"\n.p2align 2\n.globl __load_config_used\n__load_config_used: .long 172\n.zero 84\n.long 0x500\n.zero 12\n.long ___guard_iat_table,___guard_iat_count\n.zero 60\n"
                } else {
                    ".section .rdata,\"dr\"\n.p2align 3\n.globl _load_config_used\n_load_config_used: .long 280\n.zero 140\n.long 0x500\n.zero 12\n.quad __guard_iat_table,__guard_iat_count\n.zero 104\n"
                };
                compile("config", config.into());
            }
            let link = |fresh: bool| {
                let prefix = if fresh { "fresh" } else { "warm" };
                if let Some(thin) = archive {
                    let _ = std::fs::remove_file(t.path("input.lib"));
                    run(Command::new("llvm-ar").current_dir(t.path("")).args([
                        if thin { "rcsDT" } else { "rcsD" },
                        "input.lib",
                        "input.obj",
                    ]));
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
                    .arg(format!(
                        "/out:{}",
                        t.path(&format!("{prefix}.exe")).display()
                    ))
                    .arg(t.path(if archive.is_some() {
                        "input.lib"
                    } else {
                        "input.obj"
                    }))
                    .arg(t.path("bounds.obj"))
                    .arg(t.path("unchanged.obj"))
                    .arg(t.path("provider.lib"))
                    .env("BALD_CACHE", t.path(&format!("{prefix}.cache")));
                if fresh {
                    let _ = std::fs::remove_file(t.path("fresh.cache"));
                    let _ = std::fs::remove_file(t.path("fresh.cache.pe-incr"));
                }
                if derived {
                    command.arg(format!("/alternatename:alias={imported}"));
                }
                if cfg {
                    command.arg("/guard:cf").arg(t.path("config.obj"));
                }
                if pdb {
                    command.arg("/debug").arg(format!(
                        "/pdb:{}",
                        t.path(&format!("{prefix}.pdb")).display()
                    ));
                }

                let output = command.output().unwrap();
                let log = String::from_utf8_lossy(&output.stderr).into_owned();
                assert!(output.status.success(), "{target} derived={derived}: {log}");
                log
            };
            for (step, count) in [0usize, 1, 5, 0, 2, 9, 1, 0, 3].into_iter().enumerate() {
                let source = if derived { "alias" } else { imported };
                let iat = if cached_iat {
                    format!("{pointer} __imp_{imported}\n")
                } else {
                    String::new()
                };
                let body = iat
                    + &(0..count)
                        .map(|i| format!("{pointer} {source}+{}\n.long {source}-.-4\n", i * 4 + 12))
                        .collect::<String>();
                let guard_metadata = if cfg {
                    let mut metadata = String::from(
                        ".def @feat.00; .scl 3; .type 0; .endef\n.set @feat.00,0x800\n",
                    );
                    if count != 0 {
                        metadata +=
                            &format!(".section .giats$y,\"dr\"\n.symidx __imp_{imported}\n");
                    }
                    metadata
                } else {
                    String::new()
                };
                compile(
                    "input",
                    format!(
                        ".text\n.globl entry,_pei386_runtime_relocator\nentry:\n_pei386_runtime_relocator: ret\n.data\n{body}.long {step}\n{guard_metadata}"
                    ),
                );
                let log = link(false);
                if step != 0 {
                    assert!(
                        log.contains("patch-link")
                            && (log.contains("pe-replace:") || log.contains("pe-narrow:")),
                        "{target} derived={derived} step={step}: {log}"
                    );
                }
                link(true);
                let warm_imports = loader_imports(&t.path("warm.exe"));
                let fresh_imports = loader_imports(&t.path("fresh.exe"));
                if warm_imports != fresh_imports {
                    let bytes = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
                    let state = State::decode(&bytes).unwrap();
                    let view = View::parse(state.pseudo.as_deref().unwrap()).unwrap();
                    for alias in view.aliases().rows() {
                        eprintln!(
                            "alias={alias:?} binding={:?} source_users={:?} iat_users={:?}",
                            state.resolve_key(alias.source),
                            view.scopes().unwrap().users(alias.source),
                            view.scopes().unwrap().users(alias.import)
                        );
                        if let Some(roots) = &state.roots {
                            eprintln!(
                                "iat_roots={:?} iat_aliases={:?}",
                                roots.for_key(alias.import).collect::<Vec<_>>(),
                                roots.aliases_for(alias.import).collect::<Vec<_>>()
                            );
                        }
                    }
                }
                assert_eq!(
                    warm_imports, fresh_imports,
                    "{target} derived={derived} step={step}: loader imports differ from fresh"
                );
                let encoded = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
                let state = State::decode(&encoded).unwrap_or_else(|| {
                    panic!("{target} derived={derived}: invalid generated state")
                });
                if cfg {
                    let guard = state.guard.as_ref().unwrap();
                    assert_eq!(
                        guard.tables[1].count,
                        u32::from(count != 0),
                        "{target} derived={derived} step={step}: guard IAT count"
                    );
                    if count == 0 {
                        assert!(
                            guard.slots.is_empty(),
                            "retired loader cells retained guard ownership"
                        );
                    }
                    for prefix in ["warm", "fresh"] {
                        let image = t.path(&format!("{prefix}.exe"));
                        let config_name = if width == 4 {
                            b"__load_config_used".as_slice()
                        } else {
                            b"_load_config_used".as_slice()
                        };
                        let fresh_state_bytes;
                        let selected = if prefix == "fresh" {
                            fresh_state_bytes =
                                std::fs::read(t.path("fresh.cache.pe-incr")).unwrap();
                            State::decode(&fresh_state_bytes).unwrap()
                        } else {
                            State::decode(&encoded).unwrap()
                        };
                        let config = match selected.resolve(config_name).unwrap() {
                            Resolved::Defined { rva, .. } => rva,
                            other => panic!("config binding {other:?}"),
                        };
                        let bytes =
                            read_at_rva(&image, config + if width == 4 { 108 } else { 168 }, width);
                        let mut word = [0; 8];
                        word[..width].copy_from_slice(&bytes);
                        assert_eq!(
                            u64::from_le_bytes(word),
                            u64::from(count != 0),
                            "{prefix}: published guard IAT count"
                        );
                        let bytes =
                            read_at_rva(&image, config + if width == 4 { 104 } else { 160 }, width);
                        let mut pointer = [0; 8];
                        pointer[..width].copy_from_slice(&bytes);
                        let guard = selected.guard.as_ref().unwrap();
                        assert_eq!(
                            u64::from_le_bytes(pointer),
                            if count == 0 {
                                0
                            } else {
                                selected.image_base + u64::from(guard.tables[1].rva)
                            }
                        );
                        if count != 0 {
                            let entry = read_at_rva(&image, u64::from(guard.tables[1].rva), 4);
                            let iat = match selected
                                .resolve(format!("__imp_{imported}").as_bytes())
                                .unwrap()
                            {
                                Resolved::Address(value) => value,
                                other => panic!("IAT class {other:?}"),
                            };
                            assert_eq!(
                                u64::from(u32::from_le_bytes(entry.try_into().unwrap())),
                                iat,
                                "{prefix}: stale guard IAT target"
                            );
                        }
                    }
                }
                if pdb {
                    let warm = pdb_publics(&t.path("warm.pdb"), &t.path("warm.exe"));
                    let fresh = pdb_publics(&t.path("fresh.pdb"), &t.path("fresh.exe"));
                    assert_eq!(
                        warm.keys().collect::<Vec<_>>(),
                        fresh.keys().collect::<Vec<_>>(),
                        "{target} derived={derived} cfg={cfg} step={step}: stale or missing PDB publics"
                    );
                    let fresh_encoded = std::fs::read(t.path("fresh.cache.pe-incr")).unwrap();
                    let fresh_state = State::decode(&fresh_encoded).unwrap();
                    for (prefix, publics, selected) in
                        [("warm", &warm, &state), ("fresh", &fresh, &fresh_state)]
                    {
                        for (name, &(rva, flags)) in publics {
                            if let Some(
                                Resolved::Address(expected)
                                | Resolved::Defined { rva: expected, .. },
                            ) = selected.resolve(name.as_bytes())
                            {
                                assert_eq!(
                                    rva, expected,
                                    "{target} derived={derived} cfg={cfg} step={step} {prefix} {name}: stale PDB address"
                                );
                            }
                            assert_eq!(flags, fresh[name].1, "{prefix} {name}: PDB public flags");
                        }
                    }
                }
                let view = View::parse(state.pseudo.as_deref().unwrap()).unwrap();
                assert_eq!(view.table.used as usize, count * 2, "{target} step={step}");
                let rows = view
                    .owners()
                    .flat_map(|owner| view.sites(owner).unwrap())
                    .collect::<Vec<_>>();
                let resolve = |key| match state.resolve_key(key).unwrap() {
                    Resolved::Address(rva)
                    | Resolved::Defined { rva, .. }
                    | Resolved::Absolute(rva) => rva,
                    Resolved::Gone => panic!("gone binding"),
                };
                let bytes = runtime_table(&rows, |key| u32::try_from(resolve(key)).ok()).unwrap();
                assert_eq!(
                    bytes,
                    read_at_rva(&t.path("warm.exe"), u64::from(view.table.rva), bytes.len())
                );
                for (name, value) in [
                    (
                        b"table_begin".as_slice(),
                        state.image_base + u64::from(view.table.rva),
                    ),
                    (
                        b"table_end",
                        state.image_base + u64::from(view.table.end().unwrap()),
                    ),
                    (b"table_size", 12 + count as u64 * 24),
                ] {
                    let bytes = read_at_rva(&t.path("warm.exe"), resolve(name_key(name)), width);
                    let mut word = [0u8; 8];
                    word[..width].copy_from_slice(&bytes);
                    assert_eq!(
                        u64::from_le_bytes(word),
                        value,
                        "{target} step={step} name={name:?}"
                    );
                }
                for (i, site) in rows.iter().enumerate() {
                    assert_eq!(site.bits, if width == 8 && i % 2 == 0 { 64 } else { 32 });
                    let bytes = read_at_rva(
                        &t.path("warm.exe"),
                        u64::from(site.rva),
                        (site.bits / 8) as usize,
                    );
                    let mut word = [0u8; 8];
                    word[..bytes.len()].copy_from_slice(&bytes);
                    let expected = if i % 2 == 0 {
                        state.image_base + resolve(site.import) + (i / 2 * 4 + 12) as u64
                    } else {
                        resolve(site.import).wrapping_sub(u64::from(site.rva) + 4)
                            & u64::from(u32::MAX)
                    };
                    assert_eq!(
                        u64::from_le_bytes(word),
                        expected,
                        "{target} step={step} site={i}"
                    );
                }
            }
            // Real definitions retire generated binding ownership and runtime sites.
            compile(
                "input",
                format!(
                    ".text\n.globl entry,_pei386_runtime_relocator\nentry:\n_pei386_runtime_relocator: ret\n.data\n.globl {imported}\n{imported}: .long 99\n{pointer} {imported}+12\n"
                ),
            );
            let log = link(false);
            link(true);
            assert_eq!(
                loader_imports(&t.path("warm.exe")),
                loader_imports(&t.path("fresh.exe"))
            );
            assert!(
                log.contains("patch-link:"),
                "{target} derived={derived}: {log}"
            );
            let encoded = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
            let state = State::decode(&encoded).unwrap();
            assert_eq!(
                View::parse(state.pseudo.as_deref().unwrap())
                    .unwrap()
                    .table
                    .used,
                0
            );
            // Later real-body updates retain the new class and source provenance.
            compile(
                "input",
                format!(
                    ".text\n.globl entry,_pei386_runtime_relocator\nentry:\n_pei386_runtime_relocator: ret\n.data\n.globl {imported}\n{imported}: .long 100\n{pointer} {imported}+12\n"
                ),
            );
            let log = link(false);
            link(true);
            assert_eq!(
                loader_imports(&t.path("warm.exe")),
                loader_imports(&t.path("fresh.exe"))
            );
            assert!(
                log.contains("patch-link:"),
                "{target} derived={derived}: {log}"
            );
            let encoded = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
            let state = State::decode(&encoded).unwrap();
            let view = View::parse(state.pseudo.as_deref().unwrap()).unwrap();
            assert_eq!(view.table.used, 0);
            assert!(
                !view
                    .aliases()
                    .get(name_key(imported.as_bytes()))
                    .unwrap()
                    .owned
            );
            if derived {
                assert!(view.aliases().get(name_key(b"alias")).unwrap().owned);
                assert_eq!(state.resolve(b"alias"), state.resolve(imported.as_bytes()));
            }
            let Some(Resolved::Defined { rva, .. }) = state.resolve(imported.as_bytes()) else {
                panic!("missing real source")
            };
            assert_eq!(
                read_at_rva(&t.path("warm.exe"), rva, 4),
                100u32.to_le_bytes()
            );
            // Repeated class changes must restore generated provenance, rebuild
            // current sites, and retire the real provider's old contribution.
            for (step, real) in [false, true, false, true, false].into_iter().enumerate() {
                let source = if derived { "alias" } else { imported };
                let definition = if real {
                    format!(
                        ".globl {imported}\n{imported}: .long {}\n.space {}\n",
                        200 + step,
                        step * 128
                    )
                } else {
                    String::new()
                };
                compile(
                    "input",
                    format!(
                        ".text\n.globl entry,_pei386_runtime_relocator\nentry:\n_pei386_runtime_relocator: ret\n.data\n{definition}{pointer} {source}+12\n.long {source}-.-4\n"
                    ),
                );
                let log = link(false);
                assert!(
                    log.contains("patch-link:"),
                    "{target} derived={derived} class-step={step}: {log}"
                );
                link(true);
                let warm_imports = loader_imports(&t.path("warm.exe"));
                let fresh_imports = loader_imports(&t.path("fresh.exe"));
                if warm_imports != fresh_imports {
                    let bytes = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
                    let state = State::decode(&bytes).unwrap();
                    let view = View::parse(state.pseudo.as_deref().unwrap()).unwrap();
                    for alias in view.aliases().rows() {
                        eprintln!(
                            "alias={alias:?} binding={:?} source_users={:?} iat_users={:?}",
                            state.resolve_key(alias.source),
                            view.scopes().unwrap().users(alias.source),
                            view.scopes().unwrap().users(alias.import)
                        );
                        if let Some(roots) = &state.roots {
                            eprintln!(
                                "iat_roots={:?} iat_aliases={:?}",
                                roots.for_key(alias.import).collect::<Vec<_>>(),
                                roots.aliases_for(alias.import).collect::<Vec<_>>()
                            );
                        }
                    }
                }
                assert_eq!(
                    warm_imports, fresh_imports,
                    "{target} derived={derived} step={step}: loader imports differ from fresh"
                );
                let encoded = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
                let state = State::decode(&encoded).unwrap_or_else(|| {
                    panic!("{target} derived={derived}: invalid generated state")
                });
                let view = View::parse(state.pseudo.as_deref().unwrap()).unwrap();
                assert_eq!(
                    view.table.used,
                    if real { 0 } else { 2 },
                    "{target} class-step={step}"
                );
                assert_eq!(
                    view.aliases()
                        .get(name_key(imported.as_bytes()))
                        .unwrap()
                        .owned,
                    !real
                );
                assert_eq!(
                    state.resolve(source.as_bytes()),
                    state.resolve(imported.as_bytes())
                );
                let rows = view
                    .owners()
                    .flat_map(|owner| view.sites(owner).unwrap())
                    .collect::<Vec<_>>();
                let bytes = runtime_table(&rows, |key| match state.resolve_key(key)? {
                    Resolved::Address(rva) | Resolved::Defined { rva, .. } => {
                        u32::try_from(rva).ok()
                    }
                    Resolved::Absolute(_) | Resolved::Gone => None,
                })
                .unwrap();
                assert_eq!(
                    bytes,
                    read_at_rva(&t.path("warm.exe"), u64::from(view.table.rva), bytes.len())
                );
                let fresh_encoded = std::fs::read(t.path("fresh.cache.pe-incr")).unwrap();
                let fresh_state = State::decode(&fresh_encoded).unwrap();
                let fresh_view = View::parse(fresh_state.pseudo.as_deref().unwrap()).unwrap();
                assert_eq!(view.table.used, fresh_view.table.used);
            }
        }
    }
}

// Read the live PSI address map rather than scanning symbol-record storage:
// retired records may remain as unreachable bytes after an incremental edit.
fn pdb_publics(
    pdb: &std::path::Path,
    image: &std::path::Path,
) -> std::collections::BTreeMap<String, (u64, u32)> {
    run(Command::new("llvm-pdbutil")
        .args(["dump", "-summary", "-publics"])
        .arg(pdb));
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
    let directory = read_at_rva(
        image,
        u64::from(word32(&image_bytes, debug)),
        word32(&image_bytes, debug + 4) as usize,
    );
    let codeview = directory
        .as_chunks::<28>()
        .0
        .iter()
        .find(|row| word32(*row, 12) == 2)
        .unwrap();
    let rsds = word32(codeview, 24) as usize;
    assert_eq!(&image_bytes[rsds..rsds + 4], b"RSDS");
    assert_eq!(
        &image_bytes[rsds + 4..rsds + 20],
        &info[12..28],
        "image/PDB GUID mismatch"
    );
    assert_eq!(
        &image_bytes[rsds + 20..rsds + 24],
        &info[8..12],
        "image/PDB age mismatch"
    );
    let start = 28 + word32(&publics, 0) as usize;
    let map = &publics[start..start + word32(&publics, 4) as usize];
    let mut result = std::collections::BTreeMap::new();
    for entry in map.as_chunks::<4>().0 {
        let at = word32(entry, 0) as usize;
        let record = &records[at..at + 2 + usize::from(word16(&records, at))];
        assert_eq!(word16(record, 2), 0x110e);
        let section = word16(record, 12);
        assert!(section <= section_count);
        let base = if section == 0 {
            0
        } else {
            word32(
                &image_bytes,
                sections + (usize::from(section) - 1) * 40 + 12,
            )
        };
        let name = &record[14..];
        let name = std::str::from_utf8(&name[..name.iter().position(|&b| b == 0).unwrap()])
            .unwrap()
            .to_owned();
        assert!(
            result
                .insert(
                    name,
                    (
                        u64::from(base) + u64::from(word32(record, 8)),
                        word32(record, 4)
                    )
                )
                .is_none()
        );
    }
    result
}
