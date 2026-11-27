#![cfg(target_os = "linux")]

use crate::harness::{BALD, IMPORT_DYNAMIC, LLD, W, p, read, skip_import, tool, uleb, wasm_sections};
use std::collections::BTreeMap;

/// As in wasm-ld: global symbols in the order their names first appear,
/// then locals; no explicit names for defined symbols; the indirect function
/// table (hidden, or an undefined NO_STRIP import); the linker's own
/// symbols only when an input names them.
#[test]
fn emit_relocs_symbol_and_relocation_listing_matches_wasm_ld() {
    let Some(w) = W::with(&["llvm-readobj"]) else { return };
    let a = w.obj(
        "relocs_symbols_a",
        "typedef int (*fp)(int); static int sq(int x){return x*x;} int inc(int x){return x+1;} \
         fp table[] = {sq, inc}; const char *msg = \"hello\"; int counter = 3; extern int other(int); \
         extern int ext_import(int) __attribute__((import_module(\"m\"), import_name(\"ext_field\"))); \
         int run(int i){return table[i&1](i) + counter + msg[1] + other(i) + ext_import(i);}",
        &[],
    );
    let b =
        w.obj("relocs_symbols_b", "static int cache[64]; int other(int i){cache[i&63]+=i; return cache[i&63];}", &[]);
    for inputs in [[&a, &b], [&b, &a]] {
        for flags in [&[][..], &["--import-table"]] {
            let listings = [BALD, LLD].map(|linker| {
                let out = w.link(&inputs, &[&["--export=run", "--emit-relocs"][..], flags].concat(), linker);
                let listing = tool("llvm-readobj", &["--symbols", "-r", p(&out)]).stdout;
                listing.splitn(3, '\n').nth(2).unwrap_or_default().to_owned()
            });
            assert_eq!(listings[0], listings[1], "{inputs:?} {flags:?}");
        }
    }
}

/// As in wasm-ld, PIC data words hold the address relative to the module's
/// bases (0 for an imported symbol) before __wasm_apply_data_relocs stores
/// it; the import section starts with the memory and table; and a GOT entry
/// is stored without adding 0.
#[test]
fn pic_data_and_imports_match_wasm_ld() {
    let Some(w) = W::with(&["llvm-objdump"]) else { return };
    let source = "static int local = 7; int global_def = 8; extern int ext; int fn(void){return 1;} \
                  extern int extfn(void); static int sfn(void){return 2;} \
                  int *ptrs[] = {&local, &global_def, &ext, (int*)&fn, (int*)&extfn, &local+3, (int*)&sfn}; \
                  int use(void){return *ptrs[0];}";
    let hidden = w.obj("pic_words_hidden", source, &["-fPIC"]);
    let visible = w.obj("pic_words_visible", source, &["-fPIC", "-fvisibility=default"]);
    for (obj, flags) in [
        (&hidden, &["--shared", "--export=use"][..]),
        (&visible, &["--shared"]),
        (&visible, &["--pie", "--export=use"]),
    ] {
        let found = [BALD, LLD].map(|linker| {
            let data = read(w.link(&[obj], &[&[IMPORT_DYNAMIC][..], flags].concat(), linker));
            wasm_sections(&data)
                .into_iter()
                .filter(|(kind, _)| *kind == 2 || *kind == 11)
                .map(|(kind, payload)| (kind, payload.to_vec()))
                .collect::<BTreeMap<u8, Vec<u8>>>()
        });
        assert_eq!(found[0][&11], found[1][&11], "{} {flags:?}", obj.display());
        if obj == &hidden {
            assert_eq!(found[0][&2], found[1][&2], "{flags:?}");
        }
    }
    let out = w.link(&[&visible], &[IMPORT_DYNAMIC, "--shared"], BALD);
    let listing = tool("llvm-objdump", &["-d", p(&out)]).stdout;
    let body = listing.split("<__wasm_apply_data_relocs>:").nth(1).unwrap().split("\n\n").next().unwrap();
    assert!(!body.replace(' ', "\t").replace("\t\t", "\t").contains("i32.const\t0\n"), "{body}");
}

/// The name of the first section if it is custom, the imports as
/// `(module.field, kind)`, whether a memory section exists, and the
/// `dylink.0` payload after its name.
type Summary = (Option<Vec<u8>>, Vec<(String, u8)>, bool, Option<Vec<u8>>);

fn summary(path: &str) -> Summary {
    let data = read(path);
    let all = wasm_sections(&data);
    let custom_name = |payload: &[u8]| payload[1..1 + usize::from(payload[0])].to_vec();
    let first = (all[0].0 == 0).then(|| custom_name(all[0].1));
    let mut imports = Vec::new();
    for (kind, payload) in &all {
        if *kind != 2 {
            continue;
        }
        let (count, mut pos) = uleb(payload, 0);
        for _ in 0..count {
            let mut names = Vec::new();
            let mut at = pos;
            for _ in 0..2 {
                let (length, start) = uleb(payload, at);
                names.push(String::from_utf8_lossy(&payload[start..start + length]).into_owned());
                at = start + length;
            }
            let (kind, next) = skip_import(payload, pos);
            imports.push((names.join("."), kind));
            pos = next;
        }
    }
    let memory = all.iter().any(|(kind, _)| *kind == 5);
    let dylink = all
        .iter()
        .find(|(kind, payload)| *kind == 0 && custom_name(payload) == b"dylink.0")
        .map(|(_, payload)| payload[1 + usize::from(payload[0])..].to_vec());
    (first, imports, memory, dylink)
}

/// As in wasm-ld, -r output defines the memory holding its data, or imports
/// it as env.memory (first) for --import-memory and --shared; -r --shared
/// and -r --unresolved-symbols=import-dynamic add a dylink.0 section with no
/// memory or table yet, at the data's alignment, and refuse absolute
/// addresses (against undefined symbols for import-dynamic). wasm-ld 23
/// crashes linking -r --shared with data, so that case is checked against
/// bald alone.
#[test]
fn relocatable_shared_and_import_dynamic_match_wasm_ld() {
    let Some(w) = W::new() else { return };
    let code = w.obj("partial_pic_code", "int other(int); int call(int x){return other(x)+1;}", &["-fPIC"]);
    let data =
        w.obj("partial_pic_data", "long long wide = 5; int narrow = 2; int get(void){return narrow;}", &["-fPIC"]);
    let absolute = w.obj("partial_absolute", "extern int far; int read(void){return far;}", &[]);
    let memory_import = ("env.memory".to_owned(), 2);
    for linker in [BALD, LLD] {
        let plain = summary(p(&w.partial(&[&code], &[], linker)));
        assert!(!plain.1.contains(&memory_import), "{linker:?}");
        assert!(!plain.1.contains(&("env.__linear_memory".to_owned(), 2)), "{linker:?}");
        assert!(plain.2, "{linker:?}");
        for flag in ["--shared", "--import-memory", IMPORT_DYNAMIC] {
            let (first, imports, memory, dylink) = summary(p(&w.partial(&[&code], &[flag], linker)));
            assert_eq!(imports[0] == memory_import, flag != IMPORT_DYNAMIC, "{linker:?} {flag} {imports:?}");
            assert_eq!(memory, flag == IMPORT_DYNAMIC, "{linker:?} {flag}");
            assert_eq!(first.as_deref() == Some(b"dylink.0"), flag != "--import-memory", "{linker:?} {flag}");
            if flag != "--import-memory" {
                assert_eq!(dylink, Some(vec![1, 4, 0, 0, 0, 0]), "{linker:?} {flag}");
            }
        }
        let dylink = summary(p(&w.partial(&[&data], &[IMPORT_DYNAMIC], linker))).3;
        assert_eq!(dylink, Some(vec![1, 4, 0, 3, 0, 0]), "{linker:?}");
        for flag in ["--shared", IMPORT_DYNAMIC] {
            let failed = w.fail(linker, &["-r", flag, p(&absolute), "-o", p(&w.path("partial.o"))]);
            assert!(
                failed.stderr.contains(
                    "relocation R_WASM_MEMORY_ADDR_LEB cannot be used against symbol `far`; recompile with -fPIC"
                ),
                "{linker:?} {flag}: {}",
                failed.stderr
            );
        }
    }
    let (first, imports, memory, dylink) = summary(p(&w.partial(&[&data], &["--shared"], BALD)));
    assert_eq!(
        (first, imports[0].clone(), memory, dylink),
        (Some(b"dylink.0".to_vec()), memory_import, false, Some(vec![1, 4, 0, 3, 0, 0]))
    );
    // Its dylink.0 makes the output a dynamic object to both linkers.
    let dynamic = w.partial(&[&data], &[IMPORT_DYNAMIC], BALD);
    for linker in [BALD, LLD] {
        let result = w.run(linker, &["--no-entry", p(&dynamic), "-o", p(&w.path("static.wasm"))]);
        assert!(result.stderr.contains("attempted static link of dynamic object"), "{linker:?}: {}", result.stderr);
    }
}

/// Does `stderr` start with a tool prefix, an optional `error[kind]`, and a
/// diagnostic about `-r` or `--relocatable`?
fn relocatable_diagnostic(stderr: &str) -> bool {
    let Some((head, rest)) = stderr.split_once(' ') else { return false };
    let message = match rest.strip_prefix("error[").and_then(|r| r.split_once("]: ")) {
        Some((kind, message)) if kind.chars().all(|c| c.is_ascii_lowercase() || c == '-') => message,
        _ if head.ends_with(':') => rest,
        _ => return false,
    };
    message.starts_with("-r ") || message.starts_with("--relocatable ")
}

#[test]
fn relocatable_option_diagnostics_match_wasm_ld() {
    let Some(w) = W::new() else { return };
    let obj = w.obj("partial_options", "int result(void){return 42;}", &[]);
    let out = w.path("partial.o");
    std::fs::write(&out, b"previous output").unwrap();
    for (flags, message) in [
        (&["--entry=result"][..], "entry point specified for relocatable output file"),
        (&["--gc-sections"], "-r and --gc-sections may not be used together"),
        (&["--compress-relocations", "--strip-debug"], "-r -and --compress-relocations may not be used together"),
        (&["--shared-memory"], "-r and --shared-memory may not be used together"),
        (&["--global-base=1024"], "-r and --global-base may not by used together"),
        (&["-pie"], "-r and -pie may not be used together"),
        (&["--export-table", "--entry=result"], "--relocatable is incompatible with --export-table"),
        (&["--growable-table"], "--relocatable is incompatible with --growable-table"),
        (&["--export=missing"], "symbol exported via --export not found: missing"),
    ] {
        for linker in [BALD, LLD] {
            let failed = w.fail(linker, &[&["-r"][..], flags, &[p(&obj), "-o", p(&out)]].concat());
            assert!(failed.stderr.contains(message), "{linker:?} {flags:?}: {}", failed.stderr);
            // Only the table diagnostics are reported when they apply.
            if flags.contains(&"--export-table") {
                assert!(!failed.stderr.contains("entry point"), "{linker:?}: {}", failed.stderr);
            }
            // bald leads with the diagnostic and leaves the earlier output.
            if linker == BALD && (message.starts_with("-r ") || message.starts_with("--relocatable ")) {
                assert!(relocatable_diagnostic(&failed.stderr), "{flags:?}: {}", failed.stderr);
            }
            assert_eq!(read(&out), b"previous output", "{linker:?} {flags:?}");
        }
    }
    // Like a final link, a partial one leaves a missing export to the
    // unresolved-symbol policy.
    for linker in [BALD, LLD] {
        w.run_ok(linker, &["-r", "--export=missing", "--allow-undefined", p(&obj), "-o", p(&out)]);
        let warned = w.run_ok(linker, &["-r", "--export=missing", "--warn-unresolved-symbols", p(&obj), "-o", p(&out)]);
        assert!(warned.stderr.contains("warning: symbol exported via --export not found: missing"), "{linker:?}");
    }
}
