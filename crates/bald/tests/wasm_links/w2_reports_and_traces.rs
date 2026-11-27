#![cfg(target_os = "linux")]

use crate::w2_support::{
    BALD, LLD, W, execute, lto_helper, read, replace_bytes, sections, tool, tool_in, word, yaml_values,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use serde_json::json;

#[test]
fn link_map_offsets_and_partial_output() {
    let Some(w) = W::new(&[]) else { return };
    let obj =
        w.obj("map_input", "int storage=42; int result(void){return storage;} int dead(void){return 99;}", &["-g"]);
    let (out, map) = (w.path("map_output.wasm"), w.path("link.map"));
    for linker in [BALD, LLD] {
        for (partial, compressed) in [(false, false), (false, true), (true, false)] {
            let mut flags = if partial { vec!["-r"] } else { vec!["--no-entry", "--export=result"] };
            if compressed {
                flags.extend(["--strip-all", "--compress-relocations"]);
            }
            let map_flag = format!("--Map={map}");
            w.run(linker, &[&flags[..], &[&map_flag, &obj, "-o", &out]].concat());
            let text = std::fs::read_to_string(&map).unwrap();
            let printed = w.run(linker, &[&flags[..], &["--print-map", &obj, "-o", &out]].concat());
            assert_eq!(printed.stdout, text, "{linker:?} {flags:?}");
            assert!(text.contains("CODE") && text.contains("map_input"), "{text}");
            let line = text
                .lines()
                .find(|line| line.trim_end().ends_with(" storage") || line.trim_end().ends_with("(storage)"))
                .unwrap();
            let fields: Vec<usize> =
                line.split_whitespace().take(3).map(|v| usize::from_str_radix(v, 16).unwrap()).collect();
            let (address, offset, size) = (fields[0], fields[1], fields[2]);
            assert_eq!(size, 4);
            if linker == BALD {
                assert_eq!(read(&out)[offset..offset + size], [42, 0, 0, 0], "{flags:?}");
            }
            if !partial {
                assert!(address >= 1024, "{address}");
                assert_eq!(execute(&out, "e.result()"), json!(42));
            }
        }
    }
}

#[test]
fn trace_extraction_and_gc_reports() {
    let Some(w) = W::new(&[]) else { return };
    let entry = w.obj(
        "report_entry",
        "extern int middle(void); int result(void){return middle();} int dead(void){return 99;} int dead_data=1;",
        &[],
    );
    let middle = w.obj("report_middle", "extern int last(void); int middle(void){return last();}", &[]);
    let last = w.obj("report_last", "int last(void){return 42;}", &[]);
    let unused = w.obj("report_unused", "int unused(void){return 4;}", &[]);
    let archive = w.archive("reports.a", &[&middle, &last, &unused]);
    let (why, out) = (w.path("why.tsv"), w.path("reports.wasm"));
    for linker in [BALD, LLD] {
        let why_flag = format!("--why-extract={why}");
        let result = w.run(
            linker,
            &[
                "--no-entry",
                "--export=result",
                "--trace",
                "--trace-symbol=middle",
                "--print-gc-sections",
                &why_flag,
                &entry,
                &archive,
                "-o",
                &out,
            ],
        );
        let report = result.stdout + &result.stderr;
        for expected in
            [entry.as_str(), "definition of middle", "reference to middle", "removing unused section", "dead"]
        {
            assert!(report.contains(expected), "{linker:?} {expected}: {report}");
        }
        let text = std::fs::read_to_string(&why).unwrap();
        let rows: Vec<Vec<&str>> = text.lines().map(|line| line.split('\t').collect()).collect();
        assert_eq!(rows[0], ["reference", "extracted", "symbol"]);
        assert_eq!(rows[1..].iter().map(|row| row[2]).collect::<Vec<_>>(), ["middle", "last"]);
        assert_eq!(execute(&out, "e.result()"), json!(42));
        // `-` names standard output, not a file.
        let result = w.run(
            linker,
            &["--no-entry", "--export=result", "--why-extract=-", "--Map=-", &entry, &archive, "-o", &out],
        );
        assert!(result.stdout.contains("reference\textracted\tsymbol\n"), "{linker:?}");
        assert!(result.stdout.contains("Addr      Off     Size Out     In      Symbol"), "{linker:?}");
        assert!(!w.dir().join("-").exists(), "{linker:?}");
    }
    // Collected globals are reported too, by their symbol names.
    let globals = w.assembled(
        "report_globals",
        ".globaltype used_global, i32\n.globl used_global\nused_global:\n\
         .globaltype unused_global, i32\n.globl unused_global\nunused_global:\n\
         .globl get\nget:\n  .functype get () -> (i32)\n  global.get used_global\n  end_function\n",
        &[],
    );
    for linker in [BALD, LLD] {
        let report = w
            .run(
                linker,
                &["--no-entry", "--export=get", "--print-gc-sections", &globals, "-o", &w.path("globals.wasm")],
            )
            .stdout;
        assert!(report.contains(&format!("removing unused section {globals}:(unused_global)")), "{linker:?}: {report}");
        assert!(!report.contains("(used_global)"), "{linker:?}: {report}");
    }
}

#[test]
fn archive_root_reports_and_lazy_traces_match_wasm_ld() {
    let Some(w) = W::new(&[]) else { return };
    let root = w.obj(
        "report_root",
        "int e0(void); __attribute__((weak)) int e4(void); int result(void){return e0()+(e4?e4():0);}",
        &[],
    );
    let members: Vec<String> =
        (0..6).map(|i| w.obj(&format!("report_e{i}"), &format!("int e{i}(void){{return {i};}}"), &[])).collect();
    let members: Vec<&str> = members.iter().map(String::as_str).collect();
    let why = w.path("root-reports.tsv");
    let why_flag = format!("--why-extract={why}");
    let out = w.path("reports.wasm");
    for thin in [false, true] {
        let archive = w.path(if thin { "report_thin.a" } else { "report_normal.a" });
        w.ar(&[&[if thin { "rcsT" } else { "rcs" }, archive.as_str()][..], &members].concat());
        for flags in [
            &["-u", "e4", "-u", "e2", "--export=e3", "--export=e1"][..],
            &["--export=e4", "--export=e2", "--export=e1", "--export=e3"],
        ] {
            let mut expected = None;
            for linker in [LLD, BALD] {
                let args = [
                    &["--no-entry", "--export=result", "--trace", "--trace-symbol=e5", "--trace-symbol=e2"][..],
                    flags,
                    &[&why_flag, &root, &archive, "-o", &out],
                ]
                .concat();
                let result = w.run(linker, &args);
                let actual = (result.stdout, std::fs::read_to_string(&why).unwrap());
                let expected = expected.get_or_insert_with(|| actual.clone());
                assert_eq!(&actual, expected, "{linker:?} {thin} {flags:?}");
                assert!(actual.0.contains("lazy definition of e5"));
                assert!(actual.1.contains(if flags.contains(&"-u") { "<internal>" } else { "--export" }));
            }
        }
    }
}

#[test]
fn trace_symbols_in_an_unextracted_archive() {
    let Some(w) = W::new(&[]) else { return };
    let member = w.obj("never_extracted", "int unused(void){return 1;}", &[]);
    let archive = w.archive("unused.a", &[&member]);
    let reports: Vec<String> = [LLD, BALD]
        .map(|linker| {
            w.run(linker, &["--no-entry", "--trace-symbol=unused", &archive, "-o", &w.path("unused.wasm")]).stdout
        })
        .into();
    assert_eq!(reports[0], reports[1]);
    assert!(reports[0].contains("lazy definition of unused"), "{}", reports[0]);
}

/// Each member of a long chain is extracted for its predecessor's
/// reference, and one more for a reference the replay of wasm-ld's load
/// order finds before a later weak definition. The report names the first
/// input referring to each extracted name, byte for byte as wasm-ld does.
/// (With the archive first, wasm-ld lists a nested extraction before the
/// one that caused it; see PARITY.md.)
#[test]
fn why_extract_matches_wasm_ld_on_a_long_chain() {
    let Some(w) = W::new(&[]) else { return };
    let chain = read(&w.obj("why_chain", "int fAAAAAA(int); int fBBBBBB(int x){return x<=0?1:fAAAAAA(x-1)+1;}", &[]));
    let leaf = read(&w.obj("why_leaf", "int fBBBBBB(int x){return x;}", &[]));
    let mut members = Vec::new();
    for i in 0..400 {
        let member = w.path(&format!("why_m{i}.o"));
        let body = if i == 399 {
            leaf.clone()
        } else {
            replace_bytes(&chain, b"fAAAAAA", format!("f{:06}", i + 1).as_bytes())
        };
        std::fs::write(&member, replace_bytes(&body, b"fBBBBBB", format!("f{i:06}").as_bytes())).unwrap();
        members.push(member);
    }
    let main = w.obj("why_main", "int f000000(int); int late(void); int run(int x){return f000000(x)+late();}", &[]);
    let late = w.obj("why_late", "int late(void){return 7;}", &[]);
    let weak = w.obj("why_weak", "__attribute__((weak)) int late(void){return 8;}", &[]);
    members.push(late);
    let archive = w.archive("why_chain.a", &members.iter().map(String::as_str).collect::<Vec<_>>());
    let why = w.path("why_chain.tsv");
    let reports: Vec<String> = [BALD, LLD]
        .map(|linker| {
            w.run(
                linker,
                &[
                    "--no-entry",
                    "--export=run",
                    &format!("--why-extract={why}"),
                    &main,
                    &archive,
                    &weak,
                    "-o",
                    &w.path("why.wasm"),
                ],
            );
            std::fs::read_to_string(&why).unwrap()
        })
        .into();
    assert_eq!(reports[0], reports[1]);
    assert_eq!(reports[0].lines().count(), 402);
}

/// As wasm-ld does, a bitcode file that refers to a member is named like an
/// object, and a member no input refers to is named after the option that
/// asked for it: -u, then --export(-if-defined), then --entry.
#[test]
fn why_extract_names_bitcode_referrers_and_roots() {
    let Some(w) = W::new(&[]) else { return };
    let solo = w.obj("why_solo", "int solo(void){return 9;}", &[]);
    let main = w.obj("why_root", "int main(void){return 0;}", &[]);
    let archive = w.archive("why_solo.a", &[&solo]);
    let why = w.path("why_root.tsv");
    let why_flag = format!("--why-extract={why}");
    let out = w.path("why.wasm");
    for (flags, reference) in [
        (&["--export=solo"][..], "--export"),
        (&["--export-if-defined=solo"], "--export"),
        (&["--entry=solo"], "--entry"),
        (&["-u", "solo"], "<internal>"),
        (&["--entry=solo", "--export=solo"], "--export"),
        (&["--entry=solo", "--export=solo", "-u", "solo"], "<internal>"),
    ] {
        for linker in [BALD, LLD] {
            let args = [&["--no-entry"][..], flags, &[&why_flag, &main, &archive, "-o", &out]].concat();
            w.run(linker, &args);
            let text = std::fs::read_to_string(&why).unwrap();
            assert_eq!(
                text.lines().skip(1).collect::<Vec<_>>(),
                [format!("{reference}\t{archive}(why_solo.o)\tsolo")],
                "{linker:?} {flags:?}"
            );
        }
    }
    if !lto_helper() {
        return;
    }
    let caller = w.obj("why_caller", "int foo(void); int run(void){return foo();}", &["-flto"]);
    let foo = w.obj("why_foo", "int bar(void); int foo(void){return bar()+1;}", &["-flto"]);
    let bar = w.obj("why_bar", "int bar(void){return 2;}", &[]);
    let archive = w.archive("why_bitcode.a", &[&foo, &bar]);
    let why = w.path("why_bitcode.tsv");
    let reports: Vec<String> = [BALD, LLD]
        .map(|linker| {
            w.run(
                linker,
                &[
                    "--no-entry",
                    "--export=run",
                    &format!("--why-extract={why}"),
                    &caller,
                    &archive,
                    "-o",
                    &w.path("why.wasm"),
                ],
            );
            std::fs::read_to_string(&why).unwrap()
        })
        .into();
    assert_eq!(reports[0], reports[1]);
    assert!(reports[0].contains(&format!("{caller}\t{archive}(why_foo.o)\tfoo")), "{}", reports[0]);
    assert!(reports[0].contains(&format!("{archive}(why_foo.o)\t{archive}(why_bar.o)\tbar")), "{}", reports[0]);
}

/// The distinct `name.a(member)` spellings in `text`.
fn member_names(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (at, _) in text.match_indices(".a(") {
        let start = text[..at].rfind(char::is_whitespace).map_or(0, |space| space + 1);
        if let Some(end) = text[at + 3..].find(')') {
            names.insert(text[start..at + 3 + end + 1].to_owned());
        }
    }
    names
}

/// The distinct lines of `text` that name an archive member, sorted.
fn member_lines(text: &str) -> BTreeSet<String> {
    text.lines().filter(|line| line.contains(".a(") && !line.contains("<internal>")).map(String::from).collect()
}

/// As in wasm-ld, reports and errors name an archive member
/// `archive(member)`: by its stored name for a thin archive, and with no
/// offset for members that share a name.
#[test]
fn archive_member_names_match_wasm_ld() {
    let Some(w) = W::new(&[]) else { return };
    w.obj("entry", "extern int used(void); extern int first(void); int result(void){return used()+first();}", &[]);
    w.obj("one/md", "int first(void){return 1;} int first_dead(void){return 2;}", &[]);
    w.obj(
        "two/md",
        "int second_dead(void){return 3;} int missing(void); int calls_missing(void){return missing();}",
        &[],
    );
    w.obj("sub/deep/t", "int used(void){return 41;} int thin_dead(void){return 5;}", &[]);
    w.ar(&["rcs", "libdup.a", "one/md.o"]);
    w.ar(&["qS", "libdup.a", "two/md.o"]);
    w.ar(&["s", "libdup.a"]);
    assert!(tool_in(Command::new("llvm-ar"), &["rcsT", "libt.a", "deep/t.o"], Some(&w.dir().join("sub"))).ok);
    let link = |linker, flags: &[&str]| {
        w.try_run(
            linker,
            &[&["--no-entry", "--export=result"][..], flags, &["entry.o", "libdup.a", "sub/libt.a", "-o", "out.wasm"]]
                .concat(),
        )
    };
    let mut reports = Vec::new();
    for linker in [BALD, LLD] {
        let result = link(linker, &["--print-gc-sections", "--trace", "--why-extract=why.tsv", "--Map=out.map"]);
        assert!(result.ok, "{}", result.stderr);
        let map = std::fs::read_to_string(w.dir().join("out.map")).unwrap();
        let why = std::fs::read_to_string(w.dir().join("why.tsv")).unwrap();
        reports.push((member_lines(&result.stdout), member_lines(&why), member_names(&map)));
        let error = link(linker, &["--whole-archive", "--export=calls_missing"]);
        assert!(!error.ok);
        assert!(error.stderr.contains("libdup.a(md.o)"), "{linker:?}: {}", error.stderr);
        assert!(!error.stderr.contains("(at "), "{linker:?}: {}", error.stderr);
    }
    assert_eq!(reports[0], reports[1]);
    assert!(reports[1].0.contains("removing unused section libdup.a(md.o):(first_dead)"), "{:?}", reports[1].0);
    assert!(reports[1].0.contains("removing unused section sub/libt.a(deep/t.o):(thin_dead)"), "{:?}", reports[1].0);
}

/// As in wasm-ld, --trace and --trace-symbol report a bitcode file when it
/// joins the link, loose, extracted from an archive or from --start-lib,
/// and --trace leaves out the objects LTO compiles.
#[test]
fn trace_names_bitcode_inputs_like_wasm_ld() {
    let Some(w) = W::new(&[]) else { return };
    if !lto_helper() {
        return;
    }
    for mode in ["-flto=full", "-flto=thin"] {
        w.obj(
            "entry",
            "extern int middle(void); extern int native(void); int result(void){return middle()+native();}",
            &[mode],
        );
        w.obj("native", "extern int last(void); int native(void){return last();}", &[]);
        let middle = w.obj("middle", "int middle(void){return 1;}", &[mode]);
        w.obj("last", "int last(void){return 41;}", &[mode]);
        w.archive("libbc.a", &[&middle]);
        let reports: Vec<Vec<String>> = [BALD, LLD]
            .map(|linker| {
                let result = w.run(
                    linker,
                    &[
                        "--no-entry",
                        "--export=result",
                        "--trace",
                        "--trace-symbol=middle",
                        "--trace-symbol=last",
                        "entry.o",
                        "native.o",
                        "libbc.a",
                        "--start-lib",
                        "last.o",
                        "--end-lib",
                        "-o",
                        "out.wasm",
                    ],
                );
                assert_eq!(execute(&w.path("out.wasm"), "e.result()"), json!(42));
                // LTO objects carry their own names (wasm-ld: out.wasm.lto.o).
                result
                    .stdout
                    .lines()
                    .filter(|line| !line.starts_with("<LTO object ") && !line.contains(".lto."))
                    .map(String::from)
                    .collect()
            })
            .into();
        assert_eq!(reports[0], reports[1], "{mode}");
        assert!(reports[1].iter().any(|line| line == "libbc.a(middle.o)"), "{:?}", reports[1]);
        assert!(reports[1].iter().any(|line| line == "libbc.a(middle.o): definition of middle"), "{:?}", reports[1]);
    }
}

/// As in wasm-ld, the collected linker-synthesized functions and globals
/// follow the input sections as `<internal>:(name)`.
#[test]
fn print_gc_sections_lists_collected_synthetics() {
    let Some(w) = W::new(&[]) else { return };
    let plain = w.obj("gc_plain", "int f(void){return 1;}", &[]);
    let weak = w.obj(
        "gc_weak",
        "__attribute__((weak)) int wa(void); __attribute__((weak)) int wb(int);\
         int dead(void){return wb(1)+wa();} int f(void){return wa();}",
        &[],
    );
    let stack = w.obj("gc_stack", "int f(void){volatile int x[100]; x[1]=2; return x[1];}", &["-O0"]);
    let ctor = w.obj(
        "gc_ctor",
        "extern int x; __attribute__((constructor)) static void c(void){x=1;} int x; int f(void){return x;}",
        &[],
    );
    let tls = w.obj(
        "gc_tls",
        "_Thread_local int t=3; int g(void){return t;} int f(void){return 1;}",
        &["-matomics", "-mbulk-memory"],
    );
    let pic = w.obj("gc_pic", "int f(void){return 1;}", &["-fPIC"]);
    // A strong reference, even from collected code, makes a weak one an
    // import or a strong stub, which is not collected.
    let imported = w.obj("gc_imported", "__attribute__((weak)) int m(void); int f(void){return &m ? m() : -1;}", &[]);
    let strong = w.obj("gc_strong", "int m(void); int dead(void){return m();}", &[]);
    let mut cases: Vec<Vec<&str>> = vec![
        vec![&plain],
        vec![&weak],
        vec![&stack],
        vec![&ctor],
        vec![&tls],
        vec![&plain, "--export-all"],
        vec![&plain, "--export=__stack_pointer"],
        vec![&pic, "-pie", "--experimental-pic"],
        vec![&imported, &strong, "--allow-undefined"],
        vec![&strong, &imported, "--allow-undefined"],
        vec![&imported, &strong, "--unresolved-symbols=ignore-all"],
        vec![&imported, "--allow-undefined"],
    ];
    // A weak stub that nothing calls is collected; its address is null.
    let address = w.obj(
        "gc_address",
        "__attribute__((weak)) int m(void); int (*p)(void)=&m; long f(void){return (long)&m+(long)p;}",
        &[],
    );
    for policy in [
        &[][..],
        &["--allow-undefined"],
        &["--unresolved-symbols=ignore-all"],
        &["--unresolved-symbols=import-dynamic"],
    ] {
        cases.push([&[address.as_str()][..], policy].concat());
        let functions: Vec<Vec<Vec<u8>>> = [BALD, LLD]
            .map(|linker| {
                let out = w.link(&[&address], &[&["--export=f"][..], policy].concat(), linker);
                assert_eq!(execute(&out, "e.f()"), json!(0), "{linker:?} {policy:?}");
                sections(&read(&out)).into_iter().filter(|(kind, _)| *kind == 3).map(|(_, p)| p.to_vec()).collect()
            })
            .into();
        assert_eq!(functions[0], functions[1], "{policy:?}");
    }
    let gc = w.path("gc.wasm");
    let report = |linker, case: &[&str]| {
        w.run(linker, &[&["--no-entry", "--export=f", "--print-gc-sections"][..], case, &["-o", &gc]].concat()).stdout
    };
    for case in &cases {
        assert_eq!(report(BALD, case), report(LLD, case), "{case:?}");
    }
    let weak_report = report(BALD, &[&weak]);
    assert!(
        weak_report.contains(
            "removing unused section <internal>:(__wasm_call_ctors)\n\
             removing unused section <internal>:(wb)\n\
             removing unused section <internal>:(__stack_pointer)\n"
        ),
        "{weak_report}"
    );
}

/// The `__`-prefixed names of the name section that obj2yaml shows for
/// `path` (functions, then globals and the rest).
fn synthetic_names(path: &str, keep: impl Fn(&str) -> bool) -> Vec<String> {
    let yaml = tool("obj2yaml", &[path]).stdout;
    let names = yaml.rsplit("FunctionNames:").next().unwrap();
    let mut found: Vec<String> =
        yaml_values(names, "Name").into_iter().map(word).filter(|name| keep(name)).map(String::from).collect();
    found.sort();
    found
}

/// Without garbage collection wasm-ld 23 keeps every synthetic it makes:
/// __wasm_call_ctors, and the stack pointer, defined, or imported in PIC
/// output, even when nothing uses them.
#[test]
fn no_gc_sections_keeps_wasm_ld_synthetics() {
    let Some(w) = W::new(&["obj2yaml"]) else { return };
    let plain = w.obj("nogc_plain", "int counter=3; int f(int x){return x+counter;}", &[]);
    let entry = w.obj("nogc_entry", "int _start(void){return 0;}", &[]);
    let pic = w.obj("nogc_pic", "int counter=3; int f(int x){return x+counter;}", &["-fPIC"]);
    let tls = w.obj("nogc_tls", "int counter=3; int f(int x){return x+counter;}", &["-matomics", "-mbulk-memory"]);
    let names = |path: &str| {
        let yaml = tool("obj2yaml", &[path]).stdout;
        let mut imports: Vec<String> = match yaml.rsplit_once("Type:            IMPORT") {
            Some((_, rest)) => yaml_values(rest.split("  - Type:").next().unwrap(), "Field")
                .into_iter()
                .map(|field| field.split_whitespace().next().unwrap().to_owned())
                .collect(),
            None => Vec::new(),
        };
        imports.sort();
        (imports, synthetic_names(path, |name| name.starts_with("__")))
    };
    for case in [
        &[plain.as_str(), "--no-entry"][..],
        &[&entry],
        &[&plain, "--no-entry", "--export=f"],
        &[&pic, "--no-entry", "--experimental-pic", "--pie", "--import-memory"],
        &[&pic, "--no-entry", "--experimental-pic", "--shared"],
        &[&tls, "--no-entry", "--shared-memory", "--max-memory=131072"],
    ] {
        let out = w.path("nogc.wasm");
        let results: Vec<(Vec<String>, Vec<String>)> = [BALD, LLD]
            .map(|linker| {
                w.run(linker, &[&["--no-gc-sections"][..], case, &["-o", &out]].concat());
                names(&out)
            })
            .into();
        assert_eq!(results[0], results[1], "{case:?}");
        assert!(results[0].1.iter().any(|name| name == "__wasm_call_ctors"), "{case:?} {results:?}");
        assert!(results[0].0.iter().chain(&results[0].1).any(|name| name == "__stack_pointer"), "{case:?} {results:?}");
    }
}

/// Without garbage collection, wasm-ld still lets LTO internalize and drop
/// bitcode definitions nothing outside the bitcode uses, so their
/// references to missing symbols are no error.
#[test]
fn no_gc_sections_lets_lto_drop_unused_bitcode() {
    let Some(w) = W::new(&["obj2yaml"]) else { return };
    for mode in ["-flto=full", "-flto=thin"] {
        let obj = w.obj(
            "nogc_lto",
            "int missing(void); int unused(void){return missing();} int result(void){return 1;}",
            &[mode],
        );
        for linker in [BALD, LLD] {
            let out = w.link(&[&obj], &["--export=result", "--no-gc-sections"], linker);
            assert_eq!(execute(&out, "[e.result(),\"unused\" in e]"), json!([1, false]), "{mode} {linker:?}");
            assert!(!tool("obj2yaml", &[&out]).stdout.contains("unused"), "{mode} {linker:?}");
        }
    }
}

/// As in wasm-ld, garbage collection drops shared memory's
/// __wasm_init_tls, __tls_size and __tls_align unless something uses or
/// exports them, and lists them; it lists an unused __tls_base too but
/// keeps it whenever __wasm_init_memory exists.
#[test]
fn shared_memory_tls_synthetics_are_collected() {
    let Some(w) = W::new(&["obj2yaml"]) else { return };
    let obj = |name: &str, source: &str, flags: &[&str]| {
        w.obj(&format!("tls_gc_{name}"), source, &[&["-matomics", "-mbulk-memory"][..], flags].concat())
    };
    let data = obj("data", "int used = 1; int f(void) { return used; }", &[]);
    let empty = obj("empty", "int f(void) { return 1; }", &[]);
    let tls = obj("tls", "_Thread_local int t = 3; int f(void) { return t; }", &[]);
    let size = obj("size", "int f(void) { return __builtin_wasm_tls_size(); }", &[]);
    let weak = obj(
        "weak",
        "__attribute__((weak)) int w(void); int f(void) { return 1; } int dead(void) { return w(); }",
        &["-ffunction-sections"],
    );
    let calls = obj(
        "calls",
        "void __wasm_init_tls(void *); _Thread_local int t = 3; \
         void init(void *p) { __wasm_init_tls(p); } int f(void) { return t; }",
        &[],
    );
    let pic = obj("pic", "int used = 1; int f(void) { return used; }", &["-fPIC"]);
    let shared = ["--shared-memory", "--max-memory=131072"];
    let out = w.path("tls_gc.wasm");
    let link = |linker, case: &[&str]| {
        w.run(
            linker,
            &[&["--no-entry", "--export=f", "--print-gc-sections"][..], &shared, case, &["-o", &out]].concat(),
        )
        .stdout
    };
    for case in [
        &[data.as_str()][..],
        &[&empty],
        &[&tls],
        &[&size],
        &[&weak],
        &[&calls],
        &[&calls, "--export=init"],
        &[&data, "--export=__wasm_init_tls"],
        &[&empty, "--export=__wasm_init_tls"],
        &[&empty, "--export-if-defined=__tls_align"],
        &[&empty, "--export=__tls_base"],
        &[&data, "--import-memory"],
        &[&empty, "--export-all"],
        &[&pic, "--experimental-pic", "--shared"],
        &[&pic, "--experimental-pic", "--pie", "--import-memory"],
    ] {
        let results: Vec<(String, Vec<String>)> = [BALD, LLD]
            .map(|linker| {
                let report = link(linker, case);
                tool("node", &["-e", "new WebAssembly.Module(require('fs').readFileSync(process.argv[1]))", &out]);
                (report, synthetic_names(&out, |name| name.starts_with("__wasm_") || name.starts_with("__tls_")))
            })
            .into();
        assert_eq!(results[0], results[1], "{case:?}");
    }
    let report = link(BALD, &[&data]);
    assert!(
        report.ends_with(
            "removing unused section <internal>:(__wasm_init_tls)\n\
             removing unused section <internal>:(__stack_pointer)\n\
             removing unused section <internal>:(__tls_base)\n\
             removing unused section <internal>:(__tls_size)\n\
             removing unused section <internal>:(__tls_align)\n"
        ),
        "{report}"
    );
}

/// The type sections and the name section's subsection ids of a module.
fn type_and_name_summary(data: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let all = sections(data);
    let types = all.iter().filter(|(kind, _)| *kind == 1).map(|(_, p)| p.to_vec()).collect();
    let mut subsections = Vec::new();
    if let Some((_, names)) = all.iter().find(|(kind, p)| *kind == 0 && p.starts_with(b"\x04name")) {
        let mut at = 5;
        while at < names.len() {
            let (size, start) = crate::w2_support::uleb(names, at + 1);
            subsections.push(names[at]);
            at = start + size;
        }
    }
    (types, subsections)
}

/// wasm-ld's type section holds only the types the output uses, and its
/// name section names no tables (nor in -r output), so with the same output
/// name a plain link is the same size, and without options the same bytes
/// (wasm-ld numbers a weak function's stub first).
#[test]
fn plain_links_match_wasm_ld_in_size() {
    let Some(w) = W::new(&[]) else { return };
    let address = w.obj("size_address", "int g(void){return 1;} long pa(void){return (long)&g;}", &[]);
    let plain = w.obj("size_plain", "int g(void){return 1;}", &[]);
    let ctor =
        w.obj("size_ctor", "int x; __attribute__((constructor)) static void c(void){x=1;} int g(void){return x;}", &[]);
    let weak = w.obj(
        "size_weak",
        "__attribute__((weak)) int f(void); long pa(void){return (long)&f;} int g(void){return f ? f() : 2;}",
        &[],
    );
    let indirect = w.obj(
        "size_indirect",
        "typedef int (*fn)(int); int twice(int x){return 2*x;} volatile fn p = twice; int g(void){return p(3);}",
        &[],
    );
    let table = w.assembled(
        "size_table",
        ".tabletype tab, externref\n.globl tab\ntab:\n.section .text.g,\"\",@\n.globl g\n.type g,@function\ng:\n\
         .functype g () -> (i32)\ntable.size tab\nend_function\n",
        &["-mreference-types"],
    );
    for (input, flags) in [
        (&address, &[][..]),
        (&plain, &[]),
        (&ctor, &[]),
        (&weak, &[]),
        (&indirect, &[]),
        (&table, &[]),
        (&address, &["--export-table"]),
        (&ctor, &["--export=__wasm_call_ctors"]),
        (&plain, &["-r"]),
    ] {
        let outputs: Vec<Vec<u8>> = [("size_bald", BALD), ("size_lld", LLD)]
            .map(|(directory, linker)| {
                std::fs::create_dir_all(w.dir().join(directory)).unwrap();
                let out = w.dir().join(directory).join("out.wasm");
                let out = out.to_str().unwrap();
                let exports: &[&str] = if flags.contains(&"-r") {
                    &[]
                } else {
                    &["--no-entry", "--export-if-defined=g", "--export-if-defined=pa"]
                };
                w.run(linker, &[exports, flags, &[input, "-o", out]].concat());
                read(out)
            })
            .into();
        let name = Path::new(input).file_name().unwrap().to_string_lossy();
        assert_eq!(type_and_name_summary(&outputs[0]), type_and_name_summary(&outputs[1]), "{name} {flags:?}");
        if !flags.contains(&"-r") {
            assert_eq!(outputs[0].len(), outputs[1].len(), "{name} {flags:?}");
        }
        if flags.is_empty() && input != &weak {
            assert!(outputs[0] == outputs[1], "{name}");
        }
    }
}
