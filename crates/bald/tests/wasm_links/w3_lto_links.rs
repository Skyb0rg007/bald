//! Full and thin LTO links: optimization controls, SIMD, lazy and
//! duplicate-named archive members, IR name spellings and runtime libcall
//! providers, compared with wasm-ld.
#![cfg(target_os = "linux")]

use crate::w3_support::{W, files, p, run_ok, tool, trace_events, wide_flag, widths};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const BALD: Linker = Linker::Bald;
const LTO_MODES: [&str; 2] = ["-flto=full", "-flto=thin"];

fn label(linker: Linker) -> &'static str {
    if linker == BALD { "bald" } else { "lld" }
}

fn width_target(wide: bool) -> &'static str {
    if wide { "--target=wasm64" } else { "--target=wasm32" }
}

#[test]
fn lto_optimization_levels_and_object_output() {
    let Some(t) = W::new() else { return };
    for mode in LTO_MODES {
        let obj = t.obj(
            "lto_controls",
            "int result(int x){int y=0; for(int i=0;i<10;i++) y+=x; return y+2;}",
            &["-O0", "-Xclang", "-disable-O0-optnone", mode],
        );
        for linker in LINKERS {
            let mut sizes = Vec::new();
            for level in [0, 3] {
                let native = format!("{}{mode}{level}.o", label(linker));
                let flags = [
                    "--export=result".to_owned(),
                    format!("--lto-O{level}"),
                    "--thinlto-jobs=1".to_owned(),
                    "--disable-verify".to_owned(),
                    format!("--lto-obj-path={}", p(&t.path(&native))),
                ];
                let out = t.link(&[&obj], &flags.iter().map(String::as_str).collect::<Vec<_>>(), linker);
                assert_eq!(t.execute(&out, "e.result(4)"), 42, "{mode} {linker:?} {level}");
                sizes.push(std::fs::metadata(&out).unwrap().len());
                assert!(std::fs::read(t.path(&native)).unwrap().starts_with(b"\0asm"));
                let objects = files(t.dir(), &native, "");
                let again = t.link(&objects.iter().collect::<Vec<_>>(), &["--export=result"], linker);
                assert_eq!(t.execute(&again, "e.result(4)"), 42, "{mode} {linker:?} {level}");
            }
            assert!(sizes[1] < sizes[0], "{mode} {linker:?}: {sizes:?}");
        }
    }
}

/// `text` without its ` "target-cpu"="..."` and ` "target-features"="..."`
/// attributes.
fn without_target_attributes(text: &str) -> String {
    let mut out = text.to_owned();
    for key in [" \"target-cpu\"=\"", " \"target-features\"=\""] {
        while let Some(start) = out.find(key) {
            let end = start + key.len() + out[start + key.len()..].find('"').unwrap() + 1;
            out.replace_range(start..end, "");
        }
    }
    out
}

/// Straight-line vectorization is left to LTO rather than clang's prelink
/// optimizer: link-time speedups must retain SIMD code quality.
#[test]
fn lto_preserves_simd_vectorization() {
    let Some(t) = W::with(&["llvm-objdump", "llvm-dis", "llvm-as"]) else { return };
    let source = "
        __attribute__((noinline))
        void scale(int *restrict out, const int *restrict in, int bias) {
            out[0] = in[0] + bias; out[1] = in[1] + bias;
            out[2] = in[2] + bias; out[3] = in[3] + bias;
        }
        int result(int x) {
            int in[4] = {x, x+1, x+2, x+3}, out[4];
            scale(out, in, 2);
            return out[0] + out[1] + out[2] + out[3];
        }
    ";
    for (name, mode) in [("full", LTO_MODES[0]), ("thin", LTO_MODES[1])] {
        let obj = t.obj(&format!("lto_simd_{name}"), source, &["-O2", "-msimd128", "-fno-slp-vectorize", mode]);
        let scalar = t.obj(&format!("lto_scalar_{name}"), "int scalar(int x){return x+1;}", &[mode]);
        let mixed = t.obj(
            &format!("lto_mixed_simd_{name}"),
            &source.replace("__attribute__((noinline))", "__attribute__((noinline,target(\"simd128\")))"),
            &["-O2", "-fno-slp-vectorize", mode],
        );
        for objects in [vec![&obj], vec![&scalar, &obj], vec![&obj, &scalar], vec![&mixed]] {
            let out = t.link(&objects, &["--export=result", "--export=scale", "--thinlto-jobs=1"], BALD);
            assert_eq!(t.execute(&out, "e.result(7)"), 42);
            assert!(tool("llvm-objdump", &["-d", p(&out)]).stdout.contains("i32x4.add"), "{mode} {objects:?}");
        }
        // A backend feature override can enable SIMD even when bitcode has no
        // function target settings. Do not infer a scalar target.
        let ir = without_target_attributes(&tool("llvm-dis", &[p(&obj), "-o", "-"]).stdout);
        let plain = t.path(&format!("lto_plain_{name}.ll"));
        std::fs::write(&plain, ir).unwrap();
        let plain_obj = plain.with_extension("o");
        tool("llvm-as", &[p(&plain), "-o", p(&plain_obj)]);
        let out = t.link(
            &[&plain_obj],
            &["--export=result", "--export=scale", "--thinlto-jobs=1", "-mllvm", "-mattr=+simd128"],
            BALD,
        );
        assert_eq!(t.execute(&out, "e.result(7)"), 42);
        assert!(tool("llvm-objdump", &["-d", p(&out)]).stdout.contains("i32x4.add"), "{mode}");
    }
}

#[test]
fn full_and_thin_lto_with_lazy_archives() {
    let Some(t) = W::new() else { return };
    for (name, mode) in [("full", LTO_MODES[0]), ("thin", LTO_MODES[1])] {
        let a = t.obj("a", "extern int middle(void); int result(void) { return middle(); }", &[mode]);
        let b = t.obj("b", "extern int last(void); int middle(void) { return last(); }", &[mode]);
        let c = t.obj("c", "int last(void) { return 42; }", &[]);
        let unused = t.obj("unused", "extern int missing(void); int unused(void) { return missing(); }", &[mode]);
        let archive = t.archive(&format!("{name}.a"), &[&unused, &b, &c]);
        let cache = t.path("cache");
        let cache_flag = format!("--thinlto-cache-dir={}", p(&cache));
        let mut flags = vec!["--export=result", "-mllvm", "-disable-lsr"];
        if name == "thin" {
            flags.push(&cache_flag);
        }
        t.compare(&[&a, &archive], &flags, "e.result()", json!(42));
        if name == "thin" {
            let out = t.link(&[&a, &archive], &flags, BALD);
            assert_eq!(t.execute(&out, "e.result()"), 42);
            assert!(std::fs::read_dir(&cache).unwrap().next().is_some());
        }
    }
}

/// Explicit asm labels use LLVM's mangling escape; ordinary declarations and
/// definitions can reach the same linker name with different IR names. This
/// exercises prevailing-name changes, exported summaries and `--wrap`, with
/// each linker's own cold and warm cache output required to stay identical.
#[test]
fn lto_symbol_ir_name_spellings_and_guid_reuse() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        for mode in LTO_MODES {
            let flags = [width_target(wide), mode];
            let caller = t.obj(
                "spelling_caller",
                "extern int named(void) __asm__(\"helper\");\nextern int value __asm__(\"data\");\n\
                 int result(void){return named()+value;}",
                &flags,
            );
            let provider = t.obj("spelling_provider", "int helper(void){return 40;} int data=2;", &flags);
            let wrapper = t.obj(
                "spelling_wrapper",
                "extern int __real_helper(void);\nint __wrap_helper(void){return __real_helper()+1;}",
                &[width_target(wide)],
            );
            for reverse in [false, true] {
                let mut inputs = if reverse { vec![&provider, &caller] } else { vec![&caller, &provider] };
                for wrapped in [false, true] {
                    if wrapped {
                        inputs.push(&wrapper);
                    }
                    for linker in LINKERS {
                        let cache = t.path(&format!("spelling-cache-{}{wide}{mode}{reverse}{wrapped}", label(linker)));
                        let cache_flag = format!("--thinlto-cache-dir={}", p(&cache));
                        let mut link_flags = vec!["--export=result", "--export-if-defined=helper"];
                        link_flags.push(if wide { "-mwasm64" } else { "-mwasm32" });
                        if wrapped {
                            link_flags.push("--wrap=helper");
                        }
                        if mode == LTO_MODES[1] {
                            link_flags.push(&cache_flag);
                        }
                        let context = format!("{wide} {mode} {reverse} {wrapped} {linker:?}");
                        let out = t.link(&inputs, &link_flags, linker);
                        let first = std::fs::read(&out).unwrap();
                        assert_eq!(t.execute(&out, "e.result()"), if wrapped { 43 } else { 42 }, "{context}");
                        if mode == LTO_MODES[1] {
                            let out = t.link(&inputs, &link_flags, linker);
                            assert!(std::fs::read(&out).unwrap() == first, "{context}");
                        }
                    }
                    if wrapped {
                        inputs.pop();
                    }
                }
            }
        }
    }
}

/// Links `caller` with `archive`, which must extract `providers[0]` and not
/// `providers[1]`; returns the `--why-extract` rows, and for bald checks that
/// one LTO adapter phase ran.
fn check_lto_archive_provider(
    t: &W,
    caller: &PathBuf,
    archive: &PathBuf,
    providers: &[&PathBuf],
    linker: Linker,
    wide: bool,
) -> String {
    let why = t.path("extract.tsv");
    let trace = t.path("phases.json");
    let why_flag = format!("--why-extract={}", p(&why));
    let trace_flag = format!("--time-trace={}", p(&trace));
    let mut flags = vec!["--export=result", &why_flag];
    if linker == BALD {
        flags.push(&trace_flag);
    }
    flags.extend(wide_flag(wide));
    let out = t.link(&[caller, archive], &flags, linker);
    assert_eq!(t.execute(&out, "e.result(1)"), 42, "{wide} {linker:?} {providers:?}");
    let rows = std::fs::read_to_string(&why).unwrap();
    let file = |path: &Path| path.file_name().unwrap().to_string_lossy().into_owned();
    assert!(rows.contains(&file(providers[0])), "{rows}");
    if let Some(alternate) = providers.get(1) {
        assert!(!rows.contains(&file(alternate)), "{rows}");
    }
    if linker == BALD {
        assert_eq!(trace_events(&trace, "wasm-lto-adapter"), 1);
    }
    rows
}

/// `llvm.memcpy` is not an undefined symbol until code generation. Runtime
/// preselection must not skip an earlier native archive provider, nor pull
/// an alternate bitcode provider after the first LTO round.
#[test]
fn lto_generated_libcalls_extract_archive_providers_in_order() {
    let Some(t) = W::new() else { return };
    let helper_source = "
        __attribute__((optnone,noinline))
        void *memcpy(void *d, const void *s, __SIZE_TYPE__ n) {
            for (__SIZE_TYPE__ i=0; i<n; ++i)
                ((unsigned char *)d)[i] = ((const unsigned char *)s)[i];
            return d;
        }
    ";
    for wide in widths() {
        for mode in LTO_MODES {
            let target = width_target(wide);
            let caller = t.obj(
                "copy_caller",
                "unsigned char source[64] = {42}, destination[64];\n\
                 int result(unsigned n) { __builtin_memcpy(destination, source, n); return destination[0]; }",
                &[target, "-mcpu=mvp", mode],
            );
            let bitcode = t.obj("copy_bitcode", helper_source, &[target, "-mcpu=mvp", mode]);
            let native = t.obj("copy_native", helper_source, &[target, "-mcpu=mvp"]);
            for providers in [vec![&bitcode], vec![&native, &bitcode], vec![&bitcode, &native]] {
                let archive = t.archive("copy.a", &providers);
                for linker in LINKERS {
                    check_lto_archive_provider(&t, &caller, &archive, &providers, linker, wide);
                }
            }
        }
    }
}

/// `(bytes, modification time)` of each `llvmcache-*` file under `dir`.
fn cache_files(dir: &Path) -> BTreeMap<PathBuf, (Vec<u8>, std::time::SystemTime)> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(cache_files(&path));
        } else if path.file_name().unwrap().to_string_lossy().starts_with("llvmcache-") {
            let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
            out.insert(path.clone(), (std::fs::read(&path).unwrap(), modified));
        }
    }
    out
}

#[test]
fn lto_archive_members_with_duplicate_names() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        for mode in [None, Some(LTO_MODES[0]), Some(LTO_MODES[1])] {
            let mut flags = vec![width_target(wide)];
            flags.extend(mode);
            let caller = t.obj(
                "duplicate_caller",
                "extern int first(void), second(void), pick(void); int result(void) { return first()+second()+pick(); }",
                &flags,
            );
            let members: Vec<PathBuf> = [("first", 20), ("second", 22)]
                .iter()
                .map(|(function, value)| {
                    let folder = t.path(function);
                    std::fs::create_dir_all(&folder).unwrap();
                    let source = folder.join("same.c");
                    std::fs::write(
                        &source,
                        format!("int {function}(void) {{ return {value}; }} __attribute__((weak)) int pick(void) {{ return {value}; }}"),
                    )
                    .unwrap();
                    let obj = folder.join("same.o");
                    run_ok(Command::new("clang").args(&flags).args(["-O1", "-c"]).arg(&source).arg("-o").arg(&obj));
                    obj
                })
                .collect();
            for reverse in [false, true] {
                let archive = t.path("duplicates.a");
                let _ = std::fs::remove_file(&archive);
                let ordered = if reverse { [&members[1], &members[0]] } else { [&members[0], &members[1]] };
                run_ok(Command::new("llvm-ar").arg("qc").arg(&archive).args(ordered));
                run_ok(Command::new("llvm-ar").arg("s").arg(&archive));
                for linker in LINKERS {
                    let cache = t.path(&format!("cache-{wide}-{mode:?}-{reverse}-{}", label(linker)));
                    let cache_flag = format!("--thinlto-cache-dir={}", p(&cache));
                    let mut options = vec!["--export=result"];
                    options.extend(wide_flag(wide));
                    let thin = mode == Some(LTO_MODES[1]);
                    if thin {
                        options.push(&cache_flag);
                    }
                    let out = t.link(&[&caller, &archive], &options, linker);
                    let context = format!("{wide} {mode:?} {reverse} {linker:?}");
                    assert_eq!(t.execute(&out, "e.result()"), if reverse { 64 } else { 62 }, "{context}");
                    if thin {
                        let previous = std::fs::read(&out).unwrap();
                        let objects = cache_files(&cache);
                        assert!(!objects.is_empty(), "{context}");
                        let out = t.link(&[&caller, &archive], &options, linker);
                        assert!(std::fs::read(&out).unwrap() == previous, "{context}");
                        assert!(cache_files(&cache) == objects, "{context}");
                    }
                }
            }
        }
    }
}

#[test]
fn lto_intrinsic_runtime_hints_extract_their_whole_closure() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        for mode in LTO_MODES {
            let flags = [width_target(wide), "-ffast-math", mode];
            let caller = t.obj("hint_chain", "double result(double x) { return __builtin_cos(x); }", &flags);
            let members: Vec<PathBuf> =
                [("cos", "__builtin_sin(x)"), ("sin", "__builtin_exp(x)"), ("exp", "x+41"), ("tan", "x+99")]
                    .iter()
                    .map(|(function, body)| {
                        let attributes =
                            if ["cos", "sin"].contains(function) { "noinline" } else { "optnone,noinline" };
                        t.obj(
                            &format!("hint_{function}"),
                            &format!("__attribute__(({attributes})) double {function}(double x) {{ return {body}; }}"),
                            &flags,
                        )
                    })
                    .collect();
            let archive = t.archive("hint_chain.a", &members.iter().collect::<Vec<_>>());
            for linker in LINKERS {
                let trace = t.path("hint-chain.json");
                let why = t.path("hint-chain.tsv");
                let bald_flags = [format!("--time-trace={}", p(&trace)), format!("--why-extract={}", p(&why))];
                let mut link_flags = vec!["--export=result"];
                link_flags.extend(wide_flag(wide));
                if linker == BALD {
                    link_flags.extend(bald_flags.iter().map(String::as_str));
                }
                let out = t.link(&[&caller, &archive], &link_flags, linker);
                assert_eq!(t.execute(&out, "e.result(1)"), 42, "{wide} {mode} {linker:?}");
                if linker == BALD {
                    // wasm-ld preselects every lazy bitcode runtime provider.
                    assert!(std::fs::read_to_string(&why).unwrap().contains("hint_tan.o"));
                    assert_eq!(trace_events(&trace, "wasm-lto-adapter"), 1);
                }
            }
        }
    }
}

#[test]
fn lto_intrinsic_runtime_hints_extract_archive_providers_in_order() {
    let Some(t) = W::new() else { return };
    let helper = "__attribute__((optnone,noinline)) double sin(double x) { return x+41; }";
    for wide in widths() {
        for mode in LTO_MODES {
            let target = width_target(wide);
            let caller = t.obj(
                "sine_caller",
                "double result(double x) { return __builtin_sin(x); }",
                &[target, "-ffast-math", mode],
            );
            let bitcode = t.obj("sine_bitcode", helper, &[target, mode]);
            let native = t.obj("sine_native", helper, &[target]);
            let unused = t.obj("cosine_unused", "double cos(double x) { return x+99; }", &[target, mode]);
            for providers in [vec![&bitcode], vec![&native, &bitcode], vec![&bitcode, &native]] {
                let archive = t.archive("trig.a", &[&providers[..], &[&unused]].concat());
                for linker in LINKERS {
                    let rows = check_lto_archive_provider(&t, &caller, &archive, &providers, linker, wide);
                    if linker == BALD {
                        // LLVM may introduce any runtime libcall during optimization.
                        assert!(rows.contains("cosine_unused.o"), "{rows}");
                    }
                }
            }
        }
    }
}
