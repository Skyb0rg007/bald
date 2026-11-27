//! Parallel parsing of objects and archives: output bytes, trace order and
//! the first input's diagnostic stay those of a serial link.

use crate::harness::{W, argv, execute_flags, execute_with, os};
use bald_test_support_wasm_objects::Linker;
use serde_json::json;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const BALD: Linker = Linker::Bald;
const THREADS: [&str; 3] = ["--threads=1", "--threads=2", "--threads=8"];

fn replace_once(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = data.windows(from.len()).position(|w| w == from).expect("pattern present");
    [&data[..at], to, &data[at + from.len()..]].concat()
}

fn count(data: &[u8], pattern: &[u8]) -> usize {
    data.windows(pattern.len()).filter(|w| *w == pattern).count()
}

fn replace_all(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        if data[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

fn name_of(path: &Path) -> String {
    path.file_name().unwrap().to_string_lossy().into_owned()
}

/// A failed link must name `needle`'s input and keep the previous output.
fn fails_naming(t: &W, args: &[OsString], output: &Path, needle: &str) -> String {
    std::fs::write(output, b"previous output").unwrap();
    let result = t.run(BALD, args);
    assert!(!result.ok(), "{args:?}");
    assert!(result.stderr.contains(needle), "{needle}: {}", result.stderr);
    assert_eq!(std::fs::read(output).unwrap(), b"previous output");
    result.stderr
}

#[test]
fn archive_provider_ids_preserve_order_and_errors() {
    let Some(t) = W::new() else { return };
    let mut root_source: String = (0..8).map(|i| format!("int part_{i}(void);")).collect();
    root_source.push_str("int choose(void); int result(void){return ");
    root_source.push_str(&(0..8).map(|i| format!("part_{i}()")).collect::<Vec<_>>().join("+"));
    root_source.push_str("+choose()-94;}");
    let root = t.obj("metadata-root", &root_source, &[]);
    let members: Vec<PathBuf> = (0..8)
        .map(|i| {
            t.obj(
                &format!("metadata-member-{i}"),
                &format!(
                    "__attribute__((used)) static unsigned char pad[65536]={{1}}; int part_{i}(void){{return {};}} \
                     __attribute__((weak)) int choose(void){{return {};}}",
                    i + 1,
                    100 + i
                ),
                &[],
            )
        })
        .collect();
    let originals: Vec<Vec<u8>> = members.iter().map(|m| std::fs::read(m).unwrap()).collect();
    let output = t.path("metadata-output.wasm");
    let missing = t.path("missing.o");
    let bad_archive = t.path("broken.a");
    std::fs::write(&bad_archive, b"!<arch>\ninvalid").unwrap();
    let bad_stub = t.path("broken.stub");
    std::fs::write(&bad_stub, b"#STUB\n\xff\n").unwrap();
    let bad_object = t.path("broken.o");
    std::fs::write(&bad_object, b"\0asm\x02\0\0\0").unwrap();
    for thin in [false, true] {
        let archives: Vec<PathBuf> = (0..8)
            .map(|i| {
                std::fs::write(&members[i], &originals[i]).unwrap();
                t.ar(if thin { "rcST" } else { "rcS" }, &format!("metadata-{}-{i}.a", u8::from(thin)), &members[i..=i])
            })
            .collect();
        let mut flags = argv(&[&"--no-entry", &"--export=result", &root]);
        flags.extend(archives.iter().map(OsString::from));
        let mut expected = None;
        for threads in ["--threads=1", "--threads=2", "--threads=8", "--threads=16"] {
            let mut args = flags.clone();
            args.extend(argv(&[&threads, &"-o", &output]));
            t.run_ok(BALD, &args);
            assert_eq!(execute_with(&output, "e.result()", "{}"), json!(42));
            let bytes = std::fs::read(&output).unwrap();
            assert_eq!(expected.get_or_insert_with(|| bytes.clone()), &bytes, "{threads}");
        }
        let mut args = argv(&[&"--no-entry", &"--export=result", &root]);
        args.extend(archives.iter().rev().map(OsString::from));
        args.extend(argv(&[&"--threads=8", &"-o", &output]));
        t.run_ok(BALD, &args);
        assert_eq!(execute_with(&output, "e.result()", "{}"), json!(49));
        for (index, version) in [(0, 3u8), (7, 4)] {
            let damaged_path = if thin { &members[index] } else { &archives[index] };
            let damaged = std::fs::read(damaged_path).unwrap();
            std::fs::write(
                damaged_path,
                replace_once(&damaged, b"\x07linking\x02", &[b"\x07linking", &[version][..]].concat()),
            )
            .unwrap();
        }
        let first_archive = name_of(&archives[0]);
        let mut first_error = None;
        for threads in ["--threads=1", "--threads=2", "--threads=8", "--threads=16"] {
            let mut args = flags.clone();
            args.extend(argv(&[&threads, &"-o", &output]));
            let error = fails_naming(&t, &args, &output, &first_archive);
            assert_eq!(first_error.get_or_insert_with(|| error.clone()), &error, "{threads}");
        }
        let tails: [Vec<OsString>; 5] = [
            argv(&[&missing]),
            argv(&[&bad_archive]),
            argv(&[&bad_stub]),
            argv(&[&bad_object]),
            argv(&[&"--whole-archive", &archives[7]]),
        ];
        for tail in &tails {
            for threads in ["--threads=1", "--threads=8"] {
                let mut args = argv(&[&"--no-entry", &"--export=result", &root, &archives[0]]);
                args.extend(tail.iter().cloned());
                args.extend(argv(&[&threads, &"-o", &output]));
                fails_naming(&t, &args, &output, &first_archive);
            }
        }
    }
}

fn trace_lines(t: &W, threads: &str, inputs: &[PathBuf], out: &Path, extra: &[&str]) -> String {
    let mut args = os(&["--no-entry", "--export=result"]);
    args.extend(os(extra));
    args.push(threads.into());
    args.extend(inputs.iter().map(OsString::from));
    args.extend(argv(&[&"-o", &out]));
    t.run_ok(BALD, &args).stdout
}

#[test]
fn eager_parse_batch_order_and_errors() {
    let Some(t) = W::new() else { return };
    let a = t.obj("batch_a", "__attribute__((used)) static const char pad[131072]={1}; int a(void){return 21;}", &[]);
    let b = t.obj(
        "batch_b",
        "__attribute__((used)) static const char pad[131072]={2}; extern int a(void); int result(void){return a()+21;}",
        &[],
    );
    let mut expected = None;
    for threads in THREADS {
        let out = t.link(&[&a, &b], &["--export=result", threads], BALD);
        assert_eq!(execute_with(&out, "e.result()", "{}"), json!(42));
        let bytes = std::fs::read(&out).unwrap();
        assert_eq!(expected.get_or_insert_with(|| bytes.clone()), &bytes);
        let trace = trace_lines(&t, threads, &[a.clone(), b.clone()], &out, &["--trace-symbol=a"]);
        let lines: Vec<&str> = trace.lines().collect();
        assert_eq!(lines, [format!("{}: definition of a", a.display()), format!("{}: reference to a", b.display())]);
    }
    // Fail late enough in parsing for the first input to race a later bad
    // input. A following open/kind error must not displace its diagnostic.
    let bad = t.path("batch_bad.o");
    std::fs::write(&bad, [std::fs::read(&a).unwrap(), b"\x00\x80".to_vec()].concat()).unwrap();
    let later = t.path("later_bad.o");
    std::fs::write(&later, [std::fs::read(&b).unwrap(), b"\x00\x80".to_vec()].concat()).unwrap();
    let stub = t.path("bad.stub");
    std::fs::write(&stub, b"#STUB\n\xff\n").unwrap();
    let archive = t.path("bad.a");
    std::fs::write(&archive, b"!<arch>\nbad header").unwrap();
    let native_archive = t.ar("rcS", "batch_native.a", std::slice::from_ref(&a));
    // Exercise both transitions: eager -> archive metadata and archive
    // metadata -> eager. Scheduling must preserve bytes and trace order.
    let empty = t.obj("batch_empty", "__attribute__((used)) static const char pad[131072]={3};", &[]);
    for inputs in [
        vec![b.clone(), native_archive.clone()],
        vec![native_archive.clone(), b.clone()],
        vec![empty.clone(), b.clone(), native_archive.clone()],
        vec![native_archive.clone(), empty.clone(), b.clone()],
    ] {
        let mut args = os(&["--no-entry", "--export=result", "--trace-symbol=a"]);
        args.extend(inputs.iter().map(OsString::from));
        args.extend(argv(&[&"-o", &t.path("batch-reference.wasm")]));
        let reference = t.run_ok(Linker::Lld, &args).stdout;
        let mut expected = None;
        for threads in THREADS {
            let out = t.link(&inputs, &["--export=result", threads], BALD);
            assert_eq!(execute_with(&out, "e.result()", "{}"), json!(42));
            let bytes = std::fs::read(&out).unwrap();
            assert_eq!(expected.get_or_insert_with(|| bytes.clone()), &bytes);
            assert_eq!(trace_lines(&t, threads, &inputs, &out, &["--trace-symbol=a"]), reference, "{inputs:?}");
        }
    }
    let malformed_metadata = t.path("batch_metadata_bad.a");
    let archive_bytes = std::fs::read(&native_archive).unwrap();
    std::fs::write(&malformed_metadata, replace_once(&archive_bytes, b"\x07linking\x02", b"\x07linking\x03")).unwrap();
    let missing = t.path("missing.o");
    // An earlier eager failure wins even when later archive metadata fails
    // concurrently, or a following input causes the batches to drain.
    for tail in [
        vec![&later],
        vec![&later, &missing],
        vec![&stub],
        vec![&archive],
        vec![&malformed_metadata],
        vec![&malformed_metadata, &missing],
        vec![&native_archive, &later],
        vec![&native_archive, &stub],
        vec![&native_archive, &archive],
        vec![&b, &malformed_metadata],
        vec![&b, &malformed_metadata, &missing],
    ] {
        for threads in THREADS {
            let out = t.path("preserved.wasm");
            let mut args = argv(&[&"--no-entry", &threads, &bad]);
            args.extend(tail.iter().map(OsString::from));
            args.extend(argv(&[&"-o", &out]));
            let error = fails_naming(&t, &args, &out, &bad.display().to_string());
            assert!(!error.contains(&tail[0].display().to_string()), "{tail:?}: {error}");
        }
    }
}

#[test]
fn parallel_lazy_archive_scan_order_and_errors() {
    let Some(t) = W::new() else { return };
    let padding = "__attribute__((used)) static const char pad[131072]={1}; ";
    let a = t.obj("scan_a", &format!("{padding}int a(void){{return 20;}}"), &[]);
    let b = t.obj("scan_b", &format!("{padding}int b(void){{return 22;}}"), &[]);
    let other = t.obj("scan_other", "int a(void){return 999;}", &[]);
    let main = t.obj("scan_main", "extern int a(void),b(void); int result(void){return a()+b();}", &[]);
    let rmeta = t.path("ignored.rmeta");
    std::fs::write(&rmeta, b"not a WebAssembly object").unwrap();
    for thin in [false, true] {
        let archive = t.ar(
            if thin { "rcsT" } else { "rcs" },
            if thin { "scan-thin.a" } else { "scan.a" },
            &[a.clone(), other.clone(), b.clone(), rmeta.clone()],
        );
        let mut expected = None;
        for threads in THREADS {
            let out = t.link(&[&main, &archive], &["--export=result", threads], BALD);
            assert_eq!(execute_with(&out, "e.result()", "{}"), json!(42));
            let bytes = std::fs::read(&out).unwrap();
            assert_eq!(expected.get_or_insert_with(|| bytes.clone()), &bytes);
        }
        // Both members are malformed, but the second fails immediately.
        // Keep the first archive member's diagnostic and the old output.
        let bad = t.path("scan_bad.o");
        let bad_bytes = [std::fs::read(&a).unwrap(), b"\x00\x01\x00".to_vec()].concat();
        std::fs::write(&bad, &bad_bytes).unwrap();
        let later = t.path("scan_later.o");
        let later_bytes = std::fs::read(&b).unwrap();
        std::fs::write(&later, &later_bytes).unwrap();
        let malformed = t.ar(
            if thin { "rcST" } else { "rcS" },
            if thin { "malformed-thin.a" } else { "malformed.a" },
            &[bad.clone(), later.clone()],
        );
        // Mutate after archiving: llvm-ar itself parses Wasm members.
        let bad_mutated = [&bad_bytes[..bad_bytes.len() - 3], b"\x00\x80\x80"].concat();
        let later_mutated = [&b"bad!"[..], &later_bytes[4..]].concat();
        if thin {
            std::fs::write(&bad, &bad_mutated).unwrap();
            std::fs::write(&later, &later_mutated).unwrap();
        } else {
            let data = std::fs::read(&malformed).unwrap();
            let data = replace_all(&replace_all(&data, &bad_bytes, &bad_mutated), &later_bytes, &later_mutated);
            std::fs::write(&malformed, data).unwrap();
        }
        for threads in THREADS {
            let out = t.path("scan-preserved.wasm");
            let error =
                fails_naming(&t, &argv(&[&"--no-entry", &threads, &malformed, &"-o", &out]), &out, "scan_bad.o");
            assert!(!error.contains("scan_later.o"), "{error}");
        }
    }
}

#[test]
fn archive_parse_frontier_preserves_new_dependency_order() {
    let Some(t) = W::new() else { return };
    let padding = "__attribute__((used)) static const char pad[131072]={1}; ";
    let main = t.obj("frontier_main", "extern int a(void),b(void); int result(void){return a()+b();}", &[]);
    let a = t.obj("frontier_a", &format!("{padding}extern int c(void); int a(void){{return c();}}"), &[]);
    let b =
        t.obj("frontier_b", &format!("{padding}extern int missing_b(void); int b(void){{return missing_b();}}"), &[]);
    let c = t.obj("frontier_c", "extern int missing_c(void); int c(void){return missing_c();}", &[]);
    let helpers = t.obj("frontier_helpers", "int missing_b(void){return 20;} int missing_c(void){return 22;}", &[]);
    let originals: Vec<(PathBuf, Vec<u8>)> = [&b, &c].map(|p| (p.clone(), std::fs::read(p).unwrap())).into();
    let corrupted: Vec<Vec<u8>> = originals
        .iter()
        .map(|(_, data)| {
            // Preserve section framing and the lazy symbol scan, but make
            // full object parsing reject the relocation's target section.
            assert_eq!(count(data, b"reloc.CODE"), 1);
            let offset = data.windows(10).position(|w| w == b"reloc.CODE").unwrap() + 10;
            assert!(data[offset] < 127);
            [&data[..offset], b"\x7f", &data[offset + 1..]].concat()
        })
        .collect();
    let out = t.path("frontier.wasm");
    let inputs = |archive: &Path| argv(&[&main, &helpers, &archive]);
    for thin in [false, true] {
        for (path, data) in &originals {
            std::fs::write(path, data).unwrap();
        }
        let archive = t.ar(
            if thin { "rcsT" } else { "rcs" },
            if thin { "frontier-thin.a" } else { "frontier.a" },
            &[c.clone(), a.clone(), b.clone()],
        );
        let mut expected = None;
        for threads in THREADS {
            let mut args = os(&["--no-entry", "--export=result", "--trace", threads]);
            args.extend(inputs(&archive));
            args.extend(argv(&[&"-o", &out]));
            let trace = t.run_ok(BALD, &args).stdout;
            assert_eq!(execute_with(&out, "e.result()", "{}"), json!(42));
            let lines: Vec<&str> = trace.lines().collect();
            assert_eq!(lines[..2], [main.display().to_string(), helpers.display().to_string()]);
            assert_eq!(lines.len(), 5, "{trace}");
            for (line, member) in lines[2..].iter().zip([&a, &c, &b]) {
                assert!(line.contains(&name_of(member)), "{trace}");
            }
            let bytes = std::fs::read(&out).unwrap();
            assert_eq!(expected.get_or_insert_with(|| bytes.clone()), &bytes);
        }
        if thin {
            for ((path, _), data) in originals.iter().zip(&corrupted) {
                std::fs::write(path, data).unwrap();
            }
        } else {
            let mut data = std::fs::read(&archive).unwrap();
            for ((_, original), corrupt) in originals.iter().zip(&corrupted) {
                assert_eq!(count(&data, original), 1);
                data = replace_all(&data, original, corrupt);
            }
            std::fs::write(&archive, data).unwrap();
        }
        for threads in THREADS {
            std::fs::write(&out, b"preserved").unwrap();
            let mut args = os(&["--no-entry", "--export=result", "--trace", threads]);
            args.extend(inputs(&archive));
            args.extend(argv(&[&"-o", &out]));
            let error = t.run(BALD, &args);
            assert!(!error.ok());
            assert!(error.stderr.contains(&name_of(&c)), "{}", error.stderr);
            assert!(error.stderr.contains("invalid relocation section index"), "{}", error.stderr);
            assert!(!error.stderr.contains(&name_of(&b)), "{}", error.stderr);
            let lines: Vec<&str> = error.stdout.lines().collect();
            assert_eq!(lines[..2], [main.display().to_string(), helpers.display().to_string()]);
            assert_eq!(lines.len(), 3, "{}", error.stdout);
            assert!(lines[2].contains(&name_of(&a)));
            assert_eq!(std::fs::read(&out).unwrap(), b"preserved");
        }
    }
}

/// Two large live bodies exercise both the existing input pool and the
/// direct CODE writer; calls and data addresses need real relocations.
#[test]
fn parallel_code_patching_matches_serial() {
    let Some(t) = W::new() else { return };
    let padding = "__asm__ volatile(\".rept 131072\\n nop\\n .endr\");";
    for wide in [false, true] {
        let target: &[&str] = if wide { &["--target=wasm64"] } else { &[] };
        let a = t.obj("code_a", &format!("int value=21; int a(void){{{padding}return value;}}"), target);
        let b = t.obj(
            "code_b",
            &format!("extern int a(void),value; int result(void){{{padding}return a()+value;}}"),
            target,
        );
        let node: &[&str] = if wide { crate::harness::memory64_node_flags() } else { &[] };
        for mode in [&[][..], &["--emit-relocs"], &["--compress-relocations", "--strip-debug"]] {
            let mut flags = vec!["--export=result"];
            if wide {
                flags.push("-mwasm64");
            }
            flags.extend(mode);
            let reference = t.link(&[&a, &b], &flags, Linker::Lld);
            assert_eq!(execute_flags(node, &reference, "e.result()", "{}"), json!(42));
            let mut expected = None;
            for threads in THREADS {
                let out = t.link(&[&a, &b], &[&flags[..], &[threads]].concat(), BALD);
                assert_eq!(execute_flags(node, &out, "e.result()", "{}"), json!(42));
                let bytes = std::fs::read(&out).unwrap();
                assert_eq!(expected.get_or_insert_with(|| bytes.clone()), &bytes, "{wide} {mode:?} {threads}");
            }
        }
    }
}
