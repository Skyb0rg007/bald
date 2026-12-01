//! Large data, code and name sections staged across worker counts: the
//! bytes stay identical, and a failed link leaves the output and directory
//! untouched.
#![cfg(target_os = "linux")]

use crate::harness::{W, execute, p, run_ok, trace_events, wide_flag, wide_target, widths};
use bald_test_support_wasm_objects::{Linker, validates};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

const BALD: Linker = Linker::Bald;

fn entries(dir: &Path) -> BTreeSet<std::path::PathBuf> {
    std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path()).collect()
}

fn check_data_staging_size(size: usize) {
    let Some(t) = W::new() else { return };
    let source = format!(
        "volatile unsigned char payload[{size}]={{42}}; int result(void){{__asm__(\"{}\"); \
         return payload[0]+payload[{}];}}",
        "nop\\n".repeat(16),
        size - 1
    );
    for wide in widths() {
        let obj = t.obj("staged-data", &source, wide_target(wide));
        let flags = [&["--no-entry", "--export=result"], wide_flag(wide), &[p(&obj)]].concat();
        let output = t.path("staged-data.wasm");
        let map = format!("--Map={}", p(&t.path("staged.map")));
        for strip in [&[][..], &["--strip-all"]] {
            // Map output requires the contiguous buffer path, and must produce
            // exactly the same module as direct temporary writes.
            t.run_ok(BALD, &[&flags[..], strip, &[&map, "-o", p(&output)]].concat());
            let expected = std::fs::read(&output).unwrap();
            for threads in [1, 2, 8] {
                let threads = format!("--threads={threads}");
                t.run_ok(BALD, &[&flags[..], strip, &[&threads, "-o", p(&output)]].concat());
                assert!(std::fs::read(&output).unwrap() == expected, "{size} {wide} {strip:?} {threads}");
                assert_eq!(execute(&output, "e.result()"), 42);
            }
        }
        let before = entries(t.dir());
        for threads in [1, 8] {
            std::fs::write(&output, b"previous output").unwrap();
            let threads = format!("--threads={threads}");
            let args = [&threads, "-z", "unknown-staging-test", "--fatal-warnings", "-o", p(&output)];
            let result = t.run(BALD, &[&flags[..], &args].concat());
            assert!(result.failed(), "{}", result.stderr);
            assert!(result.stderr.contains("error: unknown -z value: unknown-staging-test"), "{}", result.stderr);
            assert!(!result.stderr.contains("warning:"), "{}", result.stderr);
            assert_eq!(std::fs::read(&output).unwrap(), b"previous output");
            assert_eq!(entries(t.dir()), before);
        }
    }
}

#[test]
fn large_data_staging_preserves_bytes_and_failed_output() {
    check_data_staging_size(4 * 1024 * 1024 + 17);
}

#[test]
fn medium_data_staging_boundaries_preserve_bytes_and_failed_output() {
    for size in [1024 * 1024 - 1, 1024 * 1024, 1024 * 1024 + 17] {
        check_data_staging_size(size);
    }
}

fn check_code_name_staging(names: &[String], stem: &str, nops: usize, name_flags: &[&str], trace_threads: u32) {
    let Some(t) = W::new() else { return };
    let assembly: String = std::iter::once(".text\n".to_owned())
        .chain(names.iter().map(|name| {
            format!(
                ".globl {name}\n.type {name},@function\n{name}:\n.functype {name} () -> (i32)\n\
                 .rept {nops}\nnop\n.endr\ni32.const 42\nend_function\n"
            )
        }))
        .collect();
    let source = t.path(&format!("{stem}.s"));
    std::fs::write(&source, assembly).unwrap();
    for wide in widths() {
        let obj = t.path(&format!("{stem}.o"));
        let target = format!("--target={}-unknown-unknown", if wide { "wasm64" } else { "wasm32" });
        run_ok(Command::new("clang").arg(target).arg("-c").arg(&source).arg("-o").arg(&obj));
        let original = std::fs::read(&obj).unwrap();
        let archive = t.archive(&format!("{stem}.a"), &[&obj]);
        let flags = [
            &["--no-entry", "--export-all"],
            name_flags,
            &["--build-id=sha1"],
            wide_flag(wide),
            &["--whole-archive", p(&archive)],
        ]
        .concat();
        let output = t.path(&format!("{stem}.wasm"));
        let trace = t.path(&format!("{stem}-trace.json"));
        let mut expected = None;
        for threads in [1, 2, 4, 8] {
            let args = [format!("--threads={threads}"), format!("--time-trace={}", p(&trace))];
            t.run_ok(BALD, &[&flags[..], &[&args[0], &args[1], "-o", p(&output)]].concat());
            assert_eq!(execute(&output, &format!("e[{:?}]()", names[0])), 42);
            let bytes = std::fs::read(&output).unwrap();
            assert!(*expected.get_or_insert_with(|| bytes.clone()) == bytes, "{wide} {threads}");
            if threads >= trace_threads {
                assert!(trace_events(&trace, "wasm-names") > 0, "{wide} {threads}");
            }
        }
        // Drop from an empty stack: linking preserves the body, so the
        // output fails validation.
        let pattern = [vec![1u8; nops], vec![0x41, 0x2a, 0x0b]].concat();
        let position = original.windows(pattern.len()).position(|w| w == pattern).unwrap();
        let mut damaged = original.clone();
        damaged[position] = 0x1a;
        std::fs::write(&obj, damaged).unwrap();
        t.archive(&format!("{stem}.a"), &[&obj]);
        for threads in [1, 2, 4, 8] {
            std::fs::write(&output, b"previous output").unwrap();
            t.run_ok(BALD, &[&flags[..], &[&format!("--threads={threads}"), "-o", p(&output)]].concat());
            assert!(!validates(&output), "{wide} {threads}");
        }
    }
}

/// Linking preserves bodies; the runtime checks their operand stacks.
#[test]
fn large_names_preserve_function_bodies() {
    let symbols: Vec<String> = (0..512)
        .map(|i| {
            let identifier = format!("pipeline_{}{i}", "x".repeat(180));
            format!("_Z{}{identifier}v", identifier.len())
        })
        .collect();
    check_code_name_staging(&symbols, "pipeline", 300, &[], 2);
}

/// Name collection must preserve large bodies across worker counts.
#[test]
fn large_code_and_plain_names_preserve_function_bodies() {
    let names: Vec<String> = (0..64).map(|i| format!("plain_pipeline_{i}")).collect();
    check_code_name_staging(&names, "plain-pipeline", 5000, &["--no-demangle"], 3);
}
