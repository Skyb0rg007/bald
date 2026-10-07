//! Windows PE/COFF relocation and Rust runtime tests.

use bald_test_support_pe::pe::{P, first_pointer_in, has, header_field, hex, tools};
use std::path::Path;
#[cfg(windows)]
use {
    bald_test_support_pe::pe::{output_with_timeout, pe_command, run, stderr},
    std::{process::Command, time::Duration},
};

/// An ADDR64-relocated function pointer in .data must hold `ImageBase + <a
/// .text RVA>`, for both bald and (when available) lld-link.
#[test]
fn addr64_function_pointer_resolves_into_text() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let check = |exe: &Path| {
        let image_base = 0x1_4000_0000u64;
        let text_rva = hex(&header_field(exe, "BaseOfCode"));
        let size_image = hex(&header_field(exe, "SizeOfImage"));
        let (data_rva, ptr) = first_pointer_in(exe, b".data", image_base..image_base + size_image);
        let rva = ptr - image_base;
        assert!(
            rva >= text_rva && rva < data_rva,
            "{}: fn pointer {ptr:#x} (rva {rva:#x}) does not point into .text",
            exe.display()
        );
    };

    let t = P::new();
    let o = t.cc(
        "r.c",
        r"
int table[3] = {10, 20, 30};
static int pick(int i){ return table[i]; }
int (*pfn)(int) = pick;
int entry(void){ return pick(1) + pfn(2) + table[0]; }
",
    );
    check(&t.link_bald("r_bald.exe", "entry", &[&o]));
    if has("lld-link") {
        check(&t.link_lld("r_lld.exe", "entry", &[&o]));
    }
}

/// A real Rust std program (rlibs, TLS, threads, SEH unwinding, system import
/// libraries). Only the gnullvm host is used: MSVC rustc speaks link.exe syntax.
#[test]
#[cfg(windows)]
fn rust_gnullvm_standard_library_program_links_and_runs() {
    let version = Command::new("rustc")
        .args(["--version", "--verbose"])
        .output()
        .expect("run rustc --version");
    let version = String::from_utf8_lossy(&version.stdout);
    if !version.contains("host: x86_64-pc-windows-gnullvm") {
        eprintln!("skipping: rustc host is not x86_64-pc-windows-gnullvm");
        return;
    }

    if !Command::new("clang")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        eprintln!("skipping: clang is unavailable");
        return;
    }

    let t = P::new();
    // clang stays the driver (it supplies the CRT and libraries); bald is its linker.
    let driver = t.path("bald-clang.cmd");
    let bald = env!("CARGO_BIN_EXE_bald").replace('%', "%%");
    std::fs::write(
        &driver,
        format!("@echo off\r\nclang --target=x86_64-w64-windows-gnu --ld-path=\"{bald}\" %*\r\n"),
    )
    .unwrap();
    let source = t.path("rust_windows.rs");
    std::fs::write(
        &source,
        r#"
use std::cell::Cell;
use std::collections::BTreeMap;

thread_local! { static TLS: Cell<u32> = const { Cell::new(7) }; }

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let caught = std::panic::catch_unwind(|| panic!("expected")).is_err();
    let mut values = BTreeMap::new();
    for value in 1..=6 { values.insert(value, value * value); }
    let worker = std::thread::spawn(|| TLS.with(|slot| {
        slot.set(35);
        slot.get()
    }));
    let total = values[&1] + values[&2] + values[&6] + worker.join().unwrap() - 34;
    println!("rust-win {total} {caught}");
    if total != 42 || !caught { std::process::exit(1); }
}
"#,
    )
    .unwrap();
    let executable = t.path("rust_windows.exe");
    run(Command::new("rustc")
        .arg(&source)
        .args(["-O", "-C", "debuginfo=1", "-C"])
        .arg(format!("linker={}", driver.display()))
        .args(["-C", "link-arg=-Wl,--no-fork", "-o"])
        .arg(&executable));
    let mut command = pe_command(&executable).expect("native PE runner");
    let (output, timed_out) = output_with_timeout(&mut command, Duration::from_secs(15));
    assert!(!timed_out, "Rust executable timed out");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "rust-win 42 true\n"
    );
}
