//! Windows PE/COFF relocation and Rust runtime tests.

use bald_test_support_pe::pe::*;
#[cfg(windows)]
use std::time::Duration;
use std::{path::Path, process::Command};

/// The absolute VA a function pointer holds after an ADDR64 relocation must be
/// `ImageBase + <a code RVA>` — self-consistent and layout-independent, so it
/// validates the ADDR64 formula and the base value without assuming where the
/// linker chose to place .data. Cross-checked against lld-link: both must place
/// the same pointer into their own .text.
#[test]
fn addr64_function_pointer_resolves_into_text() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let run = |exe: &Path| {
        let image_base = 0x1_4000_0000u64;
        // .text RVA range.
        let text_rva =
            u64::from_str_radix(header_field(exe, "BaseOfCode").trim_start_matches("0x"), 16)
                .unwrap();
        let size_image = u64::from_str_radix(
            header_field(exe, "SizeOfImage").trim_start_matches("0x"),
            16,
        )
        .unwrap();
        // Locate .data (RVA + size) via readobj, then scan it for the one
        // 8-byte value that lands inside the image — the function pointer.
        let secs = Command::new("llvm-readobj")
            .args(["--sections"])
            .arg(exe)
            .output()
            .unwrap();
        let secs = String::from_utf8_lossy(&secs.stdout);
        let mut name = String::new();
        let (mut drva, mut dsz) = (0u64, 0u64);
        for l in secs.lines() {
            let tl = l.trim();
            if let Some(v) = tl.strip_prefix("Name:") {
                name = v.trim().split(' ').next().unwrap().to_string();
            } else if let Some(v) = tl.strip_prefix("VirtualAddress:") {
                if name == ".data" {
                    drva = u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap();
                }
            } else if let Some(v) = tl.strip_prefix("VirtualSize:")
                && name == ".data"
            {
                dsz = u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap();
            }
        }
        assert!(drva > 0, "no .data in {}", exe.display());
        let mut found = None;
        let mut off = 0;
        while off + 8 <= dsz {
            let bytes = read_at_rva(exe, drva + off, 8);
            let v = u64::from_le_bytes(bytes.try_into().unwrap());
            if v >= image_base && v < image_base + size_image {
                found = Some(v);
                break;
            }
            off += 8;
        }
        let ptr = found.expect("no image pointer found in .data");
        let rva = ptr - image_base;
        assert!(
            rva >= text_rva && rva < drva,
            "{}: fn pointer {ptr:#x} (rva {rva:#x}) does not point into .text",
            exe.display()
        );
    };

    let t = P::new();
    let o = t.cc(
        "r.c",
        r#"
int table[3] = {10, 20, 30};
static int pick(int i){ return table[i]; }
int (*pfn)(int) = pick;
int entry(void){ return pick(1) + pfn(2) + table[0]; }
"#,
    );
    let bald = t.link_bald("r_bald.exe", "entry", &[&o]);
    run(&bald);

    if Command::new("lld-link").arg("--version").output().is_ok() {
        let lld = t.path("r_lld.exe");
        let out = Command::new("lld-link")
            .arg("/entry:entry")
            .arg("/subsystem:console")
            .arg("/nodefaultlib")
            .arg(format!("/out:{}", lld.display()))
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "lld-link: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        run(&lld);
    }
}

/// A real Rust standard-library link is a much larger and less synthetic COFF
/// workload than the hand-built fixtures above: rlib archives, allocator and
/// formatting code, Windows threads/TLS, SEH unwind metadata, and system import
/// libraries all have to agree. The gnullvm target speaks the GNU-style linker
/// command line Bald accepts; MSVC rustc uses link.exe syntax and is skipped.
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
    // rustc's gnullvm target speaks to a compiler driver. Keep clang in that
    // role so it supplies its CRT/library sequence, but select Bald as the raw
    // GNU-style linker that consumes the actual COFF workload.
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
    let linked = Command::new("rustc")
        .arg(&source)
        .args(["-O", "-C", "debuginfo=1", "-C"])
        .arg(format!("linker={}", driver.display()))
        .args(["-C", "link-arg=-Wl,--no-fork", "-o"])
        .arg(&executable)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "rustc -> Bald failed:\n{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let mut command = pe_command(&executable).expect("native PE runner");
    let (run, timed_out) = output_with_timeout(&mut command, Duration::from_secs(15));
    assert!(!timed_out, "Rust executable timed out");
    assert_eq!(
        run.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout), "rust-win 42 true\n");
}
