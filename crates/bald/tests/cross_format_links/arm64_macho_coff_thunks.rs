//! Round-13 audit: arm64 branch range extension (thunks) in the Mach-O and
//! COFF personalities.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn nm(image: &Path) -> String {
    let output = Command::new("llvm-nm").arg("-n").arg(image).output().unwrap();
    assert!(output.status.success(), "llvm-nm: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Addresses of the `name` entries in `llvm-nm` output.
fn addresses_of(listing: &str, name: &str) -> Vec<u64> {
    listing
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.next()?;
            let _kind = fields.next()?;
            (fields.next()? == name).then(|| u64::from_str_radix(address, 16).ok()).flatten()
        })
        .collect()
}

/// The targets of the `bl`/`b` instructions `llvm-objdump -d` shows in
/// `section` of `image`.
fn branch_targets(image: &Path, section: &str) -> Vec<u64> {
    let output = Command::new("llvm-objdump")
        .args(["-d", "--no-show-raw-insn", &format!("--section={section}")])
        .arg(image)
        .output()
        .unwrap();
    assert!(output.status.success(), "llvm-objdump: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            fields.next()?;
            let mnemonic = fields.next()?;
            if mnemonic != "bl" && mnemonic != "b" {
                return None;
            }
            u64::from_str_radix(fields.next()?.trim_start_matches("0x"), 16).ok()
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// lld-link gives every ARM64 range-extension thunk it creates a
/// `range_extension_thunk` symbol (a `DefinedSynthetic`), so with
/// `/debug:symtab` (the MinGW driver's default) the image's COFF symbol
/// table has an external `range_extension_thunk` entry at each thunk, and
/// `/map` lists them as `<linker-defined>`. Bald creates the same thunks
/// (an `adrp`/`add`/`br x16` island after the calling section) but names
/// none of them: its symbol table and map have no entry for the thunk, so
/// `nm`, gdb/lldb with DWARF and profilers attribute the thunk's addresses
/// to whatever function precedes the island, and a stack sample or
/// breakpoint inside a thunk is reported as an offset into an unrelated
/// function. (The Mach-O personality documents its unnamed thunks as a
/// deviation from ld64; nothing documents it for PE.)
///
/// Exposed by large ARM64 Windows images (Chromium-sized `.text`, where
/// every far call goes through a thunk). The reproducer reaches the same
/// state with a small file: a 132 MiB zero-initialised buffer puts the
/// `PAGE` code section (a driver-style `code_seg`) out of `bl` range of
/// `.text`, so each side's call needs one thunk.
#[test]
fn arm64_range_extension_thunks_get_coff_symbols() {
    if !have("clang") || !have("llvm-nm") || !have("llvm-objdump") {
        eprintln!("skipping: clang/llvm-nm/llvm-objdump not available");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("big.c");
    std::fs::write(
        &source,
        r#"
char big_buffer[0x8400000];
__declspec(noinline) int helper(int x) { return x + big_buffer[x]; }
__declspec(code_seg("PAGE")) __declspec(noinline) int paged(int x) { return helper(x) * 3; }
int mainCRTStartup(void) { return paged(1); }
"#,
    )
    .unwrap();
    let object = dir.path().join("big.obj");
    let compiled = Command::new("clang")
        .args(["--target=aarch64-pc-windows-msvc", "-O2", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    if !compiled.status.success() {
        eprintln!("skipping: clang cannot target aarch64-pc-windows-msvc");
        return;
    }
    let flags = ["/machine:arm64", "/subsystem:console", "/nodefaultlib", "/entry:mainCRTStartup", "/debug:symtab"];

    let reference = dir.path().join("ref.exe");
    let output = Command::new(reference_lld_path(Flavor::LldLink))
        .args(flags)
        .arg(format!("/out:{}", reference.display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "lld-link: {}", String::from_utf8_lossy(&output.stderr));
    let reference_thunks = addresses_of(&nm(&reference), "range_extension_thunk");
    assert_eq!(reference_thunks.len(), 2, "lld-link should need one thunk each way:\n{}", nm(&reference));

    let link = dir.path().join("lld-link");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    let image = dir.path().join("bald.exe");
    let map = dir.path().join("bald.map");
    let output = Command::new(&link)
        .env("BALD_CACHE", "0")
        .args(flags)
        .arg(format!("/out:{}", image.display()))
        .arg(format!("/map:{}", map.display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "bald: {}", String::from_utf8_lossy(&output.stderr));
    let listing = nm(&image);
    let helper = addresses_of(&listing, "helper");
    let paged = addresses_of(&listing, "paged");
    assert_eq!((helper.len(), paged.len()), (1, 1), "{listing}");
    // Bald does route both far calls through thunks.
    let far_call = branch_targets(&image, "PAGE");
    assert!(
        far_call.iter().all(|&target| target != helper[0]) && !far_call.is_empty(),
        "paged's call to helper must go through a thunk: {far_call:x?}"
    );

    let thunks = addresses_of(&listing, "range_extension_thunk");
    assert_eq!(
        thunks.len(),
        reference_thunks.len(),
        "bald's COFF symbol table names none of its range-extension thunks, \
         as lld-link's does:\n--- lld-link ---\n{}--- bald ---\n{listing}",
        nm(&reference)
    );
    let map = std::fs::read_to_string(map).unwrap();
    let mapped: Vec<_> = map.lines().filter(|line| line.contains("range_extension_thunk")).collect();
    assert_eq!(mapped.len(), thunks.len(), "each thunk must also appear in the map: {map}");
    assert!(mapped.iter().all(|line| line.contains("<linker-defined>")), "{map}");
    for target in far_call {
        assert!(thunks.contains(&target), "paged's far call lands at {target:#x}, which has no thunk symbol");
    }
}
