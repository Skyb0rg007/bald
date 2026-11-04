#![cfg(target_os = "linux")]
//! Round-10 audit of relocatable output (`-r`) and `--emit-relocs`: a `-r`
//! link must give the same final program as linking the original objects.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn run_ok(command: &mut Command, what: &str) -> String {
    let out = command.env("BALD_CACHE", "0").output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// bald with the GNU personality (`ld`).
fn gnu_ld(dir: &Path) -> PathBuf {
    let link = dir.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// The 64-bit little-endian words of `section` in `image`.
fn section_words(image: &Path, section: &str) -> Vec<u64> {
    let headers = run_ok(Command::new("readelf").arg("-SW").arg(image), "readelf -S");
    let Some(line) = headers.lines().find(|line| line.split_whitespace().any(|field| field == section)) else {
        return Vec::new();
    };
    let fields: Vec<&str> = line.split(']').nth(1).unwrap().split_whitespace().collect();
    let offset = usize::from_str_radix(fields[3], 16).unwrap();
    let size = usize::from_str_radix(fields[4], 16).unwrap();
    let bytes = std::fs::read(image).unwrap();
    bytes[offset..offset + size].chunks(8).map(|word| u64::from_le_bytes(word.try_into().unwrap())).collect()
}

fn symbol_address(image: &Path, name: &str) -> u64 {
    let symbols = run_ok(Command::new("nm").arg(image), "nm");
    let line = symbols
        .lines()
        .find(|line| line.ends_with(&format!(" {name}")))
        .unwrap_or_else(|| panic!("{name} missing:\n{symbols}"));
    u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
}

/// Severity: wrong-output. Input: compiler-generated + real-script:linux
/// `scripts/module.lds`.
///
/// Linux's `scripts/module.lds` (the script every `.ko` is partially linked
/// with: `ld -r -T scripts/module.lds`) gathers
/// `__patchable_function_entries : { *(__patchable_function_entries) }`.
/// With `-fpatchable-function-entry`, GCC emits one such `SHF_LINK_ORDER`
/// section per function, and the one of an inline/template function is a
/// member of that function's COMDAT group. GNU ld 2.44's `-r` keeps group
/// members out of script statements: the ordinary functions' records go to
/// a plain `__patchable_function_entries` (`sh_link` `.text`), and each
/// COMDAT copy keeps its own record inside its group. bald merges the group
/// member's record together with the ordinary functions' records into one
/// section that it lists as a member of the COMDAT group (`WALG`). When a
/// later final link selects another object's copy of that inline function,
/// it discards the whole group, and with it the patch records of the
/// ordinary, non-COMDAT functions `fa` and `fb`. Here linking the partial
/// object after an object holding the winning copy keeps 4 of 6 records
/// (GNU ld 2.44's partial object: all 6), so ftrace-style patchers and
/// tracing tools that walk the table cannot patch `fa`/`fb`. Found while
/// partially linking C++ objects with the kernel module script. Likely
/// `crates/bald-output-rel-plan` / `bald-layout-script-relocatable`
/// (link-order sections of group members placed by a script statement).
#[test]
fn gnu_partial_script_keeps_group_patch_records_apart_from_ordinary_ones() {
    if !have("g++") || !have("readelf") || !have("nm") {
        eprintln!("skipping: needs g++, readelf and nm");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let shared = "inline int inl(int x) { return x * 3; }\ntemplate <class T> T tw(T x) { return x + 1; }\n";
    let sources = [
        ("p1.cc", format!("{shared}int fa(int x) {{ return inl(x) + tw(x); }}\n")),
        ("p2.cc", format!("{shared}int fb(int x) {{ return inl(x) + tw(x); }}\n")),
        (
            "p3.cc",
            "inline int inl(int x) { return x * 3; }\nint fc(int x) { return inl(x); }\n\
             int fa(int); int fb(int);\nint main() { return fa(1) + fb(2) + fc(3); }\n"
                .to_owned(),
        ),
    ];
    let mut objects = Vec::new();
    for (name, text) in &sources {
        let source = write(dir, name, text);
        let object = source.with_extension("o");
        run_ok(
            Command::new("g++")
                .args(["-O1", "-fno-inline", "-fpatchable-function-entry=2", "-c", "-o"])
                .arg(&object)
                .arg(&source),
            "g++",
        );
        objects.push(object);
    }
    let script = write(
        dir,
        "module.lds",
        "SECTIONS {\n\
         \t/DISCARD/ : { *(.discard) *(.discard.*) }\n\
         \t__patchable_function_entries : { *(__patchable_function_entries) }\n\
         \t.text : { *(.text .text.[0-9a-zA-Z_]*) }\n\
         }\n",
    );
    let ld = gnu_ld(dir);
    let partial = dir.join("part.o");
    run_ok(
        Command::new(&ld).arg("-r").arg("-T").arg(&script).arg(&objects[0]).arg(&objects[1]).arg("-o").arg(&partial),
        "bald -r",
    );
    // p3.o comes first, so its copy of the inline function wins the COMDAT.
    let image = dir.join("prog");
    run_ok(Command::new(&ld).args(["-e", "main", "-o"]).arg(&image).arg(&objects[2]).arg(&partial), "bald link");

    let records = section_words(&image, "__patchable_function_entries");
    for function in ["_Z2fai", "_Z2fbi", "_Z2fci", "main"] {
        let address = symbol_address(&image, function);
        assert!(
            // The record follows an `endbr64` when CET is on by default.
            records.iter().any(|&record| (address..=address + 4).contains(&record)),
            "{function} at {address:#x} lost its __patchable_function_entries record \
             (GNU ld 2.44's -r output keeps it); records: {records:x?}"
        );
    }
}
