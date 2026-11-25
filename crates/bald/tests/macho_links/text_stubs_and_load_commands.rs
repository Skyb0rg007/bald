#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::{c_str, le32, load_commands};
use bald_test_support_macho::macho::{Md, have_tools};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";

/// Writes a TAPI v4 stub for `install` exporting `symbols` at `path`.
fn stub(path: &Path, install: &str, symbols: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        path,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '{install}'\n\
             exports:\n  - targets: {TARGETS}\n    symbols: [ {symbols} ]\n...\n"
        ),
    )
    .unwrap();
}

/// An SDK-like root: libSystem, two frameworks and a plain library.
fn sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    stub(&root.join("usr/lib/libSystem.tbd"), "/usr/lib/libSystem.B.dylib", "dyld_stub_binder, _puts");
    stub(&root.join("usr/lib/libzlog.tbd"), "/usr/lib/libzlog.dylib", "_zlog_write");
    let frameworks = root.join("System/Library/Frameworks");
    stub(
        &frameworks.join("CoreKit.framework/CoreKit.tbd"),
        "/System/Library/Frameworks/CoreKit.framework/Versions/A/CoreKit",
        "_core_init",
    );
    stub(
        &frameworks.join("Haptics.framework/Haptics.tbd"),
        "/System/Library/Frameworks/Haptics.framework/Versions/A/Haptics",
        "_haptics_play",
    );
    root
}

fn ld64(linker: &Path, root: &Path, out: &Path, args: &[&str]) -> Output {
    Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(["-arch", "arm64", "-platform_version", "macos", "11.0", "13.0", "-syslibroot"])
        .arg(root)
        .arg("-lSystem")
        .arg("-o")
        .arg(out)
        .args(args)
        .output()
        .unwrap()
}

/// The image's dependency load commands, as `KIND install-name`.
fn dependencies(image: &Path) -> Vec<String> {
    let data = std::fs::read(image).unwrap();
    load_commands(&data)
        .into_iter()
        .filter_map(|command| {
            let kind = match command.cmd {
                0xc => "LOAD",
                0x8000_0018 => "WEAK",
                0x8000_001f => "REEXPORT",
                0x8000_0023 => "UPWARD",
                _ => return None,
            };
            let name = c_str(&data, command.offset + le32(&data, command.offset + 8) as usize);
            Some(format!("{kind} {name}"))
        })
        .collect()
}

/// A client of the dylib then cannot see libzlog's exports through it, and the weak framework
/// is a hard dependency that stops the program from launching where CoreKit is absent.
#[test]
fn ld64_repeated_framework_keeps_later_library_options_on_their_own_libraries() {
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if !have_tools() || !reference.is_file() {
        eprintln!("skipping: clang, llvm tools or ld64.lld 23 missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let main = t.cc(
        "main.c",
        "int core_init(void); int haptics_play(void); int zlog_write(void);\n\
         int entry(void) { return core_init() + haptics_play() + zlog_write(); }\n",
    );
    let main = main.to_str().unwrap();
    let cases: [&[&str]; 3] = [
        &["-dylib", main, "-framework", "CoreKit", "-framework", "CoreKit", "-reexport-lzlog", "-framework", "Haptics"],
        &["-dylib", main, "-framework", "CoreKit", "-framework", "CoreKit", "-lzlog", "-reexport_framework", "Haptics"],
        &["-dylib", main, "-framework", "CoreKit", "-weak_framework", "CoreKit", "-lzlog", "-framework", "Haptics"],
    ];
    let bald = bald_executable();
    let mut wrong = Vec::new();
    for (index, args) in cases.iter().enumerate() {
        let lld_out = t.path(&format!("lld{index}.dylib"));
        let lld = ld64(&reference, &root, &lld_out, args);
        assert!(lld.status.success(), "ld64.lld 23: {}", String::from_utf8_lossy(&lld.stderr));
        let bald_out = t.path(&format!("bald{index}.dylib"));
        let ours = ld64(&bald, &root, &bald_out, args);
        assert!(ours.status.success(), "bald: {}", String::from_utf8_lossy(&ours.stderr));
        let (expected, got) = (dependencies(&lld_out), dependencies(&bald_out));
        let mut expected_sorted = expected.clone();
        expected_sorted.sort();
        let mut got_sorted = got.clone();
        got_sorted.sort();
        if expected_sorted != got_sorted {
            wrong.push(format!("{:?}\n  ld64.lld 23: {expected:?}\n  bald:        {got:?}", &args[2..]));
        }
    }
    assert!(wrong.is_empty(), "dependency load commands differ:\n{}", wrong.join("\n"));
}

/// A public library a linked dylib re-exports gets its own load command, and
/// ld64.lld 23 binds its symbols as weak imports whenever the re-exporter is
/// weak-linked: `-lui -weak-lui`, `-weak-lui -lui` and `-weak-lui` all give
/// `BIND_SYMBOL_FLAGS_WEAK_IMPORT` (and `N_WEAK_REF`) for `_render` from
/// `/usr/lib/librender.dylib`.
#[test]
fn ld64_later_weak_occurrence_weak_imports_symbols_of_a_reexported_public_library() {
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if !have_tools() || !reference.is_file() {
        eprintln!("skipping: clang, llvm tools or ld64.lld 23 missing");
        return;
    }
    let t = Md::new();
    let root = t.path("sdk");
    stub(&root.join("usr/lib/libSystem.tbd"), "/usr/lib/libSystem.B.dylib", "dyld_stub_binder");
    stub(&root.join("usr/lib/librender.tbd"), "/usr/lib/librender.dylib", "_render");
    std::fs::write(
        root.join("usr/lib/libui.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libui.dylib'\n\
             reexported-libraries:\n  - targets: {TARGETS}\n    libraries: [ '/usr/lib/librender.dylib' ]\n\
             exports:\n  - targets: {TARGETS}\n    symbols: [ _ui_open ]\n...\n"
        ),
    )
    .unwrap();
    let main = t.cc(
        "main.c",
        "int ui_open(void); int render(void);\n\
         int main(void) { return ui_open() + render(); }\n",
    );
    let main = main.to_str().unwrap();
    let bald = bald_executable();
    let mut wrong = Vec::new();
    for (index, libraries) in [["-lui", "-weak-lui"], ["-weak-lui", "-lui"]].iter().enumerate() {
        let args = [main, libraries[0], libraries[1], "-no_fixup_chains"];
        let lld_out = t.path(&format!("lld{index}"));
        let lld = ld64(&reference, &root, &lld_out, &args);
        assert!(lld.status.success(), "ld64.lld 23: {}", String::from_utf8_lossy(&lld.stderr));
        let bald_out = t.path(&format!("bald{index}"));
        let ours = ld64(&bald, &root, &bald_out, &args);
        assert!(ours.status.success(), "bald: {}", String::from_utf8_lossy(&ours.stderr));
        let lld_weak = weak_reference(&lld_out, "_render");
        assert!(lld_weak, "{libraries:?}: ld64.lld 23 no longer weak-imports _render");
        if !weak_reference(&bald_out, "_render") {
            wrong.push(format!("{libraries:?}: bald imports _render from librender as a strong reference"));
        }
    }
    assert!(wrong.is_empty(), "ld64.lld 23 weak-imports _render in each link:\n{}", wrong.join("\n"));
}

/// Whether the image's undefined symbol `name` carries `N_WEAK_REF`.
fn weak_reference(image: &Path, name: &str) -> bool {
    let data = std::fs::read(image).unwrap();
    let Some(symtab) = load_commands(&data).into_iter().find(|command| command.cmd == 0x2) else {
        return false;
    };
    let symoff = le32(&data, symtab.offset + 8) as usize;
    let nsyms = le32(&data, symtab.offset + 12) as usize;
    let stroff = le32(&data, symtab.offset + 16) as usize;
    (0..nsyms).any(|index| {
        let entry = symoff + index * 16;
        let desc = u16::from_le_bytes([data[entry + 6], data[entry + 7]]);
        data[entry + 4] & 0x0e == 0 && desc & 0x40 != 0 && c_str(&data, stroff + le32(&data, entry) as usize) == name
    })
}
