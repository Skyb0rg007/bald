#![cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::dylib_commands;
use bald_test_support_macho::macho::{Md, assert_success, have_tools, objdump};

const LIBSYSTEM: &str = concat!(
    "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n",
    "install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1311\nexports:\n",
    "  - targets: [ arm64-macos ]\n    symbols: [ dyld_stub_binder, __tlv_bootstrap ]\n...\n",
);

/// A v4 stub document (no `...` terminator): `install`, the re-exported
/// install names and the exported symbols.
fn document(install: &str, reexports: &[&str], symbols: &[&str]) -> String {
    let mut text = format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '{install}'\n");
    if !reexports.is_empty() {
        let list = reexports.iter().map(|name| format!("'{name}'")).collect::<Vec<_>>().join(", ");
        text += &format!("reexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ {list} ]\n");
    }
    let list = symbols.iter().map(|name| format!("'{name}'")).collect::<Vec<_>>().join(", ");
    text + &format!("exports:\n  - targets: [ arm64-macos ]\n    symbols: [ {list} ]\n")
}

/// Write `text` at `relative` under the test directory.
fn write(t: &Md, relative: &str, text: &str) -> PathBuf {
    let path = t.path(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
    path
}

/// A stand-in SDK with only libSystem.
fn sdk(t: &Md) -> PathBuf {
    write(t, "sdk/usr/lib/libSystem.tbd", LIBSYSTEM);
    t.path("sdk")
}

/// An object whose `_main` calls each of `calls`.
fn caller(t: &Md, name: &str, calls: &[&str]) -> PathBuf {
    let body: String = calls.iter().map(|symbol| format!("  bl {symbol}\n")).collect();
    t.compile(
        &["clang", "-target", "arm64-apple-macos11"],
        &format!("{name}.s"),
        &format!(".globl _main\n.p2align 2\n_main:\n{body}  ret\n"),
        &[],
    )
}

fn link(program: &Path, root: &Path, out: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .env("BALD_CACHE", "0")
        .args(["-arch", "arm64", "-platform_version", "macos", "11.0", "13.0", "-no_fixup_chains", "-syslibroot"])
        .arg(root)
        .arg("-o")
        .arg(out)
        .args(args)
        .arg("-lSystem")
        .output()
        .unwrap()
}

fn link_both(t: &Md, root: &Path, args: &[&str]) -> ((PathBuf, Output), (PathBuf, Output)) {
    let reference = t.path("ref.out");
    let reference_output = link(&reference_lld_path(Flavor::Ld64Lld), root, &reference, args);
    let ours = t.path("bald.out");
    let our_output = link(&bald_executable(), root, &ours, args);
    ((reference, reference_output), (ours, our_output))
}

/// The install names of the image's LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB commands.
fn loaded(image: &Path) -> Vec<String> {
    let data = std::fs::read(image).unwrap();
    let mut names: Vec<String> =
        dylib_commands(&data).into_iter().filter(|c| c.cmd != 0xd).map(|command| command.name).collect();
    names.sort();
    names
}

/// `(dylib, symbol)` of each classic bind and lazy bind of the image.
fn binds(image: &Path) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = objdump(&["--macho", "--bind", "--lazy-bind"], image)
        .lines()
        .filter(|line| line.starts_with("__"))
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().filter(|word| *word != "(weak_import)").collect();
            (words[words.len() - 2].to_owned(), words[words.len() - 1].to_owned())
        })
        .filter(|(_, symbol)| symbol != "dyld_stub_binder")
        .collect();
    rows.sort();
    rows
}

fn pairs(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = rows.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
    rows.sort();
    rows
}

/// ld64.lld 23 treats every library a stub inlines the same way, whichever stub
/// it is in: `findDylib` builds a `DylibFile` for a re-exported install name
/// from the documents of the top-level stub being read, and one at a public
/// location (`/usr/lib/<name>`) is linked implicitly with its own
/// LC_LOAD_DYLIB. Here `libA.tbd` (explicit) re-exports `/opt/libB.dylib`,
/// found as `<sdk>/opt/libB.tbd`, which re-exports `/usr/lib/libC.dylib` from
/// one of its own inlined documents.
#[test]
fn reexported_stub_public_inlined_library_is_linked_implicitly() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let a = write(&t, "libA.tbd", &(document("/opt/libA.dylib", &["/opt/libB.dylib"], &["_a"]) + "...\n"));
    write(
        &t,
        "sdk/opt/libB.tbd",
        &(document("/opt/libB.dylib", &["/usr/lib/libC.dylib"], &["_b"])
            + &document("/usr/lib/libC.dylib", &[], &["_c"])
            + "...\n"),
    );
    let main = caller(&t, "main", &["_a", "_b", "_c"]);
    let args = [main.to_str().unwrap(), a.to_str().unwrap()];
    let ((reference, reference_output), (ours, our_output)) = link_both(&t, &root, &args);
    assert_success(&reference_output, "ld64.lld");
    let expected = pairs(&[("libA", "_a"), ("libA", "_b"), ("libC", "_c")]);
    assert_eq!(binds(&reference), expected, "reference binds");
    assert!(loaded(&reference).contains(&"/usr/lib/libC.dylib".to_owned()));
    assert_success(&our_output, "bald");
    assert_eq!(
        (binds(&ours), loaded(&ours)),
        (expected, loaded(&reference)),
        "ld64.lld 23 links a public library inlined in a re-exported stub directly"
    );
}

/// A library a stub inlines but that nothing re-exports exports nothing to
/// clients: ld64.lld 23 only builds a `DylibFile` for an inlined document when an
/// install name it looks up names it. `libB.tbd` (re-exported by the explicit
/// `libA.tbd`) inlines `/opt/libD.dylib` without re-exporting it, so a reference
/// to its `_d` is undefined for ld64.lld.
#[test]
fn reexported_stub_unreachable_inlined_library_exports_nothing() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let a = write(&t, "libA.tbd", &(document("/opt/libA.dylib", &["/opt/libB.dylib"], &["_a"]) + "...\n"));
    write(
        &t,
        "sdk/opt/libB.tbd",
        &(document("/opt/libB.dylib", &[], &["_b"]) + &document("/opt/libD.dylib", &[], &["_d"]) + "...\n"),
    );
    let main = caller(&t, "main", &["_d"]);
    let args = [main.to_str().unwrap(), a.to_str().unwrap()];
    let ((_, reference_output), (ours, our_output)) = link_both(&t, &root, &args);
    let reference_error = String::from_utf8_lossy(&reference_output.stderr);
    assert!(
        !reference_output.status.success() && reference_error.contains("undefined symbol: _d"),
        "reference: {reference_error}"
    );
    assert!(!our_output.status.success(), "ld64.lld 23 leaves `_d` undefined; bald bound it to {:?}", binds(&ours));
}

/// ld64.lld 23's `findDylib` looks a re-exported install name up first by its
/// basename in the `-L` (or, for a framework, `-F`) directories, then at its
/// absolute path, and only then among the documents of the stub that re-exports
/// it ("FIXME: Should this be further up?"). `libumb.tbd` re-exports
/// `/opt/libsub.dylib` and also inlines a document for it; with `-L dir`
/// holding a `libsub.tbd` that exports `_bar` and `_baz`, ld64.lld takes that
/// file and links.
#[test]
fn reexport_basename_in_search_path_wins_over_inlined_document() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let umbrella = write(
        &t,
        "libumb.tbd",
        &(document("/opt/libumb.dylib", &["/opt/libsub.dylib"], &["_foo"])
            + &document("/opt/libsub.dylib", &[], &["_bar"])
            + "...\n"),
    );
    write(&t, "L/libsub.tbd", &(document("/opt/libsub.dylib", &[], &["_bar", "_baz"]) + "...\n"));
    let main = caller(&t, "main", &["_foo", "_bar", "_baz"]);
    let search = t.path("L");
    let args = [main.to_str().unwrap(), umbrella.to_str().unwrap(), "-L", search.to_str().unwrap()];
    let ((reference, reference_output), (_, our_output)) = link_both(&t, &root, &args);
    assert_success(&reference_output, "ld64.lld");
    assert_eq!(binds(&reference), pairs(&[("libumb", "_bar"), ("libumb", "_baz"), ("libumb", "_foo")]));
    assert_success(&our_output, "bald (ld64.lld 23 finds the re-export in -L before the inlined document)");
}

/// Without `-dead_strip_dylibs` ld64.lld 23 (like ld64) keeps the load command of
/// every explicitly linked dylib, used or not. A symbol-level
/// `$ld$previous$<path>$$1$10.0$13.0$_x$` directive only moves `_x` to the previous
/// install name; it does not make the library itself optional.
#[test]
fn symbol_level_previous_directive_keeps_unused_explicit_library() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let library = write(
        &t,
        "libp.tbd",
        &(document("/usr/local/lib/libp.dylib", &[], &["_x", "_y", "$ld$previous$/prev/libp.dylib$$1$10.0$13.0$_x$"])
            + "...\n"),
    );
    let main = caller(&t, "main", &[]);
    let args = [main.to_str().unwrap(), library.to_str().unwrap()];
    let ((reference, reference_output), (ours, our_output)) = link_both(&t, &root, &args);
    assert_success(&reference_output, "ld64.lld");
    let expected = vec!["/usr/lib/libSystem.B.dylib".to_owned(), "/usr/local/lib/libp.dylib".to_owned()];
    assert_eq!(loaded(&reference), expected, "reference load commands");
    assert_success(&our_output, "bald");
    assert_eq!(loaded(&ours), expected, "an unused explicit dylib keeps its load command");
}

/// ld64.lld 23 decides whether a re-exported library is linked implicitly
/// (`isImplicitlyLinked`, a public `/usr/lib/<name>` or system framework
/// location) from the install name the library declares, before its
/// `$ld$install_name$` / `$ld$previous$` symbols rename it. `-lu` names
/// `/usr/lib/libu.dylib`, which re-exports `/usr/lib/libv.dylib`, whose
/// `$ld$install_name$os11.0$/usr/local/lib/libmoved.dylib` applies at 11.0:
/// ld64.lld links libv directly under its new name and binds `_v` to it.
#[test]
fn install_name_directive_keeps_public_reexport_implicitly_linked() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    write(&t, "sdk/usr/lib/libu.tbd", &(document("/usr/lib/libu.dylib", &["/usr/lib/libv.dylib"], &["_u"]) + "...\n"));
    write(
        &t,
        "sdk/usr/lib/libv.tbd",
        &(document("/usr/lib/libv.dylib", &[], &["_v", "$ld$install_name$os11.0$/usr/local/lib/libmoved.dylib"])
            + "...\n"),
    );
    let main = caller(&t, "main", &["_v"]);
    let args = [main.to_str().unwrap(), "-lu"];
    let ((reference, reference_output), (ours, our_output)) = link_both(&t, &root, &args);
    assert_success(&reference_output, "ld64.lld");
    assert_eq!(binds(&reference), pairs(&[("libmoved", "_v")]), "reference binds");
    assert_success(&our_output, "bald");
    assert_eq!(
        (binds(&ours), loaded(&ours)),
        (binds(&reference), loaded(&reference)),
        "a renamed public re-export is still linked implicitly"
    );
}

/// ld64.lld 23 records a `$ld$hide$` name in the exporting file, the umbrella,
/// and skips that name in every library whose symbols the umbrella exports,
/// including the re-exported ones it loads afterwards (ld64's
/// `containsOrReExports` likewise checks `_ignoreExports` before the
/// re-exports). `libA.tbd` has `$ld$hide$os11.0$_x` and re-exports
/// `/opt/libB.dylib`, which exports `_x`; at 11.0 ld64.lld reports `_x`
/// undefined.
#[test]
fn umbrella_hide_directive_hides_reexported_symbol() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let a = write(
        &t,
        "libA.tbd",
        &(document("/opt/libA.dylib", &["/opt/libB.dylib"], &["_a", "$ld$hide$os11.0$_x"]) + "...\n"),
    );
    write(&t, "sdk/opt/libB.tbd", &(document("/opt/libB.dylib", &[], &["_x"]) + "...\n"));
    let main = caller(&t, "main", &["_x"]);
    let args = [main.to_str().unwrap(), a.to_str().unwrap()];
    let ((_, reference_output), (ours, our_output)) = link_both(&t, &root, &args);
    let reference_error = String::from_utf8_lossy(&reference_output.stderr);
    assert!(
        !reference_output.status.success() && reference_error.contains("undefined symbol: _x"),
        "reference: {reference_error}"
    );
    assert!(!our_output.status.success(), "ld64.lld 23 hides `_x`; bald bound it: {:?}", binds(&ours));
}

#[test]
fn flat_namespace_missing_binary_dependency_is_an_error() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let dependency_object = t.compile(
        &["clang", "-target", "arm64-apple-macos11"],
        "dep.s",
        ".globl _dep\n.p2align 2\n_dep:\n  ret\n",
        &[],
    );
    let top_object = t.compile(
        &["clang", "-target", "arm64-apple-macos11"],
        "top.s",
        ".globl _top\n.p2align 2\n_top:\n  b _dep\n",
        &[],
    );
    let dependency = t.path("libdep.dylib");
    let output = link(
        &bald_executable(),
        &root,
        &dependency,
        &["-dylib", "-install_name", "/nonexistent/libdep.dylib", dependency_object.to_str().unwrap()],
    );
    assert_success(&output, "bald libdep");
    let top = t.path("libtop.dylib");
    let output = link(
        &bald_executable(),
        &root,
        &top,
        &["-dylib", "-install_name", "/opt/libtop.dylib", top_object.to_str().unwrap(), dependency.to_str().unwrap()],
    );
    assert_success(&output, "bald libtop");
    std::fs::remove_file(&dependency).unwrap();
    let main = caller(&t, "main", &["_top"]);
    let args = ["-flat_namespace", main.to_str().unwrap(), top.to_str().unwrap()];
    let ((_, reference_output), (_, our_output)) = link_both(&t, &root, &args);
    let reference_error = String::from_utf8_lossy(&reference_output.stderr);
    assert!(
        !reference_output.status.success() && reference_error.contains("unable to locate library"),
        "reference: {reference_error}"
    );
    assert!(
        !our_output.status.success(),
        "ld64.lld 23 rejects a -flat_namespace link whose dylib dependency is missing; bald linked"
    );
}

/// ld64.lld 23 (`DylibFile::checkAppExtensionSafety`, run for every
/// `DylibFile`, re-exported ones included) warns "using
/// '-application_extension' with unsafe dylib" for each loaded library that is
/// not marked app-extension safe, as ld64 does.
#[test]
fn application_extension_warns_about_unsafe_reexported_library() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let umbrella = write(&t, "libw.tbd", &(document("/opt/libw.dylib", &["/opt/libsub.dylib"], &["_w"]) + "...\n"));
    let unsafe_stub = document("/opt/libsub.dylib", &[], &["_sub"]).replace(
        "targets: [ arm64-macos ]\ninstall-name",
        "targets: [ arm64-macos ]\nflags: [ not_app_extension_safe ]\ninstall-name",
    );
    write(&t, "sdk/opt/libsub.tbd", &(unsafe_stub + "...\n"));
    let main = caller(&t, "main", &["_w", "_sub"]);
    let args = ["-application_extension", main.to_str().unwrap(), umbrella.to_str().unwrap()];
    let ((_, reference_output), (_, our_output)) = link_both(&t, &root, &args);
    assert_success(&reference_output, "ld64.lld");
    let reference_error = String::from_utf8_lossy(&reference_output.stderr);
    assert!(reference_error.contains("unsafe dylib") && reference_error.contains("libsub"), "{reference_error}");
    assert_success(&our_output, "bald");
    let our_error = String::from_utf8_lossy(&our_output.stderr);
    assert!(
        our_error.contains("unsafe dylib") && our_error.contains("libsub"),
        "ld64.lld 23 warns about the unsafe re-exported libsub.dylib; bald printed: {our_error:?}"
    );
}

/// ld64.lld 23 (`findFramework`, via `resolveDylibPath`) looks for `-framework
/// Foo` only at `<dir>/Foo.framework/Foo` (as `Foo.tbd`, then the binary) in
/// each `-F` directory in order, as ld64 does; the top-level entry is the
/// framework's symlink to its current version. With `-F C -F A`, where
/// `C/Foo.framework` has only `Versions/Current/Foo.tbd` and
/// `A/Foo.framework/Foo.tbd` is complete, ld64.lld links A's framework.
#[test]
fn framework_search_ignores_versions_current_without_top_level_entry() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    write(&t, "C/Foo.framework/Versions/Current/Foo.tbd", &(document("/fw/C/Foo", &[], &["_foo"]) + "...\n"));
    write(&t, "A/Foo.framework/Foo.tbd", &(document("/fw/A/Foo", &[], &["_foo"]) + "...\n"));
    let main = caller(&t, "main", &["_foo"]);
    let (c, a) = (t.path("C"), t.path("A"));
    let args = [main.to_str().unwrap(), "-F", c.to_str().unwrap(), "-F", a.to_str().unwrap(), "-framework", "Foo"];
    let ((reference, reference_output), (ours, our_output)) = link_both(&t, &root, &args);
    assert_success(&reference_output, "ld64.lld");
    let expected = vec!["/fw/A/Foo".to_owned(), "/usr/lib/libSystem.B.dylib".to_owned()];
    assert_eq!(loaded(&reference), expected, "reference load commands");
    assert_success(&our_output, "bald");
    assert_eq!(loaded(&ours), expected, "-framework Foo resolves to A/Foo.framework/Foo.tbd");
}

/// ld64.lld 23 loads a public library a dylib re-exports (and adds its symbols)
/// while loading that dylib, so the implicit library takes the re-exporter's
/// place in symbol resolution: the first library in command-line order that
/// exports a name, itself or through a re-export, supplies it (ld64's
/// `searchLibraries` with `containsOrReExports` agrees). `libfoo.tbd`
/// re-exports `/usr/lib/libbar.dylib` (`_bar`); a later `libB.tbd` also exports
/// `_bar`.
#[test]
fn implicit_reexport_resolves_before_later_explicit_library() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let foo =
        write(&t, "libfoo.tbd", &(document("/opt/libfoo.dylib", &["/usr/lib/libbar.dylib"], &["_foo"]) + "...\n"));
    write(&t, "sdk/usr/lib/libbar.tbd", &(document("/usr/lib/libbar.dylib", &[], &["_bar"]) + "...\n"));
    let b = write(&t, "libB.tbd", &(document("/opt/libB.dylib", &[], &["_bar"]) + "...\n"));
    let main = caller(&t, "main", &["_foo", "_bar"]);
    let args = [main.to_str().unwrap(), foo.to_str().unwrap(), b.to_str().unwrap()];
    let ((reference, reference_output), (ours, our_output)) = link_both(&t, &root, &args);
    assert_success(&reference_output, "ld64.lld");
    let expected = pairs(&[("libbar", "_bar"), ("libfoo", "_foo")]);
    assert_eq!(binds(&reference), expected, "reference binds");
    assert_success(&our_output, "bald");
    assert_eq!(binds(&ours), expected, "`_bar` comes from libbar, re-exported by the earlier libfoo");
}
