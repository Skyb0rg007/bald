#![cfg(not(windows))]

//! ELF end-to-end tests: relinks the cache must not patch or reuse.

use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_elf::elf_cache::{
    FAST_A_ASM, FAST_START_ASM, assert_verdict, relink_verdict,
};
use bald_test_support_elf::elf_harness::{link_image, x86_64_host};
use bald_test_support_relink::coarse_mount::CoarseMount;
use std::process::Command;

const UNCACHED: &[(&str, &str)] = &[("BALD_CACHE", "0")];

/// Change a.o's `movl $old, %eax` immediate to `value` in place: a
/// same-size code edit a patch-link would take.
fn edit_value(t: &TestDir, old: u8, value: u8) {
    let object = t.path("a.o");
    let mut bytes = std::fs::read(&object).unwrap();
    let imm = bytes
        .windows(5)
        .position(|w| w == [0xb8, old, 0, 0, 0])
        .expect("movl $imm, %eax");
    bytes[imm + 1] = value;
    std::fs::write(&object, bytes).unwrap();
}

fn fast_objects() -> TestDir {
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    t
}

#[test]
fn converted_legacy_arrays_require_full_relinks_after_literal_edits() {
    if !x86_64_host() {
        return;
    }
    let mut t = fast_objects();
    let object = t.compile(
        "legacy.s",
        ".section .ctors,\"aw\",@progbits\n\
        .quad 0x1122334455667788, 0x2233445566778899\n\
        .section .dtors,\"aw\",@progbits\n\
        .quad 0x33445566778899aa, 0x445566778899aabb\n",
        &[],
    );
    let (_, output) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&output, "full");
    for value in [0x1122334455667788u64, 0x33445566778899aa] {
        let mut bytes = std::fs::read(&object).unwrap();
        let at = bytes
            .windows(8)
            .position(|word| word == value.to_le_bytes())
            .unwrap();
        bytes[at] ^= 1;
        std::fs::write(&object, bytes).unwrap();
        let (cached, output) = t.link(&["--no-fork", "--stats"]);
        assert_verdict(&output, "full");
        let fresh = link_image(&t, "fresh", &[], UNCACHED);
        assert_eq!(
            std::fs::read(cached).unwrap(),
            fresh,
            "legacy pointer order differs from a fresh link"
        );
    }
    let (_, output) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&output, "null");
}

#[test]
fn relocatable_body_edits_patch_and_keep_build_ids_and_file_mode() {
    if !x86_64_host() {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    for incremental in [false, true] {
        for id in ["none", "sha1", "sha256", "0x0102030405"] {
            let t = fast_objects();
            let build_id = format!("--build-id={id}");
            let mut options = vec!["-r", &build_id];
            if incremental {
                options.push("--incremental");
            }
            let mut args = vec!["--no-fork", "--stats"];
            args.extend_from_slice(&options);
            let (cached, out) = t.link(&args);
            assert_verdict(&out, "full");
            let mode = std::fs::metadata(&cached).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode & 0o111, 0, "partial output must be a regular file");
            for (old, value) in [(0x2a, 0x2b), (0x2b, 0x2c), (0x2c, 0x2a)] {
                edit_value(&t, old, value);
                let (cached, out) = t.link(&args);
                assert_verdict(&out, "patch");
                let final_image = t.path("final");
                output_ok(
                    Command::new(bald_test_support_base::bald_executable())
                        .args(["--no-fork", "-o"])
                        .arg(&final_image)
                        .arg(&cached)
                        .env("BALD_CACHE", "0"),
                    "consume patched partial output",
                );
                assert_eq!(run(&final_image).status.code(), Some(i32::from(value)));
                let fresh = link_image(&t, "fresh.o", &options, UNCACHED);
                assert!(
                    std::fs::read(&cached).unwrap() == fresh,
                    "stale -r output: {id}"
                );
                assert_eq!(
                    std::fs::metadata(cached).unwrap().permissions().mode() & 0o777,
                    mode
                );
                let (_, out) = t.link(&args);
                assert_verdict(&out, "null");
            }
        }
    }
}

#[test]
fn patch_links_leave_hard_link_peers_alone() {
    if !x86_64_host() {
        return;
    }
    let t = fast_objects();
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    let peer = t.path("peer");
    std::fs::hard_link(&exe, &peer).unwrap();
    edit_value(&t, 0x2a, 0x2b);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(0x2b));
    assert_eq!(
        run(&peer).status.code(),
        Some(0x2a),
        "patched through a hard link"
    );

    use std::os::unix::fs::PermissionsExt as _;
    let normal_mode = std::fs::metadata(&exe).unwrap().permissions().mode() & 0o777;
    // Toggle a bit so the mode is unusual even under umask 077, where a
    // normal full link already creates 0700.
    let unusual_mode = normal_mode ^ 0o001;
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(unusual_mode)).unwrap();
    let before = std::fs::read(&exe).unwrap();
    edit_value(&t, 0x2b, 0x2c);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(0x2c));
    let mode = std::fs::metadata(&exe).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, normal_mode,
        "patched an output whose mode a full link replaces"
    );
    assert_ne!(before, std::fs::read(&exe).unwrap());
}

/// Under a restrictive umask a full link creates the output 0750 or 0700,
/// which a patch then reuses in place, as it reuses 0755 under 022.
#[test]
fn patch_links_honour_the_umask() {
    if !x86_64_host() {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    let t = fast_objects();
    for (umask, mode) in [("027", 0o750), ("077", 0o700)] {
        let link = || {
            let exe = t.path(&format!("masked-{umask}"));
            let out = std::process::Command::new("sh")
                .args(["-c", &format!("umask {umask} && exec \"$0\" \"$@\"")])
                .arg(bald_test_support_base::bald_executable())
                .args(["--no-fork", "--stats", "-o"])
                .arg(&exe)
                .args(&t.objects)
                .output()
                .unwrap();
            (exe, out)
        };
        let (exe, out) = link();
        assert_verdict(&out, "full");
        let created = std::fs::metadata(&exe).unwrap().permissions().mode() & 0o7777;
        assert_eq!(created, mode, "umask {umask}");
        edit_value(&t, 0x2a, 0x2b);
        let (exe, out) = link();
        assert_verdict(&out, "patch");
        assert_eq!(run(&exe).status.code(), Some(0x2b));
        let (_, out) = link();
        assert_verdict(&out, "null");
        edit_value(&t, 0x2b, 0x2a);
    }
}

/// A null link or patch reads none of its inputs: its `--dependency-file`
/// lists them from the cache, and the reports that come from reading them
/// (`--why-extract`, `--reproduce`, `-y`...) need a full link.
#[test]
fn null_and_patch_links_keep_side_reports() {
    if !x86_64_host() {
        return;
    }
    let t = fast_objects();
    let dep = t.path("dep.d");
    let dep_arg = format!("--dependency-file={}", dep.display());
    let link = || t.link(&["--no-fork", "--stats", &dep_arg]);
    let (_, out) = link();
    assert_verdict(&out, "full");
    let listed = |what: &str| {
        let rule = std::fs::read_to_string(&dep).unwrap();
        for input in ["a.o", "start.o"] {
            assert!(rule.contains(input), "{what}: {rule}");
        }
        std::fs::remove_file(&dep).unwrap();
    };
    listed("full link");
    let (_, out) = link();
    assert_verdict(&out, "null");
    listed("null link");
    edit_value(&t, 0x2a, 0x2b);
    let (_, out) = link();
    assert_verdict(&out, "patch");
    listed("patch");
    for report in [
        "--why-extract=",
        "--print-archive-stats=",
        "--print-symbol-counts=",
        "--reproduce=",
    ] {
        let path = t.path("report");
        let arg = format!("{report}{}", path.display());
        let (_, out) = t.link(&["--no-fork", "--stats", &arg]);
        assert!(out.status.success(), "{report}");
        std::fs::remove_file(&path).unwrap();
        let (_, out) = t.link(&["--no-fork", "--stats", &arg]);
        assert_verdict(&out, "full");
        assert!(path.exists(), "{report} was not written again");
    }
    let (_, out) = t.link(&["--no-fork", "--stats", "-y", "value"]);
    assert!(out.status.success());
    let (_, out) = t.link(&["--no-fork", "--stats", "-y", "value"]);
    assert_verdict(&out, "full");
    let traced = String::from_utf8_lossy(&out.stderr);
    assert!(traced.contains("definition of value"), "{traced}");
}

/// A patch publishes and commits cache state before the invocation has
/// succeeded. When a later step fails (the dependency file here) the output
/// is removed, as after a failed full link and in GNU ld, and the next links
/// are full, then null, and match a fresh link: nothing certifies the
/// abandoned generation.
#[test]
fn patches_rolled_back_after_publication_leave_no_reusable_generation() {
    if !x86_64_host() {
        return;
    }
    let t = fast_objects();
    let dep = t.path("dep.d");
    let dep_arg = format!("--dependency-file={}", dep.display());
    let args = ["--no-fork", "--stats", &dep_arg];
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    for (old, value) in [(0x2a, 0x2b), (0x2b, 0x2c)] {
        edit_value(&t, old, value);
        std::fs::remove_file(&dep).unwrap();
        std::fs::create_dir(&dep).unwrap();
        let (_, out) = t.link(&args);
        assert!(!out.status.success(), "a directory cannot be the dep file");
        assert_eq!(relink_verdict(&out), "patch", "{out:?}");
        assert!(!exe.exists(), "a failed link leaves no output");
        std::fs::remove_dir(&dep).unwrap();
        let (_, out) = t.link(&args);
        assert_verdict(&out, "full");
        assert_eq!(run(&exe).status.code(), Some(i32::from(value)));
        assert_eq!(
            std::fs::read(&exe).unwrap(),
            link_image(&t, "fresh", &[], UNCACHED)
        );
        let (_, out) = t.link(&args);
        assert_verdict(&out, "null");
    }
}

/// An archive member that goes back to earlier contents (A, B, then A
/// again): the full link of B records B's identity, so the return to A is a
/// change, not a null link to B's output; and an unchanged archive after
/// a full link null-links.
#[test]
fn archives_returning_to_earlier_contents_relink() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("start.s", FAST_START_ASM, &[]);
    let member = |t: &mut TestDir, value: u8| {
        let object = t.obj(
            "value.s",
            &format!(".globl value\nvalue:\n movl ${value}, %eax\n ret\n"),
            &[],
        );
        let _ = std::fs::remove_file(t.path("libvalue.a"));
        let archive = t.path("libvalue.a");
        output_ok(
            Command::new("ar").arg("rcs").arg(&archive).arg(&object),
            "ar",
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    member(&mut t, 7);
    t.objects.push(t.path("libvalue.a"));
    for incremental in [false, true] {
        let mut args = vec!["--no-fork", "--stats"];
        if incremental {
            args.push("--incremental");
        }
        for (value, want) in [(7, None), (99, None), (7, None), (7, Some("null"))] {
            if want.is_none() {
                member(&mut t, value);
            }
            let (exe, out) = t.link(&args);
            assert!(out.status.success());
            if let Some(want) = want {
                assert_verdict(&out, want);
            }
            assert_eq!(run(&exe).status.code(), Some(i32::from(value)), "{value}");
        }
    }
}

#[test]
fn symbol_list_file_edits_relink() {
    if !x86_64_host() {
        return;
    }
    for (option, before, after) in [
        (
            "--symbol-ordering-file",
            "value\n_start\n",
            "_start\nvalue\n",
        ),
        ("--retain-symbols-file", "value\n_start\n", "_start\n"),
    ] {
        let t = fast_objects();
        let list = t.path("list");
        let args = ["--no-fork", "--stats", option, list.to_str().unwrap()];
        std::fs::write(&list, before).unwrap();
        let (_, out) = t.link(&args);
        assert_verdict(&out, "full");
        std::fs::write(&list, after).unwrap();
        let (cached, out) = t.link(&args);
        assert_verdict(&out, "full");
        let fresh = link_image(&t, "fresh", &args[2..], UNCACHED);
        assert!(
            std::fs::read(cached).unwrap() == fresh,
            "{option}: stale output"
        );
    }
}

#[test]
fn creating_a_dash_r_file_relinks() {
    if !x86_64_host() {
        return;
    }
    // `-R PATH` is an rpath while PATH is missing and --just-symbols once
    // it is a file: the relink must take the new meaning, as a fresh link
    // does.
    let mut t = TestDir::new();
    t.compile("f.c", "int f(void) { return 0; }\n", &["-fPIC"]);
    let r = t.path("rj");
    let args = ["--no-fork", "--stats", "-shared", "-R", r.to_str().unwrap()];
    let (_, out) = t.link(&args);
    assert_verdict(&out, "full");
    t.obj("j.s", ".globl jsym\n.set jsym, 0x55\n", &[]);
    std::fs::rename(t.path("j.o"), &r).unwrap();
    let (cached, out) = t.link(&args);
    assert_verdict(&out, "full");
    let fresh = link_image(&t, "fresh", &args[2..], UNCACHED);
    assert!(std::fs::read(cached).unwrap() == fresh, "stale -R output");
}

/// Link, rename `from` to the same-length `to` (identical bytes), relink:
/// the relink must match an uncached link of the renamed inputs.
fn assert_rename_relinks(t: &mut TestDir, args: &[&str], from: &str, to: &str) {
    let mut cached_args = vec!["--no-fork", "--stats"];
    cached_args.extend_from_slice(args);
    let (_, out) = t.link(&cached_args);
    assert_verdict(&out, "full");
    let (from, to) = (t.path(from), t.path(to));
    std::fs::rename(&from, &to).unwrap();
    for object in &mut t.objects {
        if *object == from {
            object.clone_from(&to);
        }
    }
    let (cached, out) = t.link(&cached_args);
    assert_verdict(&out, "full");
    let fresh = link_image(t, "fresh", args, UNCACHED);
    assert!(
        std::fs::read(cached).unwrap() == fresh,
        "{from:?} -> {to:?}"
    );
}

#[test]
fn renamed_inputs_whose_names_reach_the_output_relink() {
    if !x86_64_host() {
        return;
    }
    // DT_NEEDED names a library without DT_SONAME by its path.
    let mut t = fast_objects();
    let library = t.compile("x.c", "int x_value = 7;\n", &["-fPIC"]);
    let status = std::process::Command::new("cc")
        .args(["-shared", "-nostdlib", "-o"])
        .arg(t.path("libx.so"))
        .arg(&library)
        .status()
        .unwrap();
    assert!(status.success());
    t.objects.retain(|object| *object != library);
    t.objects.push(t.path("libx.so"));
    assert_rename_relinks(&mut t, &[], "libx.so", "liby.so");

    // A linker script places sections by the name of their file.
    let mut t = fast_objects();
    let script = t.path("s.ld");
    std::fs::write(
        &script,
        "SECTIONS { .mine : { *a.o(.data) } .text : { *(.text) } }\n",
    )
    .unwrap();
    assert_rename_relinks(&mut t, &["-T", script.to_str().unwrap()], "a.o", "b.o");

    // So does one read as an input file, which the options never see.
    let mut t = fast_objects();
    let script = t.path("i.ld");
    std::fs::write(
        &script,
        "SECTIONS { .mine : { *a.o(.data*) } } INSERT AFTER .data;\n",
    )
    .unwrap();
    assert_rename_relinks(&mut t, &[script.to_str().unwrap()], "a.o", "b.o");

    // `.ctors` folds into `.init_array` except in crtbegin/crtend, whose
    // list terminators keep their own section: renaming into or out of that
    // set reroutes it.
    for (from, to) in [("legacy.o", "crtend.o"), ("crtend.o", "legacy.o")] {
        let mut t = fast_objects();
        t.compile(
            &from.replace(".o", ".s"),
            ".section .ctors,\"aw\",@progbits\n.quad 0x1122334455667788\n",
            &[],
        );
        assert_rename_relinks(&mut t, &[], from, to);
    }
}

/// A `.deplibs` request is skipped when a direct input already names that
/// library, so renaming the library puts the request back: the relink must
/// search for it as a clean link does, not reuse the output.
#[test]
fn renaming_a_library_a_deplibs_request_names_relinks() {
    if !x86_64_host() {
        return;
    }
    let mut t = fast_objects();
    t.compile(
        "deps.s",
        ".section .deplibs,\"MS\",@0x6fff4c04,1\n.asciz \"foo\"\n",
        &[],
    );
    let member = t.compile("x.s", ".globl x_value\nx_value: ret\n", &[]);
    t.objects.retain(|object| *object != member);
    let (from, to) = (t.path("libfoo.a"), t.path("libbar.a"));
    output_ok(Command::new("ar").arg("rc").arg(&from).arg(&member), "ar");
    t.objects.push(from.clone());
    let args = ["--no-fork", "--stats"];
    let (_, out) = t.link(&args);
    assert_verdict(&out, "full");
    std::fs::rename(&from, &to).unwrap();
    *t.objects.last_mut().unwrap() = to;
    let (_, out) = t.link(&args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("cannot find -lfoo"),
        "{stderr}"
    );
}

#[test]
fn incremental_patches_keep_reordered_neighbours() {
    if !x86_64_host() {
        return;
    }
    // A replacing script supplies its own entry, just as with GNU ld.
    let script =
        "ENTRY(_start) SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .code : { *(.text*) } }\n";
    for option in [
        "--sort-section=name",
        "--sort-section=alignment",
        "--reverse-sections",
        "--shuffle-sections=7",
        "--symbol-ordering-file",
        "-T",
    ] {
        let mut t = TestDir::new();
        t.compile(
            "a.s",
            ".section .text.fa,\"ax\",@progbits\n.globl fa\nfa: movl $0x2a, %eax\nret\n",
            &[],
        );
        t.compile(
            "b.s",
            ".section .text.fb,\"ax\",@progbits\n.globl fb\nfb: movl $1, %eax\nret\n",
            &[],
        );
        t.compile(
            "start.s",
            ".section .text.start,\"ax\",@progbits\n.globl _start\n_start: call fa\n\
             mov %eax, %edi\ncall fb\nadd %eax, %edi\nmov $60, %eax\nsyscall\n",
            &[],
        );
        let file = t.path("arg");
        std::fs::write(&file, if option == "-T" { script } else { "fb\nfa\n" }).unwrap();
        let mut args = vec!["--no-fork", "--stats", "--incremental", option];
        if !option.starts_with("--s") && !option.starts_with("--r") || option.ends_with("file") {
            args.push(file.to_str().unwrap());
        }
        let (exe, out) = t.link(&args);
        assert_verdict(&out, "full");
        assert_eq!(run(&exe).status.code(), Some(0x2b), "{option}");
        edit_value(&t, 0x2a, 0x30);
        let (exe, out) = t.link(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let fresh = link_image(&t, "fresh", &args[2..], UNCACHED);
        assert!(
            std::fs::read(&exe).unwrap() == fresh,
            "{option}: patched neighbours"
        );
        assert_eq!(run(&exe).status.code(), Some(0x31), "{option}");
    }
}

#[test]
fn same_size_same_mtime_rewrites_never_reuse_cached_tables() {
    if !x86_64_host() {
        return;
    }
    // Two objects whose symbol tables are byte-identical: only the string
    // table says which name is which function.
    let mut t = TestDir::new();
    let swap = |first: &str, second: &str| {
        format!(
            ".text\n.globl {first}\n{first}: mov $1, %eax\nret\n\
             .globl {second}\n{second}: mov $2, %eax\nret\n"
        )
    };
    let one = t.obj("y1.s", &swap("aaa1", "aaa2"), &[]);
    let two = t.obj("y2.s", &swap("aaa2", "aaa1"), &[]);
    t.compile(
        "start.s",
        ".globl _start\n_start: call aaa1\nmov %eax, %edi\nmov $60, %eax\nsyscall\n",
        &[],
    );
    let object = t.path("y.o");
    t.objects.push(object.clone());
    let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    // `cp -p`: rewrite in place, then put the old mtime back.
    let place = |from: &std::path::Path| {
        std::fs::write(&object, std::fs::read(from).unwrap()).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&object)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    };
    place(&one);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(1));
    // A full link for another reason, so the cached tables are consulted.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let (exe, out) = t.link(&["--no-fork", "--stats", "--build-id=sha1"]);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(1));
    place(&two);
    let (exe, _) = t.link(&["--no-fork", "--stats", "--build-id=sha1"]);
    assert_eq!(run(&exe).status.code(), Some(2), "bound to the old names");
}

#[test]
fn damaged_caches_are_ignored() {
    if !x86_64_host() {
        return;
    }
    // A bit flipped anywhere in the cache must neither crash the next link
    // nor change its output, whether that link reads the cached tables (a
    // full link) or the patch blobs (an edited input).
    let t = fast_objects();
    let cache = t.path("out.bald-cache");
    let fresh = |name: &str, args: &[&str]| link_image(&t, name, args, UNCACHED);
    edit_value(&t, 0x2a, 0x2a);
    let base = fresh("base", &[]);
    edit_value(&t, 0x2a, 0x2b);
    let edited = fresh("edited", &[]);
    let edited_gc = fresh("edited-gc", &["--gc-sections"]);
    edit_value(&t, 0x2b, 0x2a);
    let base_gc = fresh("base-gc", &["--gc-sections"]);
    let (_, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    let pristine = std::fs::read(&cache).unwrap();
    let stride = (pristine.len() / 150).max(1);
    for offset in (0..pristine.len()).step_by(stride) {
        for (edit, args, want) in [
            (false, &["--gc-sections"][..], &base_gc),
            (true, &[][..], &edited),
            (true, &["--gc-sections"][..], &edited_gc),
        ] {
            let mut damaged = pristine.clone();
            damaged[offset] ^= 0x40;
            std::fs::write(&cache, damaged).unwrap();
            std::fs::write(t.path("out"), &base).unwrap();
            if edit {
                edit_value(&t, 0x2a, 0x2b);
            }
            let mut cached_args = vec!["--no-fork"];
            cached_args.extend_from_slice(args);
            let (exe, out) = t.link(&cached_args);
            if edit {
                edit_value(&t, 0x2b, 0x2a);
            }
            assert!(
                out.status.success(),
                "byte {offset}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                std::fs::read(exe).unwrap() == *want,
                "byte {offset} {args:?}"
            );
        }
    }
}

/// The input notes a null link proves itself against: a bit flipped among
/// them (a record count that drops the edited input, say) must not let an
/// edited input null-link to the old output.
#[test]
fn damaged_input_notes_never_hide_an_edit() {
    if !x86_64_host() {
        return;
    }
    let t = fast_objects();
    let cache = t.path("out.bald-cache");
    let link = || t.link(&["--no-fork", "--stats"]);
    edit_value(&t, 0x2a, 0x2b);
    let (_, out) = link();
    assert_verdict(&out, "full");
    let header = std::fs::read(&cache).unwrap();
    let word = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().unwrap()) as usize;
    let (notes, len) = (word(72), word(80));
    assert!(len > 16, "the cache records its input notes");
    // Each byte's low bit, and each smaller count of notes.
    let count = u32::from_le_bytes(header[notes..notes + 4].try_into().unwrap());
    let damage: Vec<(usize, Option<u8>)> = ((notes..notes + len).step_by(4))
        .map(|offset| (offset, None))
        .chain((0..count).map(|fewer| (notes, Some(fewer as u8))))
        .collect();
    for (offset, byte) in damage {
        // A settled cache: the output and its notes as a null link leaves them.
        edit_value(&t, 0x2b, 0x2a);
        let (_, out) = link();
        assert!(out.status.success());
        let (_, out) = link();
        assert_verdict(&out, "null");
        let mut damaged = std::fs::read(&cache).unwrap();
        damaged[offset] = byte.unwrap_or(damaged[offset] ^ 0x01);
        let file = std::fs::File::options().write(true).open(&cache).unwrap();
        let mtime = file.metadata().unwrap().modified().unwrap();
        std::os::unix::fs::FileExt::write_all_at(&file, &damaged[offset..=offset], offset as u64)
            .unwrap();
        file.set_modified(mtime).unwrap();
        drop(file);
        std::thread::sleep(std::time::Duration::from_millis(10));
        edit_value(&t, 0x2a, 0x2b);
        let (exe, out) = link();
        assert!(out.status.success(), "byte {offset}");
        assert_ne!(relink_verdict(&out), "null", "byte {offset}");
        assert_eq!(run(&exe).status.code(), Some(0x2b), "byte {offset}");
    }
}

#[test]
fn output_edits_that_restore_the_mtime_relink() {
    if !x86_64_host() {
        return;
    }
    // Patch one byte of the output in place and put its mtime back, as
    // `touch -r` or a timestamp-preserving tool would: size, mtime, inode and
    // device all match the cache, only the ctime moved.
    let t = fast_objects();
    let (_, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "null");
    let reference = std::fs::read(&exe).unwrap();
    let mtime = std::fs::metadata(&exe).unwrap().modified().unwrap();
    let mut edited = reference.clone();
    let last = edited.len() - 1;
    edited[last] ^= 1;
    std::thread::sleep(std::time::Duration::from_millis(20));
    let file = std::fs::File::options().write(true).open(&exe).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&file, &edited[last..], last as u64).unwrap();
    file.set_modified(mtime).unwrap();
    drop(file);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    assert!(
        std::fs::read(&exe).unwrap() == reference,
        "kept the edited output"
    );
    let (_, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "null");
}

/// On a filesystem with coarse timestamps, an in-place edit of the output at
/// its size within the second it was linked keeps every time the cache
/// recorded, ctime included: only the digest recorded with them shows it.
/// Full, patch and null links each leave one: a 20-byte content-hash build
/// ID, or else the digest of the bytes the link wrote (around a shorter or
/// verbatim build ID too). Skipped without FUSE.
#[test]
fn output_edits_within_a_coarse_timestamp_tick_relink() {
    if !x86_64_host() {
        return;
    }
    let Some(mount) = CoarseMount::new() else {
        return;
    };
    for build_id in [None, Some("--build-id=md5"), Some("--build-id=0x1234abcd")] {
        let mut t = TestDir {
            dir: tempfile::tempdir_in(mount.path()).unwrap(),
            objects: Vec::new(),
        };
        t.compile("a.s", FAST_A_ASM, &[]);
        t.compile("start.s", FAST_START_ASM, &[]);
        let link = |t: &TestDir, want: &str| {
            let args: Vec<&str> = ["--no-fork", "--stats"]
                .into_iter()
                .chain(build_id)
                .collect();
            let (exe, out) = t.link(&args);
            assert_eq!(relink_verdict(&out), want, "{build_id:?}");
            std::fs::read(exe).unwrap()
        };
        let edit_output = |t: &TestDir| {
            let exe = t.path("out");
            let mut bytes = std::fs::read(&exe).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            let file = std::fs::File::options().write(true).open(&exe).unwrap();
            std::os::unix::fs::FileExt::write_all_at(&file, &bytes[last..], last as u64).unwrap();
        };
        CoarseMount::start_of_second();
        let linked = link(&t, "full");
        edit_output(&t);
        assert!(link(&t, "full") == linked, "kept the edited output");
        // The digest proves the untouched output, and a null link keeps it.
        link(&t, "null");
        edit_output(&t);
        assert!(link(&t, "full") == linked, "kept an edit after a null link");
        CoarseMount::start_of_second();
        edit_value(&t, 0x2a, 0x2b);
        let patched = link(&t, "patch");
        // The patch's digest proves the output it patched.
        assert!(link(&t, "null") == patched);
        edit_output(&t);
        assert!(
            link(&t, "full") == patched,
            "kept an edit after a patch link"
        );
        link(&t, "null");
    }
}

/// Where an output's identity settles only in teardown (FUSE, NFS), a forked
/// link releases the build before recording it, and the build may rewrite
/// it in that window (`bald ... && patchelf ...`). The cache must not take
/// the rewrite for this link's output, with fine or coarse times and with
/// or without a build ID; a forked patch link commits before its release.
/// The mount holds teardown open half a second. Skipped without FUSE.
#[test]
fn output_edits_before_a_forked_teardown_relink() {
    if !x86_64_host() {
        return;
    }
    for tick in ["0", "1"] {
        let options = ["--tick", tick, "--readdir-delay", "0.5"];
        let Some(mount) = CoarseMount::with_options(&options) else {
            return;
        };
        for build_id in [None, Some("--build-id")] {
            let case = format!("tick {tick}, {build_id:?}");
            let mut t = TestDir {
                dir: tempfile::tempdir_in(mount.path()).unwrap(),
                objects: Vec::new(),
            };
            t.compile("a.s", FAST_A_ASM, &[]);
            t.compile("start.s", FAST_START_ASM, &[]);
            let args = |extra: &[&'static str]| -> Vec<&str> {
                extra.iter().copied().chain(build_id).collect()
            };
            // A forked link, the output it released, and that output edited
            // in place at its size before teardown records it.
            let forked_then_edited = |t: &TestDir| {
                let (exe, out) = t.link(&args(&[]));
                assert!(out.status.success(), "{case}");
                let linked = std::fs::read(&exe).unwrap();
                let last = linked.len() - 1;
                let file = std::fs::File::options().write(true).open(&exe).unwrap();
                std::os::unix::fs::FileExt::write_all_at(&file, &[linked[last] ^ 1], last as u64)
                    .unwrap();
                linked
            };
            let relink = |t: &TestDir, want: &str| {
                // Past the forked link's teardown.
                std::thread::sleep(std::time::Duration::from_millis(1500));
                let (exe, out) = t.link(&args(&["--no-fork", "--stats"]));
                assert_eq!(
                    relink_verdict(&out),
                    want,
                    "{case}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                std::fs::read(exe).unwrap()
            };
            // Untouched, the output a forked link released still null-links.
            let (exe, out) = t.link(&args(&[]));
            assert!(out.status.success(), "{case}");
            let linked = std::fs::read(&exe).unwrap();
            assert!(relink(&t, "null") == linked, "{case}");
            std::fs::remove_file(&exe).unwrap();
            let linked = forked_then_edited(&t);
            assert!(
                relink(&t, "full") == linked,
                "kept the edited output: {case}"
            );
            relink(&t, "null");
            edit_value(&t, 0x2a, 0x2b);
            let patched = forked_then_edited(&t);
            assert!(
                relink(&t, "full") == patched,
                "kept an edit after a forked patch link: {case}"
            );
            edit_value(&t, 0x2b, 0x2a);
        }
    }
}

/// Run a relink that aborts just before its final cache marker
/// (`BALD_INTERNAL_TEST_COMMIT_CRASH`), every other cache field written.
fn crashed_relink(t: &TestDir) {
    use std::os::unix::process::ExitStatusExt as _;
    let out = Command::new(bald_test_support_base::bald_executable())
        .env("BALD_INTERNAL_TEST_COMMIT_CRASH", "1")
        .args(["--no-fork", "--stats", "-o"])
        .arg(t.path("out"))
        .args(&t.objects)
        .output()
        .unwrap();
    assert_eq!(
        out.status.signal(),
        Some(libc::SIGABRT),
        "the patch did not reach its commit: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A crash after a patch wrote everything but the final output identity
/// must leave a cache no relink trusts: the next link is full and matches a
/// fresh one. On whole-second timestamps the patched output can keep the
/// old times, so only the recorded content digest tells it apart.
#[test]
fn a_crash_before_the_commit_marker_forces_a_full_link() {
    if !x86_64_host() {
        return;
    }
    let mount = CoarseMount::new();
    for coarse in [false, true] {
        let mut t = match (&mount, coarse) {
            (_, false) => TestDir::new(),
            (Some(mount), true) => TestDir {
                dir: tempfile::tempdir_in(mount.path()).unwrap(),
                objects: Vec::new(),
            },
            (None, true) => continue,
        };
        t.compile("a.s", FAST_A_ASM, &[]);
        t.compile("start.s", FAST_START_ASM, &[]);
        if coarse {
            CoarseMount::start_of_second();
        }
        let (_, output) = t.link(&["--no-fork", "--stats"]);
        assert_verdict(&output, "full");
        edit_value(&t, 0x2a, 0x2b);
        crashed_relink(&t);
        let (cached, output) = t.link(&["--no-fork", "--stats"]);
        assert_verdict(&output, "full");
        let fresh = link_image(&t, "fresh", &[], UNCACHED);
        assert_eq!(std::fs::read(cached).unwrap(), fresh, "coarse: {coarse}");
    }
}
