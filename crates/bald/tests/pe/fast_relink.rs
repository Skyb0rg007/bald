//! PE incremental relinks: null links, in-place patches, and their fallbacks.
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{
    P, assert_exit_in_prefix, assert_ok, file_has_u64, has, header_field,
    pdb_streams_without_invocation, pe_data_directory, pe_section_bytes, read_at_rva, read_u32,
    readobj, run_arm64_pe_payload, stderr, tools,
};
#[cfg(unix)]
use bald_test_support_relink::coarse_mount::CoarseMount;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::SystemTime,
};

const X64: &str = "x86_64-pc-windows-msvc";
const ARM64: &str = "aarch64-pc-windows-msvc";
const CODEVIEW_O0: &[&str] = &["-g", "-gcodeview", "-O0"];

/// An incremental `/debug:full` link writing `<name>.exe` and `<name>.pdb`.
fn incremental(t: &P, name: &str) -> Command {
    let mut command = Command::new(bald_executable());
    command
        .arg("--no-fork")
        .args([
            "/incremental",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
            "/debug:full",
        ])
        .arg(format!("/out:{}", t.path(&format!("{name}.exe")).display()))
        .arg(format!("/pdb:{}", t.path(&format!("{name}.pdb")).display()));
    command
}

fn link(t: &P, object: &Path, extra: &[&str]) -> Output {
    let out = incremental(t, "app")
        .arg("--stats")
        .arg(object)
        .args(extra)
        .env_remove("BALD_CACHE")
        // These tests prove the in-place patch; re-placing has its own below.
        .env("BALD_INTERNAL_TEST_PE_REPLACE", "0")
        .output()
        .unwrap();
    assert_ok(&out);
    out
}

/// Like `link`, with re-placing patches allowed.
fn link_replacing(t: &P, object: &Path, extra: &[&str]) -> Output {
    let out = incremental(t, "app")
        .arg("--stats")
        .arg(object)
        .args(extra)
        .env_remove("BALD_CACHE")
        .output()
        .unwrap();
    assert_ok(&out);
    out
}

fn null(out: &Output) -> bool {
    stderr(out).contains("null-link")
}

fn patched(out: &Output) -> bool {
    stderr(out).contains("patch-link")
}

fn full_link(out: &Output) -> bool {
    !null(out) && !patched(out)
}

fn assert_patched(out: &Output, context: &str) {
    assert!(patched(out), "{context}: {}", stderr(out));
}

fn assert_full(out: &Output, context: &str) {
    assert!(full_link(out), "{context}: {}", stderr(out));
}

/// On Windows, run app.exe and check its exit code.
fn assert_exit(t: &P, expected: i32) {
    if cfg!(windows) {
        assert_eq!(
            Command::new(t.path("app.exe")).status().unwrap().code(),
            Some(expected)
        );
    }
}

fn read(t: &P, name: &str) -> Vec<u8> {
    fs::read(t.path(name)).unwrap()
}

fn pdb_len(t: &P) -> u64 {
    fs::metadata(t.path("app.pdb")).unwrap().len()
}

fn drop_cache(t: &P) {
    fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
}

fn set_mtime(path: &Path, time: SystemTime) {
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(time))
        .unwrap();
}

/// An x86-64 object with unoptimized CodeView debug info.
fn cv(t: &P, name: &str, src: &str) -> PathBuf {
    t.cc_flags(X64, name, src, CODEVIEW_O0)
}

/// The live outputs null-link, and a cacheless full relink reproduces them.
fn equal_to_scratch(t: &P, object: &Path, extra: &[&str]) {
    let image = read(t, "app.exe");
    let pdb = read(t, "app.pdb");
    assert!(null(&link(t, object, extra)));
    drop_cache(t);
    assert_full(&link(t, object, extra), "scratch");
    assert_eq!(read(t, "app.exe"), image);
    assert_eq!(read(t, "app.pdb"), pdb);
}

/// Like `equal_to_scratch`, but links to separate files (needs a fixed
/// /pdbaltpath) so the live cache and predecessor survive for the next edit.
fn equal_to_scratch_retained(t: &P, object: &Path, extra: &[&str]) {
    assert_ok(
        &incremental(t, "scratch")
            .arg(object)
            .args(extra)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap(),
    );
    assert_eq!(read(t, "app.exe"), read(t, "scratch.exe"), "app.exe");
    // The PDBs' `* Linker *` modules record their own command lines.
    assert!(
        pdb_streams_without_invocation(&read(t, "app.pdb"))
            == pdb_streams_without_invocation(&read(t, "scratch.pdb")),
        "app.pdb"
    );
}

#[test]
fn null_touch_changed_input_and_side_output_recovery() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(void){return 42;}");
    assert!(!null(&link(&t, &o, &[])));
    let image = read(&t, "app.exe");
    let pdb = read(&t, "app.pdb");
    let result = link(&t, &o, &[]);
    assert!(null(&result), "{}", stderr(&result));
    assert!(null(&link(&t, &o, &[])));
    set_mtime(&o, SystemTime::now());
    assert!(null(&link(&t, &o, &[])));
    for name in [
        "app.pdb",
        "app.exe",
        "app.exe.bald-cache",
        "app.exe.bald-cache.pe-outputs",
    ] {
        fs::remove_file(t.path(name)).unwrap();
        // Windows restores a deleted image or PDB from the copy kept beside
        // the cache (see deleted_outputs_are_restored_from_the_kept_copies).
        let restored = name.ends_with(".pdb") || (cfg!(windows) && name.ends_with(".exe"));
        assert_eq!(null(&link(&t, &o, &[])), restored, "missing {name}");
        assert_eq!(read(&t, "app.exe"), image);
        assert_eq!(read(&t, "app.pdb"), pdb);
        assert!(null(&link(&t, &o, &[])));
    }
    assert!(!null(&link(&t, &o, &["/subsystem:windows"])));
    assert!(null(&link(&t, &o, &["/subsystem:windows"])));
    t.cc("entry.c", "int entry(void){return 43;}");
    assert!(!null(&link(&t, &o, &[])));
    assert_ne!(read(&t, "app.exe"), image);
}

#[test]
fn output_edits_that_restore_the_mtime_link_in_full() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(void){return 42;}");
    assert!(!null(&link(&t, &o, &[])));
    assert!(null(&link(&t, &o, &[])));
    let image = read(&t, "app.exe");
    // One byte changed in place, the mtime put back (`touch -r`): only the
    // ctime tells (Windows keeps none in the metadata bald reads).
    let output = t.path("app.exe");
    let mtime = fs::metadata(&output).unwrap().modified().unwrap();
    let mut edited = image.clone();
    let last = edited.len() - 1;
    edited[last] ^= 1;
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(&output, &edited).unwrap();
    set_mtime(&output, mtime);
    let relinked = link(&t, &o, &[]);
    if cfg!(unix) {
        assert_full(&relinked, "edited output");
        assert_eq!(read(&t, "app.exe"), image);
        assert!(null(&link(&t, &o, &[])));
    }
    // The same for the PDB, a side output the cache proves separately.
    let pdb_path = t.path("app.pdb");
    let pdb = read(&t, "app.pdb");
    let mtime = fs::metadata(&pdb_path).unwrap().modified().unwrap();
    let mut edited = pdb.clone();
    let last = edited.len() - 1;
    edited[last] ^= 1;
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(&pdb_path, &edited).unwrap();
    set_mtime(&pdb_path, mtime);
    let relinked = link(&t, &o, &[]);
    if cfg!(unix) {
        assert_full(&relinked, "edited PDB");
        assert_eq!(read(&t, "app.pdb"), pdb);
        assert!(null(&link(&t, &o, &[])));
    }
}

#[test]
fn missing_library_candidate_appearing_invalidates_null() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc(
        "entry.c",
        "#pragma comment(linker, \"/defaultlib:helper\")\nint value(void); int entry(void){return value();}",
    );
    fs::create_dir(t.path("early")).unwrap();
    fs::create_dir(t.path("late")).unwrap();
    let helper = t.cc("helper.c", "int value(void){return 42;}");
    t.llvm_ar("late/helper.lib", &[&helper]);
    let dirs = [
        format!("/libpath:{}", t.path("early").display()),
        format!("/libpath:{}", t.path("late").display()),
    ];
    let args = [dirs[0].as_str(), dirs[1].as_str(), "-lhelper"];
    assert!(!null(&link(&t, &o, &args)));
    assert!(null(&link(&t, &o, &args)));
    t.llvm_ar("early/helper.lib", &[&helper]);
    assert!(!null(&link(&t, &o, &args)));
    assert!(null(&link(&t, &o, &args)));
}

#[test]
fn a_newer_winsysroot_toolset_invalidates_null() {
    if !tools() {
        return;
    }
    // /winsysroot searches the highest MSVC version it finds, which the
    // command line does not name: installing a newer one must relink.
    let t = P::new();
    let o = t.cc(
        "entry.c",
        "int value(void); int entry(void){return value();}",
    );
    let old = t.cc("old.c", "int value(void){return 30;}");
    let new = t.cc("new.c", "int value(void){return 40;}");
    let tools = t.path("root/VC/Tools/MSVC");
    fs::create_dir_all(tools.join("14.30.0/lib/x64")).unwrap();
    t.llvm_ar("root/VC/Tools/MSVC/14.30.0/lib/x64/foo.lib", &[&old]);
    let root = format!("/winsysroot:{}", t.path("root").display());
    let args = [root.as_str(), "foo.lib"];
    assert!(!null(&link(&t, &o, &args)));
    assert!(null(&link(&t, &o, &args)));
    fs::create_dir_all(tools.join("14.40.0/lib/x64")).unwrap();
    t.llvm_ar("root/VC/Tools/MSVC/14.40.0/lib/x64/foo.lib", &[&new]);
    assert!(!null(&link(&t, &o, &args)));
    equal_to_scratch(&t, &o, &args);
}

#[test]
fn code_edit_patches_image_and_pdb_identically_to_full_link() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(void){return 42;}");
    link(&t, &o, &[]);
    t.cc("entry.c", "int entry(void){return 43;}");
    assert_patched(&link(&t, &o, &[]), "");
    equal_to_scratch(&t, &o, &[]);
    assert_exit(&t, 43);
}

/// A FIFO among the files an incremental link keeps beside its cache holds
/// nothing: each link runs, as lld-link (which keeps none) does, instead of
/// waiting on the FIFO for a writer that never comes.
#[cfg(unix)]
#[test]
fn fifos_beside_the_cache_hold_no_relink_state() {
    if !tools() {
        return;
    }
    let t = P::new();
    let mut value = 42;
    for suffix in [
        ".pe-churn",
        ".pe-incr",
        ".pe-outputs",
        ".pe-patch",
        ".pe-hot",
        ".pe-warnings",
    ] {
        let o = t.cc("entry.c", &format!("int entry(void){{return {value};}}"));
        link(&t, &o, &[]);
        let fifo = t.path(&format!("app.exe.bald-cache{suffix}"));
        let _ = fs::remove_file(&fifo);
        if !Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success())
        {
            return;
        }
        value += 1;
        let o = t.cc("entry.c", &format!("int entry(void){{return {value};}}"));
        for attempt in ["edited", "unchanged"] {
            let mut child = incremental(&t, "app")
                .arg(&o)
                .env_remove("BALD_CACHE")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let status =
                bald_test_support_base::wait_child(&mut child, std::time::Duration::from_secs(60));
            assert!(
                status.is_some_and(|status| status.success()),
                "{attempt} link with a FIFO at {suffix}: {status:?}"
            );
        }
        let _ = fs::remove_file(&fifo);
    }
}

#[test]
fn file_scope_type_records_patch_or_rebuild_like_a_fresh_pdb() {
    if !tools() {
        return;
    }
    // A file-scope S_UDT lives in the global records, referenced by its module.
    let t = P::new();
    let source = |body: &str, fields: &str| {
        format!("typedef struct Pair {{ {fields} }} Pair;\nPair pair;\nint entry(void){{{body}}}\n")
    };
    let o = cv(&t, "entry.c", &source("return pair.a;", "int a;"));
    link(&t, &o, &[]);
    // Unchanged types: the rebuilt module carries its references.
    cv(&t, "entry.c", &source("return pair.a + 1;", "int a;"));
    assert_patched(&link(&t, &o, &[]), "code-only edit");
    equal_to_scratch(&t, &o, &[]);
    // A changed type must not reuse the old global record.
    cv(
        &t,
        "entry.c",
        &source("return pair.a + pair.b;", "int a; int b;"),
    );
    link(&t, &o, &[]);
    equal_to_scratch(&t, &o, &[]);
}

#[test]
fn function_size_drift_without_debug_metadata_patches_within_slot() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(int x){return x*3+7;}");
    link(&t, &o, &["/debug:none"]);
    t.cc("entry.c", "int entry(int x){return (x*3+7) ^ 19;}");
    assert_patched(&link(&t, &o, &["/debug:none"]), "");
    let bytes = read(&t, "app.exe");
    drop_cache(&t);
    link(&t, &o, &["/debug:none"]);
    assert_eq!(read(&t, "app.exe"), bytes);
}

#[test]
fn corrupted_patch_and_replaced_pdb_force_safe_full_link() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(void){return 42;}");
    link(&t, &o, &[]);
    let path = t.path("app.pdb");
    let mtime = fs::metadata(&path).unwrap().modified().unwrap();
    let bytes = fs::read(&path).unwrap();
    fs::rename(&path, t.path("previous.pdb")).unwrap();
    fs::write(&path, &bytes).unwrap();
    set_mtime(&path, mtime);
    assert!(!null(&link(&t, &o, &[])));
    for broken in [vec![], b"BPEPAT01".to_vec(), vec![0xff; 300]] {
        fs::write(t.path("app.exe.bald-cache.pe-patch"), broken).unwrap();
        t.cc("entry.c", "int entry(void){return 43;}");
        assert!(!patched(&link(&t, &o, &[])));
        drop_cache(&t);
        t.cc("entry.c", "int entry(void){return 42;}");
        link(&t, &o, &[]);
    }
}

#[test]
fn null_and_patch_keep_dependency_reports() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(void){return 42;}");
    let option = format!("--dependency-file={}", t.path("app.d").display());
    link(&t, &o, &[&option]);
    let before = read(&t, "app.d");
    assert!(null(&link(&t, &o, &[&option])));
    assert_eq!(read(&t, "app.d"), before);
    t.cc("entry.c", "int entry(void){return 43;}");
    link(&t, &o, &[&option]);
    assert_eq!(read(&t, "app.d"), before);
}

#[test]
fn arm64_fixed_size_edit_matches_fresh_pdb_and_image() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc_arm64("entry.c", "int entry(void){return 42;}");
    link(&t, &o, &["/machine:arm64"]);
    t.cc_arm64("entry.c", "int entry(void){return 43;}");
    assert_patched(&link(&t, &o, &["/machine:arm64"]), "");
    equal_to_scratch(&t, &o, &["/machine:arm64"]);
}

#[test]
fn relocating_code_preserves_applied_addresses_and_rejects_target_changes() {
    if !tools() {
        return;
    }
    let t = P::new();
    let source = |value: i32, target: &str| {
        format!(
            ".text\n.globl entry\nentry:\n leaq {target}(%rip), %rcx\n .fill 32,1,0x90\n movl ${value},%eax\n retq\n.data\nfirst: .quad 10\nsecond: .quad 20\n"
        )
    };
    let o = t.cc("entry.s", &source(42, "first"));
    link(&t, &o, &[]);
    t.cc("entry.s", &source(43, "first"));
    assert_patched(&link(&t, &o, &[]), "");
    equal_to_scratch(&t, &o, &[]);
    t.cc("entry.s", &source(44, "second"));
    assert!(!patched(&link(&t, &o, &[])));
    assert_exit(&t, 44);
}

#[test]
fn data_that_controls_load_config_header_requires_full_relink() {
    if !tools() {
        return;
    }
    let t = P::new();
    let source = |size| {
        format!(
            "struct Config {{ unsigned size; unsigned bytes[7]; }}; struct Config _load_config_used = {{ {size}, {{0}} }}; int entry(void){{return 0;}}"
        )
    };
    let o = t.cc("entry.c", &source(16));
    link(&t, &o, &[]);
    t.cc("entry.c", &source(24));
    assert!(!patched(&link(&t, &o, &[])));
    equal_to_scratch(&t, &o, &[]);
}

#[test]
fn codeview_edits_and_fallbacks_match_scratch() {
    if !tools() {
        return;
    }
    for target in [X64, ARM64] {
        let t = P::new();
        let peer = t.cc_target(target, "peer.c", "int peer(void){return 39;}");
        let extra = [peer.to_str().unwrap()];
        let compile = |text: &str| t.cc_flags(target, "entry.c", text, CODEVIEW_O0);
        let initial = if target == ARM64 {
            "int peer(void); int entry(void){int value=peer();return value+3;}"
        } else {
            "int peer(void); int entry(void){return peer()+3;}"
        };
        let object = compile(initial);
        link(&t, &object, &extra);
        for source in [
            "int peer(void);\nint entry(void){\n int value=peer();\n return value+4;\n}\n",
            "int peer(void);\nint entry(void){\n struct Pair {int a;};\n struct Pair value={peer()};\n return value.a+5;\n}\n",
            initial,
        ] {
            compile(source);
            assert!(!null(&link(&t, &object, &extra)));
            equal_to_scratch(&t, &object, &extra);
        }
        if target == X64 {
            assert_exit(&t, 42);
        }
    }
}

#[test]
fn moved_and_added_relocations_rebuild_base_relocation_table() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = t.cc("peer.c", "int peer(void){return 1;}");
    let extra = [peer.to_str().unwrap()];
    let compile = |padding, second| {
        t.cc(
            "entry.s",
            &format!(
                ".text\n.globl entry\nentry:\n .fill {padding},1,0x90\n leaq value(%rip),%rcx\n movl (%rcx),%eax\n retq\n.data\nvalue: .long 42\n .quad entry\n {second}\n"
            ),
        )
    };
    let object = compile(2, ".quad 0");
    link(&t, &object, &extra);
    for (padding, second) in [(5, ".quad value"), (2, ".quad entry"), (2, ".quad 0")] {
        compile(padding, second);
        assert_full(&link(&t, &object, &extra), second);
        equal_to_scratch(&t, &object, &extra);
    }
    assert_exit(&t, 42);
}

#[test]
fn pdb_stream_growth_and_shrink_leave_no_stale_pages() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = t.cc("peer.c", "int peer(void){return 1;}");
    let extra = [peer.to_str().unwrap()];
    let compile = |fields: usize| {
        let members = (0..fields)
            .map(|i| format!("int field{i};"))
            .collect::<String>();
        cv(
            &t,
            "entry.c",
            &format!(
                "struct Big {{{members}}}; int entry(void){{struct Big *value=0;return value==0?42:43;}}"
            ),
        )
    };
    let object = compile(1);
    link(&t, &object, &extra);
    let small = pdb_len(&t);
    compile(1000);
    assert_patched(&link(&t, &object, &extra), "grow");
    assert!(pdb_len(&t) > small);
    equal_to_scratch(&t, &object, &extra);
    compile(1);
    assert_patched(&link(&t, &object, &extra), "shrink");
    assert_eq!(pdb_len(&t), small);
    equal_to_scratch(&t, &object, &extra);
}

#[test]
fn unwind_code_growth_updates_sorted_exception_records() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = t.cc("peer.c", "int peer(void){return 1;}");
    let extra = [peer.to_str().unwrap()];
    let compile = |grow| {
        let names = if grow {
            &["rbx", "rsi", "rdi", "r12", "r13"][..]
        } else {
            &["rbx", "rsi", "rdi"][..]
        };
        let push = names
            .iter()
            .map(|r| format!("pushq %{r}\n.seh_pushreg %{r}\n"))
            .collect::<String>();
        let pop = names
            .iter()
            .rev()
            .map(|r| format!("popq %{r}\n"))
            .collect::<String>();
        t.cc(
            "entry.s",
            &format!(
                ".text\n.globl entry\n.seh_proc entry\nentry:\n{push}subq $32,%rsp\n.seh_stackalloc 32\n.seh_endprologue\nmovl $42,%eax\naddq $32,%rsp\n{pop}retq\n.seh_endproc\n"
            ),
        )
    };
    let object = compile(false);
    link(&t, &object, &extra);
    for grow in [true, false] {
        compile(grow);
        assert_patched(&link(&t, &object, &extra), &format!("grow={grow}"));
        equal_to_scratch(&t, &object, &extra);
        assert_exit(&t, 42);
    }
}

#[test]
fn merged_data_uses_destination_code_padding_after_incremental_edits() {
    if !tools() {
        return;
    }
    for target in [X64, ARM64] {
        for debug in [false, true] {
            let t = P::new();
            let peer = t.cc_target(target, "peer.c", "int peer(void){return 1;}");
            let extra = [peer.to_str().unwrap(), "/merge:.rdata=.text"];
            let compile = |n| {
                t.cc_flags(
                    target,
                    "entry.c",
                    &format!("const int value={n};int entry(void){{return value;}}"),
                    if debug { &["-g", "-gcodeview"] } else { &[] },
                )
            };
            let object = compile(42);
            link(&t, &object, &extra);
            compile(43);
            assert_patched(
                &link(&t, &object, &extra),
                &format!("{target} debug={debug}"),
            );
            equal_to_scratch(&t, &object, &extra);
        }
    }
}

#[test]
fn fixed_codeview_lines_and_checksums_patch_without_rebuilding_pdb() {
    if !tools() {
        return;
    }
    for target in [X64, ARM64] {
        let t = P::new();
        let compile = |n, lines| {
            t.cc_flags(
                target,
                "entry.c",
                &format!("{}int entry(void){{return {n};}}\n", "\n".repeat(lines)),
                &["-g", "-gcodeview"],
            )
        };
        let object = compile(42, 0);
        link(&t, &object, &[]);
        for (n, lines) in [(43, 3), (42, 0), (42, 7)] {
            compile(n, lines);
            assert_patched(&link(&t, &object, &[]), target);
            equal_to_scratch(&t, &object, &[]);
        }
    }
}

#[test]
fn large_line_patch_crosses_pdb_pages_and_rejects_corrupt_predecessor() {
    if !tools() {
        return;
    }
    let t = P::new();
    let body = (0..700)
        .map(|n| format!("v += {};\n", n % 7))
        .collect::<String>();
    let compile = |lines| {
        cv(
            &t,
            "entry.c",
            &format!(
                "{}int entry(void){{volatile int v=0;\n{body}return v;}}\n",
                "\n".repeat(lines)
            ),
        )
    };
    let object = compile(0);
    link(&t, &object, &[]);
    let before = read(&t, "app.pdb");
    compile(5);
    assert_patched(&link(&t, &object, &[]), "");
    let after = read(&t, "app.pdb");
    assert!(before.iter().zip(&after).filter(|(a, b)| a != b).count() > 700);
    equal_to_scratch(&t, &object, &[]);
    // Preserve identity and mtime so the range proof itself must catch damage.
    let at = before
        .iter()
        .zip(&after)
        .rposition(|(a, b)| a != b)
        .unwrap();
    let path = t.path("app.pdb");
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let mut corrupted = after;
    corrupted[at] ^= 0x80;
    fs::write(&path, corrupted).unwrap();
    set_mtime(&path, modified);
    compile(0);
    assert_full(&link(&t, &object, &[]), "corrupt predecessor");
    equal_to_scratch(&t, &object, &[]);
}

#[test]
fn archive_member_edits_patch_while_selection_is_unchanged() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = |value: u32| t.cc("peer.c", &format!("int peer(void){{return {value};}}"));
    let unused = |value: u32| t.cc("unused.c", &format!("int unused(void){{return {value};}}"));
    let archive = t.llvm_ar("peer.lib", &[&peer(39), &unused(1)]);
    let compile = |src: &str| t.cc_flags(X64, "entry(member).c", src, &["-g", "-gcodeview"]);
    let object = compile("int peer(void);int entry(void){return peer()+3;}");
    let extra = [archive.to_str().unwrap()];
    link(&t, &object, &extra);
    assert_exit(&t, 42);
    // Keep code and all resolution metadata identical; only source checksum changes.
    compile("int peer(void);int entry(void){return peer()+3;} /* edit */");
    assert_patched(&link(&t, &object, &extra), "checksum edit");
    equal_to_scratch(&t, &object, &extra);
    // A linked member's first edit links in full and records it in detail;
    // its next edit patches.
    t.llvm_ar("peer.lib", &[&peer(40)]);
    let out = link(&t, &object, &extra);
    assert_full(&out, "first member edit");
    assert!(
        stderr(&out).contains("peer.lib(peer.obj) has no patch record yet"),
        "{}",
        stderr(&out)
    );
    assert_exit(&t, 43);
    equal_to_scratch(&t, &object, &extra);
    t.llvm_ar("peer.lib", &[&peer(41)]);
    assert_patched(&link(&t, &object, &extra), "linked member edit");
    assert_exit(&t, 44);
    equal_to_scratch(&t, &object, &extra);
    // A member the link left out changes without changing the index.
    t.llvm_ar("peer.lib", &[&unused(2)]);
    assert_patched(&link(&t, &object, &extra), "unlinked member edit");
    equal_to_scratch(&t, &object, &extra);
    // A new member could now be selected.
    let extra_member = t.cc("extra.c", "int extra(void){return 5;}");
    t.llvm_ar("peer.lib", &[&extra_member]);
    let out = link(&t, &object, &extra);
    assert_full(&out, "new archive member");
    assert!(
        stderr(&out).contains("may now select different members"),
        "{}",
        stderr(&out)
    );
    equal_to_scratch(&t, &object, &extra);
}

#[test]
fn exact_match_debug_comdats_remain_protected() {
    if !tools() {
        return;
    }
    let t = P::new();
    let compile = |checksum| {
        t.cc(
            "entry.s",
            &format!(
                ".text\n.globl entry\nentry: movl $42,%eax\nretq\n.section .debug$S,\"dr\",same_contents,debug_key\n.globl debug_key\ndebug_key:\n.long 4,0xf4,8,0\n.byte 1,1,{checksum},0\n"
            ),
        )
    };
    let object = compile(42);
    link(&t, &object, &[]);
    compile(43);
    assert_full(&link(&t, &object, &[]), "");
    equal_to_scratch(&t, &object, &[]);
}

#[test]
fn function_growth_repairs_pdb_sizes_and_reuses_slots() {
    if !tools() {
        return;
    }
    for target in [X64, ARM64] {
        let t = P::new();
        let compile = |n| {
            t.cc_flags(
                target,
                "entry.c",
                &format!(
                    "int entry(void){{volatile int value=42;\n{}return value;}}\n",
                    "value+=1;\n".repeat(n)
                ),
                CODEVIEW_O0,
            )
        };
        let object = compile(14);
        link(&t, &object, &[]);
        for n in [15, 14, 15] {
            compile(n);
            assert_patched(&link(&t, &object, &[]), target);
            if target == X64 {
                assert_exit(&t, 42 + n as i32);
            }
        }
        equal_to_scratch(&t, &object, &[]);
    }
}

#[test]
fn unique_type_payload_edits_keep_indices_and_rebuild_hash_streams() {
    if !tools() {
        return;
    }
    let t = P::new();
    let compile = |kind, name| {
        cv(
            &t,
            "entry.c",
            &format!(
                "struct Box {{{kind} {name};}};int entry(void){{struct Box volatile box={{42}};return 42;}}"
            ),
        )
    };
    let object = compile("int", "value");
    link(&t, &object, &[]);
    for (kind, name) in [
        ("unsigned", "value"),
        ("unsigned", "value_with_a_much_longer_name"),
        ("int", "value"),
    ] {
        compile(kind, name);
        assert_patched(&link(&t, &object, &[]), &format!("{kind}/{name}"));
    }
    equal_to_scratch(&t, &object, &[]);
}

#[test]
fn growing_module_streams_repack_msf_pages() {
    if !tools() {
        return;
    }
    let t = P::new();
    let compile = |n| {
        cv(
            &t,
            "entry.c",
            &format!(
                "int entry(void){{volatile int value=42;\n{}return value;}}\n",
                "value+=1;\n".repeat(n)
            ),
        )
    };
    let extra = ["/pdbpagesize:512"];
    let object = compile(1100);
    link(&t, &object, &extra);
    let before = pdb_len(&t);
    compile(1400);
    assert_patched(&link(&t, &object, &extra), "grow");
    assert!(pdb_len(&t) > before);
    equal_to_scratch(&t, &object, &extra);
    compile(1100);
    assert_patched(&link(&t, &object, &extra), "shrink");
    assert_eq!(pdb_len(&t), before);
    equal_to_scratch(&t, &object, &extra);
}

#[test]
fn shared_type_payload_changes_fall_back() {
    if !tools() {
        return;
    }
    let t = P::new();
    let compile = |kind| {
        cv(
            &t,
            "entry.c",
            &format!(
                "struct Box {{{kind} value;}};int peer(void);int entry(void){{struct Box volatile box={{42}};return peer();}}"
            ),
        )
    };
    let peer = cv(
        &t,
        "peer.c",
        "struct Box {int value;};int peer(void){struct Box volatile box={42};return box.value;}",
    );
    let extra = [peer.to_str().unwrap()];
    let object = compile("int");
    link(&t, &object, &extra);
    compile("unsigned");
    assert_full(&link(&t, &object, &extra), "");
    equal_to_scratch(&t, &object, &extra);
}

#[test]
fn moved_calls_and_procedure_references_match_scratch() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = t.cc("peer.c", "int peer(void){return 42;}");
    let extra = [peer.to_str().unwrap()];
    let compile = |n| {
        t.cc_flags(
            X64,
            "entry.c",
            &format!(
                "int peer(void);int entry(void){{volatile int value=0;\n{}return value+peer();}}\nint last(void){{return peer();}}",
                "value+=1;\n".repeat(n)
            ),
            &["-g", "-gcodeview", "-O0", "-ffunction-sections"],
        )
    };
    let object = compile(8);
    link(&t, &object, &extra);
    for n in [9, 8] {
        compile(n);
        assert_patched(&link(&t, &object, &extra), &n.to_string());
        assert_exit(&t, 42 + n as i32);
    }
    equal_to_scratch(&t, &object, &extra);
}

#[test]
fn module_rebuild_and_direct_c13_edits_share_one_transaction() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = |name| {
        cv(
            &t,
            "entry.c",
            &format!(
                "struct Box {{int {name};}};int peer(void);int entry(void){{struct Box volatile box={{42}};return peer();}}"
            ),
        )
    };
    let peer = |prefix| {
        cv(
            &t,
            "peer.c",
            &format!("{prefix}int peer(void){{return 42;}}"),
        )
    };
    let object = entry("value");
    let helper = peer("");
    let extra = [helper.to_str().unwrap()];
    link(&t, &object, &extra);
    for (name, prefix) in [
        ("other", "/* checksum */"),
        ("longer_member_name", ""),
        ("value", "/* again */"),
    ] {
        entry(name);
        peer(prefix);
        assert_patched(&link(&t, &object, &extra), name);
    }
    equal_to_scratch(&t, &object, &extra);
}

#[test]
fn additional_calls_reuse_retained_bindings_and_preserve_gc_edges() {
    if !tools() {
        return;
    }
    for target in [X64, ARM64] {
        let t = P::new();
        let peer = t.cc_target(
            target,
            "peer.c",
            "int peer(void){return 42;}int other(void){return 3;}",
        );
        let extra = [
            peer.to_str().unwrap(),
            "/include:keeper",
            "/pdbaltpath:app.pdb",
        ];
        let compile = |first: &str, more: &str| {
            t.cc_flags(
                target,
                "entry.c",
                &format!(
                    "int peer(void);int other(void);int keeper(void){{return other();}}int entry(void){{volatile int value={first};{} {more} return value;}}",
                    "value+=1;".repeat(14)
                ),
                &["-g", "-gcodeview", "-O0", "-ffunction-sections"],
            )
        };
        let object = compile("peer()", "");
        link(&t, &object, &extra);
        for (more, expected) in [("value+=peer();", 98), ("value+=other();", 59), ("", 56)] {
            compile("peer()", more);
            assert_patched(&link(&t, &object, &extra), &format!("{target}/{more}"));
            equal_to_scratch_retained(&t, &object, &extra);
            if target == X64 {
                assert_exit(&t, expected);
            }
        }
        compile("42", "value+=other();");
        assert_full(
            &link(&t, &object, &extra),
            "removing an original GC edge must fall back",
        );
        equal_to_scratch_retained(&t, &object, &extra);
    }
}

#[test]
fn new_local_type_graphs_grow_and_shrink_without_renumbering_other_modules() {
    if !tools() {
        return;
    }
    let t = P::new();
    let compile = |fields: usize| {
        let source = if fields == 0 {
            "int entry(void){volatile int value=42;return value;}".to_owned()
        } else {
            format!(
                "int entry(void){{struct Local {{int first;{} }}; volatile struct Local value;value.first=42;return value.first;}}",
                if fields == 1 { "" } else { "int second;" }
            )
        };
        cv(&t, "entry.c", &source)
    };
    let extra = ["/pdbaltpath:app.pdb"];
    let object = compile(0);
    link(&t, &object, &extra);
    for fields in [1, 2, 1, 0] {
        compile(fields);
        assert_patched(&link(&t, &object, &extra), &fields.to_string());
        equal_to_scratch_retained(&t, &object, &extra);
        assert_exit(&t, 42);
    }
}

#[test]
fn new_types_reuse_prefixes_and_reindex_later_modules() {
    if !tools() {
        return;
    }
    for early in [false, true] {
        let t = P::new();
        let peer = cv(
            &t,
            "peer.c",
            "int peer(void){struct Peer {double d;};struct Peer *p=0;return p==0;}",
        );
        let compile = |ty: &str| cv(&t, "entry.c", &format!("int entry(void){{{ty}return 42;}}"));
        let entry = compile("int *value=0;");
        let (object, other) = if early {
            (&entry, &peer)
        } else {
            (&peer, &entry)
        };
        let extra = [
            other.to_str().unwrap(),
            "/pdbaltpath:app.pdb",
            "/include:peer",
        ];
        link(&t, object, &extra);
        for ty in [
            "struct Local {int field;};struct Local *value=0;",
            "int *value=0;",
        ] {
            compile(ty);
            assert_patched(&link(&t, object, &extra), &format!("early={early}"));
            equal_to_scratch_retained(&t, object, &extra);
        }
    }
}

#[test]
fn large_type_baselines_survive_repeated_reindexed_patches() {
    if !tools() {
        return;
    }
    let t = P::new();
    let fields: String = (0..512).map(|i| format!("int field_{i};")).collect();
    let compile = |extra: &str| {
        cv(
            &t,
            "entry.c",
            &format!(
                "struct Baseline {{{fields}}};int entry(void){{\
                 struct Baseline *baseline=0;int *stable=0;{extra}return 42;}}"
            ),
        )
    };
    let entry = compile("int *added=0;");
    let data = fs::read(&entry).unwrap();
    let object = bald_coff::CoffObject::parse("entry.obj", &data).unwrap();
    let types = object
        .sections
        .iter()
        .find(|section| object.section_name(section) == b".debug$T")
        .unwrap();
    // The recorded baseline includes these raw types, so replay's history
    // exceeds the direct serializer's 4 KiB base threshold.
    assert!(object.section_data(types).len() >= 4096);
    let peer = cv(
        &t,
        "peer.c",
        "int peer(void){struct Peer {double field;};struct Peer *p=0;return p==0;}",
    );
    let args = [
        peer.to_str().unwrap(),
        "/include:peer",
        "/pdbaltpath:app.pdb",
    ];
    link(&t, &entry, &args);
    for extra in [
        "struct Added {int first;};struct Added *added=0;",
        "struct Added {int first;int second;};struct Added *added=0;",
        "int *added=0;",
        "struct Added {int first;};struct Added *added=0;",
    ] {
        compile(extra);
        assert_patched(&link(&t, &entry, &args), "large baseline type replay");
        equal_to_scratch_retained(&t, &entry, &args);
    }
}

#[test]
fn acquiring_prefix_types_retires_other_modules_private_type_proofs() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = |kind: &str, result: usize| {
        cv(
            &t,
            "peer.c",
            &format!(
                "struct Box {{{kind} value;}};int peer(void){{struct Box volatile box={{42}};return {result};}}"
            ),
        )
    };
    let entry = |ty: &str| {
        cv(
            &t,
            "entry.c",
            &format!("int entry(void){{{ty} *value=0;return 42;}}"),
        )
    };
    let first = peer("int", 42);
    let last = entry("int");
    let extra = [
        last.to_str().unwrap(),
        "/include:peer",
        "/pdbaltpath:app.pdb",
    ];
    link(&t, &first, &extra);
    entry("struct Box {int value;}");
    assert_patched(&link(&t, &first, &extra), "entry acquires Box");
    equal_to_scratch_retained(&t, &first, &extra);
    // Code-only changes still reuse the now-conservative type map.
    peer("int", 43);
    assert_patched(&link(&t, &first, &extra), "code-only peer edit");
    equal_to_scratch_retained(&t, &first, &extra);
    // peer's formerly private type is now shared with entry, so changing it must fall back.
    peer("unsigned", 43);
    assert_full(&link(&t, &first, &extra), "shared type edit");
    equal_to_scratch_retained(&t, &first, &extra);
}

#[test]
fn added_types_reindex_later_modules_and_restore_the_original_order() {
    if !tools() {
        return;
    }
    for reuse_later in [false, true] {
        let t = P::new();
        let compile_entry = |extra: &str| {
            cv(
                &t,
                "entry.c",
                &format!("int entry(void){{int *stable=0;{extra}return 42;}}"),
            )
        };
        let compile_peer = |ty: &str, result: usize| {
            cv(
                &t,
                "peer.c",
                &format!(
                    "struct Peer {{{ty} field;}};struct Peer retained={{42}};int peer(void){{volatile unsigned int *p=0;return {result};}}"
                ),
            )
        };
        let entry = compile_entry("");
        let peer = compile_peer("double", 42);
        let args = [
            peer.to_str().unwrap(),
            "/include:peer",
            "/include:retained",
            "/pdbaltpath:app.pdb",
            "/pdbpagesize:512",
        ];
        link(&t, &entry, &args);
        let additions = if reuse_later {
            [
                "volatile unsigned int *added=0;",
                "volatile unsigned long long *added=0;",
            ]
        } else {
            [
                "struct Local {int first;};struct Local *added=0;",
                "struct Local {int first;int second;};struct Local *added=0;",
            ]
        };
        for (step, extra) in [additions[0], additions[1], additions[0], "", additions[0]]
            .into_iter()
            .enumerate()
        {
            compile_entry(extra);
            if step == 0 {
                compile_peer("double", 43);
            }
            assert_patched(
                &link(&t, &entry, &args),
                &format!("reuse={reuse_later}, edit={extra}"),
            );
            equal_to_scratch_retained(&t, &entry, &args);
            assert_exit(&t, 42);
        }
        if !reuse_later {
            // Push the global type/hash streams across MSF pages, then shrink back.
            let before = pdb_len(&t);
            let fields = (0..512)
                .map(|i| format!("int field_{i};"))
                .collect::<String>();
            compile_entry(&format!("struct Large {{{fields}}};struct Large *added=0;"));
            assert_patched(&link(&t, &entry, &args), "large type");
            assert!(pdb_len(&t) > before);
            equal_to_scratch_retained(&t, &entry, &args);
            compile_entry(additions[0]);
            assert_patched(&link(&t, &entry, &args), "large type removed");
            assert_eq!(pdb_len(&t), before);
            equal_to_scratch_retained(&t, &entry, &args);
        }
        compile_peer("double", 44);
        assert_patched(&link(&t, &entry, &args), "peer code edit");
        equal_to_scratch_retained(&t, &entry, &args);
        // The peer's type allocation/ownership proof was retired.
        compile_peer("long long", 44);
        assert_full(&link(&t, &entry, &args), "peer type edit");
        equal_to_scratch_retained(&t, &entry, &args);
    }
}

#[test]
fn new_inlinee_ids_repair_later_module_symbols_and_inlinee_lines() {
    if !tools() {
        return;
    }
    let t = P::new();
    let debug_o2 = ["-g", "-gcodeview", "-O2"];
    let compile = |call: bool| {
        t.cc_flags(
            X64,
            "entry.c",
            &format!(
                "static __forceinline int added(int v){{return v+3;}} int entry(void){{volatile int value=42;{}return value;}}",
                if call { "value=added(value);" } else { "" }
            ),
            &debug_o2,
        )
    };
    let entry = compile(false);
    let peer = t.cc_flags(
        X64,
        "peer.c",
        "static __forceinline int twice(int v){return v*2;} int peer(int v){return twice(v)+1;}",
        &debug_o2,
    );
    let args = [
        peer.to_str().unwrap(),
        "/include:peer",
        "/pdbaltpath:app.pdb",
    ];
    link(&t, &entry, &args);
    for call in [true, false, true, false] {
        compile(call);
        assert_patched(&link(&t, &entry, &args), &format!("call={call}"));
        equal_to_scratch_retained(&t, &entry, &args);
        assert_exit(&t, if call { 45 } else { 42 });
    }
}

/// The `/MANIFESTINPUT` merger's result is kept beside the cache, so an
/// unchanged relink stays a null link, and a changed manifest reaches the image.
#[test]
fn merged_manifests_keep_null_links() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc("entry.c", "int entry(void){return 42;}");
    let manifest = t.path("app.manifest");
    let write = |name: &str| {
        std::fs::write(
            &manifest,
            format!(r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><dependency><dependentAssembly><assemblyIdentity type="win32" name="{name}" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency></assembly>"#),
        )
        .unwrap();
    };
    write("Microsoft.Windows.Common-Controls");
    let extra = [
        "/MANIFEST:EMBED".to_owned(),
        format!("/MANIFESTINPUT:{}", manifest.display()),
    ];
    let extra: Vec<_> = extra.iter().map(String::as_str).collect();
    assert_full(&link(&t, &object, &extra), "first link");
    assert!(null(&link(&t, &object, &extra)));
    write("Example.Replacement");
    assert_full(&link(&t, &object, &extra), "edited manifest");
    let resource = pe_section_bytes(&t.path("app.exe"), b".rsrc");
    let xml = String::from_utf8_lossy(&resource);
    assert!(xml.contains("Example.Replacement"), "{xml}");
    assert!(!xml.contains("Common-Controls"), "{xml}");
    assert!(null(&link(&t, &object, &extra)));
}

/// rustc deletes the image and its PDB before every link. On Windows the
/// copies kept beside the cache take their place, so the relink still
/// null-links or patches; elsewhere it links in full.
#[test]
fn deleted_outputs_are_restored_from_the_kept_copies() {
    if !tools() {
        return;
    }
    let t = P::new();
    let source = |value: u32| format!("int entry(void){{return {value};}}");
    let object = cv(&t, "entry.c", &source(42));
    link(&t, &object, &[]);
    let remove = || {
        fs::remove_file(t.path("app.exe")).unwrap();
        fs::remove_file(t.path("app.pdb")).unwrap();
    };
    remove();
    let out = link(&t, &object, &[]);
    assert_eq!(null(&out), cfg!(windows), "{}", stderr(&out));
    assert_exit(&t, 42);
    cv(&t, "entry.c", &source(43));
    remove();
    let out = link(&t, &object, &[]);
    assert_eq!(patched(&out), cfg!(windows), "{}", stderr(&out));
    assert_exit(&t, 43);
    equal_to_scratch(&t, &object, &[]);
}

/// rustc passes `symbols.o` from a fresh `rustcXXXXXX` directory on every
/// link. It keeps one stable name, so relinks still null-link and patch.
#[test]
fn rustc_temporary_symbols_object_keeps_relinks_incremental() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = |value: u32| {
        cv(
            &t,
            "entry.c",
            &format!("int peer(void);int entry(void){{return peer()+{value};}}"),
        )
    };
    let object = entry(3);
    let symbols = |dir: &str| {
        fs::create_dir_all(t.path(dir)).unwrap();
        let built = t.cc("symbols.c", "int peer(void){return 39;}");
        let moved = t.path(&format!("{dir}/symbols.o"));
        fs::rename(&built, &moved).unwrap();
        moved
    };
    let first = symbols("rustcAb12Cd");
    link(&t, &object, &[first.to_str().unwrap()]);
    fs::remove_dir_all(t.path("rustcAb12Cd")).unwrap();
    let second = symbols("rustcZz98Yx");
    let out = link(&t, &object, &[second.to_str().unwrap()]);
    // A rebuilt symbols.o may differ in its timestamp only; it then patches.
    assert!(null(&out) || patched(&out), "{}", stderr(&out));
    assert_exit(&t, 42);
    fs::remove_dir_all(t.path("rustcZz98Yx")).unwrap();
    let third = symbols("rustcQq11Ww");
    entry(4);
    let out = link(&t, &object, &[third.to_str().unwrap()]);
    assert_patched(&out, "edit beside a moved symbols object");
    assert_exit(&t, 43);
    equal_to_scratch(&t, &object, &[third.to_str().unwrap()]);
}

/// An incremental link without a PDB, so the re-placing patch may apply.
fn link_nopdb(t: &P, objects: &[&Path]) -> Output {
    let out = link_nopdb_output(t, objects);
    assert_ok(&out);
    out
}

fn nopdb_command(t: &P, objects: &[&Path]) -> Command {
    let mut command = Command::new(bald_executable());
    command
        .args([
            "--no-fork",
            "--stats",
            "/incremental",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!("/out:{}", t.path("app.exe").display()))
        .args(objects)
        .env_remove("BALD_CACHE");
    command
}

fn link_nopdb_output(t: &P, objects: &[&Path]) -> Output {
    nopdb_command(t, objects).output().unwrap()
}

/// A function that outgrows its slot moves to the reserve, and its old
/// address becomes a jump, so callers in unchanged objects still reach it.
#[test]
fn re_placed_functions_keep_their_old_address_through_a_jump() {
    if !tools() {
        return;
    }
    let t = P::new();
    // The unchanged object takes helper's address: the pointer must still
    // reach it after it moves.
    let entry = t.cc_flags(
        X64,
        "entry.c",
        "int helper(void);static int (*volatile const p)(void)=helper;int entry(void){return p()+1;}",
        &["-O0"],
    );
    let helper = |body: &str| t.cc_flags(X64, "helper.c", body, &["-O0"]);
    // Read-only data from the start, so the image has an .rdata to grow.
    let small = helper("static const char*const s0=\"x\";int helper(void){return 41+(s0[0]-'x');}");
    link_nopdb(&t, &[&entry, &small]);
    assert_exit(&t, 42);
    let grown = helper(
        "int helper(void){volatile int x=0;for(int i=0;i<10;i++){x+=i;x^=i*3;x-=i/2;}return 41+(x&0);}",
    );
    let out = link_nopdb(&t, &[&entry, &grown]);
    assert_patched(&out, "grown function");
    assert!(
        stderr(&out).contains("re-placing") || patched(&out),
        "{}",
        stderr(&out)
    );
    assert_exit(&t, 42);
    // New code, new string data and a new function: all only the changed
    // object references.
    let more = helper(
        "static const char*const s=\"a string literal the old object lacked\";\
         static int extra(int v){return v+(s[0]=='a');}\
         static int (*volatile const table[])(int)={extra};\
         int helper(void){return table[0](40)+1;}",
    );
    assert_patched(&link_nopdb(&t, &[&entry, &more]), "new sections");
    assert_exit(&t, 43);
    // The new pointer table is relocated at load time, and every function
    // keeps an unwind record in the sorted exception table.
    let relocs = readobj(&["--coff-basereloc"], &t.path("app.exe"));
    assert!(relocs.contains("DIR64"), "{relocs}");
    let unwind = readobj(&["--unwind"], &t.path("app.exe"));
    let starts: Vec<u64> = unwind
        .lines()
        .filter_map(|line| line.trim().strip_prefix("StartAddress: "))
        .filter_map(|v| {
            u64::from_str_radix(
                v.split_whitespace()
                    .last()?
                    .trim_start_matches('(')
                    .trim_start_matches("0x")
                    .trim_end_matches(')'),
                16,
            )
            .ok()
        })
        .collect();
    // The exception directory, not the section, bounds the table: its
    // reserve follows the records.
    let headers = readobj(&["--file-headers"], &t.path("app.exe"));
    let size = headers
        .lines()
        .find_map(|line| line.trim().strip_prefix("ExceptionTableSize: 0x"))
        .and_then(|v| usize::from_str_radix(v, 16).ok())
        .unwrap();
    let starts = &starts[..size / 12];
    assert!(starts.len() >= 2 && starts.is_sorted(), "{starts:x?}");
    // Shrinking back fits the old slot again.
    let small = helper("static const char*const s0=\"x\";int helper(void){return 41+(s0[0]-'x');}");
    assert_patched(&link_nopdb(&t, &[&entry, &small]), "shrunk");
    assert_exit(&t, 42);
}

fn pdbutil(args: &[&str], pdb: &Path) -> String {
    let out = Command::new("llvm-pdbutil")
        .args(args)
        .arg(pdb)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The image's and PDB's GUIDs agree, and the whole PDB reads back.
fn assert_pdb_matches(t: &P) {
    let pdb = t.path("app.pdb");
    pdbutil(&["dump", "-all"], &pdb);
    let summary = pdbutil(&["dump", "-summary"], &pdb);
    let guid = summary
        .lines()
        .find_map(|line| line.trim().strip_prefix("GUID: "))
        .unwrap()
        .trim_matches(['{', '}'])
        .to_ascii_lowercase()
        .replace('-', "");
    let directory = readobj(&["--coff-debug-directory"], &t.path("app.exe"));
    let image_guid = directory
        .lines()
        .find_map(|line| line.trim().strip_prefix("PDBGUID: "))
        .unwrap()
        .trim_matches(['(', ')', '{', '}'])
        .to_ascii_lowercase();
    // Older readobj prints the bytes, where a GUID's first three fields are
    // little-endian; newer readobj prints the GUID itself.
    let b: Vec<&str> = image_guid.split_whitespace().collect();
    let image_guid = if b.len() == 16 {
        let order = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
        order.iter().map(|&i| b[i]).collect::<String>()
    } else {
        image_guid.replace('-', "")
    };
    assert_eq!(guid, image_guid, "{summary}\n{directory}");
}

/// Re-placed objects bring their PDB modules, contributions and procedure
/// references along, and the image and PDB stay paired.
#[test]
fn re_placed_objects_update_the_pdb() {
    if !tools() || !has("llvm-pdbutil") {
        return;
    }
    let t = P::new();
    let entry = cv(
        &t,
        "entry.c",
        "int helper(void);static int (*volatile const p)(void)=helper;int entry(void){return p()+1;}",
    );
    let helper = |body: &str| cv(&t, "helper.c", body);
    let small = helper("static const char*const s0=\"x\";int helper(void){return 41+(s0[0]-'x');}");
    let extra = [entry.to_str().unwrap()];
    let link = link_replacing;
    link(&t, &small, &extra);
    assert_exit(&t, 42);
    let grown = helper(
        "static const char*const s0=\"x\";\
         int helper(void){volatile int x=0;for(int i=0;i<10;i++){x+=i;x^=i*3;x-=i/2;}return 41+(x&0)+(s0[0]-'x');}",
    );
    assert_patched(&link(&t, &grown, &extra), "grown function");
    assert_exit(&t, 42);
    assert_pdb_matches(&t);
    let more = helper(
        "static const char*const s0=\"x\";\
         static int extra_value(int v){return v+(s0[0]=='x');}\
         int helper(void){return extra_value(41);}",
    );
    let out = link(&t, &more, &extra);
    assert_patched(&out, "new function");
    assert_exit(&t, 43);
    assert_pdb_matches(&t);
    let globals = pdbutil(&["dump", "-globals"], &t.path("app.pdb"));
    assert!(
        globals.contains("extra_value") && globals.contains("helper"),
        "{globals}"
    );
}

/// A struct whose layout an edit changes resolves to its new layout after
/// the re-placing patch, as in a fresh PDB: the superseded definition is
/// left a forward reference, and its global S_UDT leaves the globals hash.
#[test]
fn re_placed_types_retire_their_superseded_definitions() {
    if !tools() || !has("llvm-pdbutil") {
        return;
    }
    let t = P::new();
    let entry = cv(
        &t,
        "entry.c",
        "int helper(void);static int (*volatile const p)(void)=helper;int entry(void){return p()+1;}",
    );
    let helper = |fields: &str| {
        cv(
            &t,
            "helper.c",
            &format!(
                "typedef struct Shape {{ {fields} }} Shape;\nShape shape;\n\
                 int helper(void){{ return 41 + (int)sizeof(shape) * 0 + shape.a; }}\n"
            ),
        )
    };
    let extra = [entry.to_str().unwrap()];
    link_replacing(&t, &helper("int a;"), &extra);
    // Each edit supersedes the definition the previous patch appended.
    for (fields, size) in [("int a; double b; long long c;", 24), ("int a; char d;", 8)] {
        let out = link_replacing(&t, &helper(fields), &extra);
        assert_patched(&out, "changed struct layout");
        assert_exit(&t, 42);
        assert_pdb_matches(&t);
        let (definitions, udts) = shape_layouts(&t, size);
        assert_eq!((definitions, udts), (1, 1));
    }
}

/// The PDB's `Shape` definitions all have `size` bytes, as do those its
/// forward references and global S_UDTs name, and its type hashes match
/// its records: the counts of definitions and S_UDTs.
fn shape_layouts(t: &P, size: u32) -> (usize, usize) {
    let pdb = t.path("app.pdb");
    let types = pdbutil(&["dump", "-types"], &pdb);
    // Each LF_STRUCTURE `Shape`: its index, and the line naming its options.
    let lines: Vec<&str> = types.lines().collect();
    let shapes: Vec<(&str, &str)> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains("LF_STRUCTURE") && line.ends_with("`Shape`"))
        .map(|(i, line)| {
            let options = lines[i..].iter().find(|l| l.contains("options:")).unwrap();
            (line.trim().split(' ').next().unwrap(), options.trim())
        })
        .collect();
    let definitions: Vec<&str> = shapes
        .iter()
        .filter(|(_, options)| !options.contains("forward ref"))
        .map(|(index, options)| {
            assert!(options.ends_with(&format!("sizeof {size}")), "{types}");
            *index
        })
        .collect();
    // Every forward reference resolves to a current definition.
    for (_, options) in shapes.iter().filter(|(_, o)| o.contains("forward ref (")) {
        let target = options.split(['>', ')']).nth(1).unwrap().trim();
        assert!(definitions.contains(&target), "{options}\n{types}");
    }
    let globals = pdbutil(&["dump", "-globals"], &pdb);
    let udts: Vec<&str> = globals
        .split("S_UDT [size = 16] `Shape`")
        .skip(1)
        .map(|udt| udt.trim_start().strip_prefix("original type = ").unwrap())
        .map(|udt| udt.split_whitespace().next().unwrap())
        .collect();
    assert!(
        udts.iter().all(|udt| definitions.contains(udt)),
        "{globals}\n{types}"
    );
    // The PDB's hashes stay consistent with its records.
    let extras = pdbutil(&["dump", "-types", "-type-extras"], &pdb);
    assert!(!extras.contains("our hash"), "{extras}");
    (definitions.len(), udts.len())
}

/// A link with precompiled types (LF_PRECOMP and LF_ENDPRECOMP, as MSVC's
/// /Yc and /Yu write them) records no module's type map, but keeps use
/// counts, so it still takes re-placing patches. The first edit of an
/// object keeps its old graph counted; from then on what it stops using
/// retires, and its old S_UDTs always leave the globals.
#[test]
fn precompiled_type_links_take_re_placing_patches() {
    if !tools() || !has("llvm-pdbutil") {
        return;
    }
    let t = P::new();
    let pch = t.cc(
        "pch.s",
        ".text\n.globl pch_anchor\npch_anchor:\nret\n.section .debug$P,\"dr\"\n.long 4\n\
         .short 10, 0x1001\n.long 0x74\n.short 1\n.byte 0xf2, 0xf1\n.short 6, 0x0014\n\
         .long 42\n.short 10, 0x1002\n.long 0x1000, 0x1000c\n",
    );
    let consumer = t.cc(
        "consumer.s",
        ".text\n.globl entry\nentry:\ncall helper\nret\n.section .debug$T,\"dr\"\n.long 4\n\
         .short 2f-1f\n1:\n.short 0x1509\n.long 0x1000, 1, 42\n.asciz \"C:\\\\old\\\\pch.obj\"\n\
         .p2align 2, 0xf1\n2:\n.short 10, 0x1002\n.long 0x1000, 0x1000c\n",
    );
    let helper = |fields: &str, value: u32| {
        cv(
            &t,
            "helper.c",
            &format!(
                "typedef struct Shape {{ {fields} }} Shape;\nShape s;\n\
                 int helper(void){{ return {value} + s.a; }}\n"
            ),
        )
    };
    let extra = [
        consumer.to_str().unwrap(),
        pch.to_str().unwrap(),
        "/pdbaltpath:app.pdb",
    ];
    link_replacing(&t, &helper("int a;", 42), &extra);
    // Each Shape definition's size, and the S_UDTs naming Shape.
    let shapes = || {
        let pdb = t.path("app.pdb");
        let types = pdbutil(&["dump", "-types"], &pdb);
        let lines: Vec<&str> = types.lines().collect();
        let sizes: Vec<String> = (lines.iter().enumerate())
            .filter(|(_, line)| line.contains("LF_STRUCTURE") && line.ends_with("`Shape`"))
            .map(|(i, _)| lines[i..].iter().find(|l| l.contains("options:")).unwrap())
            .filter(|options| !options.contains("forward ref"))
            .map(|options| options.rsplit("sizeof ").next().unwrap().to_owned())
            .collect();
        let globals = pdbutil(&["dump", "-globals"], &pdb);
        (sizes, globals.matches("S_UDT [size = 16] `Shape`").count())
    };
    for (fields, size, value) in [("int a; double b;", "16", 42), ("int a; char c;", "8", 43)] {
        let out = link_replacing(&t, &helper(fields, value), &extra);
        assert_patched(&out, "changed struct layout beside precompiled types");
        assert_exit(&t, value as i32);
        assert_pdb_matches(&t);
        let extras = pdbutil(&["dump", "-types", "-type-extras"], &t.path("app.pdb"));
        assert!(!extras.contains("our hash"), "{extras}");
        let (sizes, udts) = shapes();
        assert!(sizes.contains(&size.to_owned()), "{sizes:?}");
        assert_eq!(udts, 1);
    }
    // The second edit retired the definition the first appended.
    assert!(!shapes().0.contains(&"16".to_owned()));
}

/// A struct in a header several objects include changes layout and they
/// all rebuild: the definition they shared retires when the last of them
/// stops using it, and its S_UDT leaves the globals hash.
#[test]
fn re_placed_shared_header_types_retire_once_no_module_uses_them() {
    if !tools() || !has("llvm-pdbutil") {
        return;
    }
    let t = P::new();
    let entry = cv(
        &t,
        "entry.c",
        "int fa(void);int fb(void);static int (*volatile const p)(void)=fa;\
         int entry(void){return p()+fb();}",
    );
    let user = |name: &str, fields: &str| {
        fs::write(
            t.path("shape.h"),
            format!("typedef struct Shape {{ {fields} }} Shape;\n"),
        )
        .unwrap();
        cv(
            &t,
            &format!("{name}.c"),
            &format!(
                "#include \"shape.h\"\nShape s{name};\n\
                 int f{name}(void){{ return 21 + s{name}.a; }}\n"
            ),
        )
    };
    let objects = |fields: &str| [user("a", fields), user("b", fields)];
    let [a, b] = objects("int a;");
    let extra = [b.to_str().unwrap(), entry.to_str().unwrap()];
    link_replacing(&t, &a, &extra);
    for (fields, size) in [("int a; double b; long long c;", 24), ("int a; char d;", 8)] {
        let [a, b] = objects(fields);
        let extra = [b.to_str().unwrap(), entry.to_str().unwrap()];
        let out = link_replacing(&t, &a, &extra);
        assert_patched(&out, "changed header struct layout");
        assert_exit(&t, 42);
        assert_pdb_matches(&t);
        let (definitions, udts) = shape_layouts(&t, size);
        assert!(definitions >= 1 && udts >= 1, "{definitions} {udts}");
    }
}

/// A re-placing patch that removes the image's last base relocation drops
/// `.reloc` and its directory, as a full link of the same inputs writes no
/// `.reloc`; the next patch can recreate it in the spare section header.
#[test]
fn re_placing_away_the_last_base_relocation_drops_reloc() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = cv(
        &t,
        "entry.c",
        "int helper(void);int entry(void){return helper();}",
    );
    let helper = |body: &str| cv(&t, "helper.c", body);
    let pointer = "int d=41;int*volatile p=&d;int helper(void){return *p+1;}";
    let plain = "int d=41;long long volatile p=5;int helper(void){return d+(int)p-4;}";
    let extra = [entry.to_str().unwrap()];
    let headers = |name: &str| {
        let dump = readobj(&["--file-headers"], &t.path(name));
        dump.lines()
            .skip_while(|line| !line.contains("ImageFileHeader"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let object = helper(pointer);
    assert_full(&link_replacing(&t, &object, &extra), "first link");
    assert!(headers("app.exe").contains("BaseRelocationTableSize: 0xC"));
    helper(plain);
    assert_patched(&link_replacing(&t, &object, &extra), "relocation removed");
    assert_exit(&t, 42);
    let mut scratch = incremental(&t, "scratch");
    let scratch = scratch.arg(&object).args(extra).env("BALD_CACHE", "0");
    assert_ok(&scratch.output().unwrap());
    assert_eq!(headers("app.exe"), headers("scratch.exe"));
    assert!(headers("app.exe").contains("BaseRelocationTableSize: 0x0"));
    let sections = readobj(&["--sections"], &t.path("app.exe"));
    assert!(!sections.contains(".reloc"), "{sections}");
    helper(pointer);
    assert_patched(
        &link_replacing(&t, &object, &extra),
        "relocation needed again",
    );
    assert_exit(&t, 42);
    assert!(headers("app.exe").contains("BaseRelocationTableSize: 0xC"));
}

#[test]
fn re_placing_refreshes_load_config_size_in_headers() {
    if !tools() {
        return;
    }
    let t = P::new();
    let config = |size: u32, value: u32| {
        format!(
            "struct Config {{ unsigned size; unsigned bytes[7]; }}; struct Config _load_config_used = {{ {size}, {{0}} }};\
             int entry(void){{return {value};}} int pad{value}(void){{return {value};}}"
        )
    };
    let o = t.cc("entry.c", &config(16, 1));
    link_replacing(&t, &o, &[]);
    for (size, value) in [(24, 2), (16, 3)] {
        t.cc("entry.c", &config(size, value));
        assert_patched(&link_replacing(&t, &o, &[]), "load config");
        let image = t.path("app.exe");
        let (rva, actual_size) = pe_data_directory(&image, 10);
        assert_eq!(actual_size, size);
        let config_bytes = read_at_rva(&image, u64::from(rva), size as usize);
        assert_eq!(read_u32(&config_bytes, 0), size);
        assert_pdb_matches(&t);
        assert!(null(&link_replacing(&t, &o, &[])));
        assert_ok(
            &incremental(&t, "fresh")
                .arg(&o)
                .env("BALD_CACHE", "0")
                .output()
                .unwrap(),
        );
        let fresh = t.path("fresh.exe");
        let (fresh_rva, fresh_size) = pe_data_directory(&fresh, 10);
        assert_eq!(actual_size, fresh_size);
        assert_eq!(
            config_bytes,
            read_at_rva(&fresh, u64::from(fresh_rva), fresh_size as usize)
        );
        assert_exit(&t, value as i32);
    }
}

/// Re-placing refuses COMDATs selected by contents and a damaged state.
#[test]
fn re_placing_refuses_content_comdats_and_damaged_state() {
    if !tools() {
        return;
    }
    let t = P::new();
    let exact = |value: u32| {
        t.cc(
            "entry.s",
            &format!(
                ".text\n.globl entry\nentry: movl ${value},%eax\nretq\n.fill {value},1,0x90\n\
                 .section .rdata,\"dr\",same_contents,key\n.globl key\nkey: .long {value}\n"
            ),
        )
    };
    let o = exact(1);
    link_replacing(&t, &o, &[]);
    exact(70);
    let out = link_replacing(&t, &o, &[]);
    assert_full(&out, "exact-match COMDAT");
    assert!(
        stderr(&out).contains("selected by its contents"),
        "{}",
        stderr(&out)
    );

    let t = P::new();
    let o = cv(&t, "entry.c", "int entry(void){return 42;}");
    link_replacing(&t, &o, &[]);
    for name in ["app.exe.bald-cache.pe-patch", "app.exe.bald-cache.pe-incr"] {
        fs::write(t.path(name), [0xff; 64]).unwrap();
    }
    cv(
        &t,
        "entry.c",
        "int entry(void){static const char s[]=\"new\";return 40+sizeof s;}",
    );
    assert_full(&link_replacing(&t, &o, &[]), "damaged state");
    assert_exit(&t, 44);
}

/// A hot archive member may add and drop symbols of its own (a new string
/// literal's COMDAT) without the library's changed index forcing a full
/// link; an index change naming any other member still does.
#[test]
fn re_placed_archive_members_may_change_their_own_index_entries() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = |body: &str| cv(&t, "peer.c", body);
    let unused = t.cc("unused.c", "int unused(void){return 1;}");
    let lib = |peer: &Path, others: &[&Path]| {
        let mut members = vec![peer];
        members.extend_from_slice(others);
        t.llvm_ar("peer.lib", &members)
    };
    let entry = cv(
        &t,
        "entry.c",
        "int peer(void);int entry(void){return peer()+2;}",
    );
    let archive = lib(&peer("int peer(void){return 40;}"), &[&unused]);
    let extra = [archive.to_str().unwrap()];
    link_replacing(&t, &entry, &extra);
    assert_exit(&t, 42);
    // The first edit, which also changes the index, patches as well.
    let literal = |text: &str, add: u32| {
        format!("int peer(void){{const char*volatile s=\"{text}\";return {add}+(s[0]=='a');}}")
    };
    lib(&peer(&literal("a first literal", 40)), &[&unused]);
    assert_patched(&link_replacing(&t, &entry, &extra), "first member edit");
    assert_exit(&t, 43);
    lib(&peer(&literal("a new literal", 40)), &[&unused]);
    assert_patched(&link_replacing(&t, &entry, &extra), "new literal");
    assert_exit(&t, 43);
    assert_pdb_matches(&t);
    lib(&peer("int peer(void){return 42;}"), &[&unused]);
    assert_patched(&link_replacing(&t, &entry, &extra), "literal dropped");
    assert_exit(&t, 44);
    // Another member's new symbol nothing uses selects nothing new.
    let other = t.cc(
        "unused.c",
        "int unused(void){return 1;}int unused2(void){return 2;}",
    );
    lib(&peer("int peer(void){return 41;}"), &[&other]);
    assert_patched(
        &link_replacing(&t, &entry, &extra),
        "another member's new symbol",
    );
    assert_exit(&t, 43);
}

/// An unlinked member that starts defining a name a later archive provides
/// would take it over in a full link: that links in full.
#[test]
fn unlinked_members_taking_over_names_link_in_full() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = t.cc("peer.c", "int peer(void){return 40;}");
    let later = t.cc("later.c", "int later(void){return 2;}");
    let first = t.llvm_ar("first.lib", &[&peer]);
    let second = t.llvm_ar("second.lib", &[&later]);
    let entry = t.cc(
        "entry.c",
        "int peer(void);int later(void);int entry(void){return peer()+later();}",
    );
    link_nopdb(&t, &[&entry, &first, &second]);
    assert_exit(&t, 42);
    let taker = t.cc("taker.c", "int later(void){return 3;}");
    t.llvm_ar("first.lib", &[&peer, &taker]);
    let out = link_nopdb(&t, &[&entry, &first, &second]);
    assert_full(&out, "an earlier archive taking a name over");
    assert!(
        stderr(&out).contains("may now select different members"),
        "{}",
        stderr(&out)
    );
    assert_exit(&t, 43);
}

/// Re-placed modules may change or drop types, shared ones included: the
/// patch appends their new records and no other module's indices move.
#[test]
fn re_placed_modules_append_changed_types() {
    if !tools() || !has("llvm-pdbutil") {
        return;
    }
    let t = P::new();
    let shared = "struct Shared{int a;};";
    let entry = cv(
        &t,
        "entry.c",
        &format!(
            "{shared}int helper(struct Shared*);int entry(void){{struct Shared s={{40}};return helper(&s);}}"
        ),
    );
    let helper = |body: &str| cv(&t, "helper.c", &format!("{shared}{body}"));
    let extra = [entry.to_str().unwrap()];
    let link = link_replacing;
    link(
        &t,
        &helper(
            "struct Own{int x;};struct Own own_global={2};int helper(struct Shared*s){return s->a+own_global.x;}",
        ),
        &extra,
    );
    assert_exit(&t, 42);
    let grown = helper(
        "struct Own{int x;long long fresh_field;};struct Own own_global={3,0};\
         int helper(struct Shared*s){return s->a+own_global.x+(int)own_global.fresh_field;}",
    );
    assert_patched(&link(&t, &grown, &extra), "changed type");
    assert_exit(&t, 43);
    assert_pdb_matches(&t);
    let types = pdbutil(&["dump", "-types"], &t.path("app.pdb"));
    assert!(types.contains("fresh_field"), "{types}");
    // The global's data record follows its new type, once.
    let globals = pdbutil(&["dump", "-globals"], &t.path("app.pdb"));
    assert_eq!(globals.matches("`own_global`").count(), 1, "{globals}");
    // Drop the module's own type and its use of the shared one.
    let dropped =
        helper("int own_global=44;int helper(struct Shared*s){(void)s;return own_global;}");
    assert_patched(&link(&t, &dropped, &extra), "removed types");
    assert_exit(&t, 44);
    assert_pdb_matches(&t);
}

/// New calls into DLLs bind as a full link would bind them: a new import
/// directory adds their address slots, and a code reference goes through
/// a jump.
#[test]
fn re_placed_objects_may_add_imports() {
    if !tools() {
        return;
    }
    let t = P::new();
    let kernel32 = t.import_lib(
        "kernel32",
        &["GetTickCount", "GetCurrentProcessId", "GetCurrentThreadId"],
    );
    let (Some(kernel32), Some(ntdll)) = (
        kernel32,
        t.import_lib("ntdll", &["RtlGetCurrentProcessorNumber"]),
    ) else {
        return;
    };
    let entry = import_entry(&t);
    let helper = |body: &str| cv(&t, "helper.c", body);
    let extra = [
        entry.to_str().unwrap(),
        kernel32.to_str().unwrap(),
        ntdll.to_str().unwrap(),
    ];
    let link = link_replacing;
    let object = helper("int helper(void){return 42;}");
    link(&t, &object, &extra);
    assert_exit(&t, 42);
    helper(
        "unsigned long GetCurrentProcessId(void);int helper(void){return 42+(GetCurrentProcessId()!=0);}",
    );
    assert_patched(&link(&t, &object, &extra), "new code import");
    assert_exit(&t, 43);
    // Named in the PDB as a full link names them.
    let mut scratch = incremental(&t, "scratch");
    let scratch = scratch.arg(&object).args(extra).env("BALD_CACHE", "0");
    assert_ok(&scratch.output().unwrap());
    assert_eq!(
        pdb_publics(&t.path("app.pdb")),
        pdb_publics(&t.path("scratch.pdb"))
    );
    helper(
        "__declspec(dllimport) unsigned long GetCurrentThreadId(void);\
         __declspec(dllimport) unsigned long RtlGetCurrentProcessorNumber(void);\
         unsigned long GetCurrentProcessId(void);\
         int helper(void){return 42+(GetCurrentThreadId()!=0)+(RtlGetCurrentProcessorNumber()<4096)\
         +(GetCurrentProcessId()==0);}",
    );
    assert_patched(&link(&t, &object, &extra), "new slot imports and DLL");
    assert_exit(&t, 44);
    assert_pdb_matches(&t);
    let imports = readobj(&["--coff-imports"], &t.path("app.exe"));
    for name in [
        "GetTickCount",
        "GetCurrentProcessId",
        "GetCurrentThreadId",
        "RtlGetCurrentProcessorNumber",
        "ntdll.dll",
    ] {
        assert!(imports.contains(name), "{name}: {imports}");
    }
    // The PDB names the new address slots and jumps.
    let publics = pdb_publics(&t.path("app.pdb"));
    for name in [
        "GetCurrentProcessId",
        "__imp_GetCurrentProcessId",
        "__imp_GetCurrentThreadId",
        "__imp_RtlGetCurrentProcessorNumber",
    ] {
        assert!(
            publics.is_empty() || publics.iter().any(|p| p == name),
            "{name}: {publics:?}"
        );
    }
}

/// Each `S_THUNK32` of a PDB, with its module's name and object, and its
/// size: lld-link's import modules.
fn pdb_thunks(pdb: &Path) -> Vec<String> {
    let dump = pdbutil(&["dump", "-modules", "-symbols"], pdb);
    let mut objects = std::collections::BTreeMap::new();
    let (mut module, mut thunks) = (String::new(), Vec::new());
    let mut part = "";
    for line in dump.lines().map(str::trim) {
        if line == "Modules" || line == "Symbols" {
            part = line;
        } else if let Some(name) = line.strip_prefix("Mod ").and_then(|l| l.split('`').nth(1)) {
            module = name.to_owned();
        } else if part == "Modules" && line.starts_with("Obj: ") {
            objects.insert(module.clone(), line.split('`').nth(1).unwrap().to_owned());
        } else if part == "Symbols" && line.contains("S_THUNK32") {
            thunks.push((module.clone(), line.split('`').nth(1).unwrap().to_owned()));
        } else if part == "Symbols" && line.starts_with("kind = thunk") {
            let size = line.split(", ").nth(1).unwrap();
            let (module, name) = thunks.pop().unwrap();
            thunks.push((module, format!("{name} {size}")));
        }
    }
    let mut out: Vec<String> = thunks
        .into_iter()
        .map(|(module, thunk)| format!("{module} ({}): {thunk}", objects[&module]))
        .collect();
    out.sort();
    out
}

/// A re-placing patch that binds new imports gives their jumps lld-link's
/// thunk records, in the `Import:<dll>` module of a DLL the PDB has or in a
/// new pair of modules, and the linker module contributions for the jumps
/// and the new import directory, as a fresh link describes them.
#[test]
fn re_placed_imports_get_the_thunk_records_of_a_fresh_link() {
    if !tools() || !has("llvm-pdbutil") {
        return;
    }
    let t = P::new();
    let (Some(kernel32), Some(ntdll)) = (
        t.import_lib("kernel32", &["GetTickCount", "GetCurrentProcessId"]),
        t.import_lib("ntdll", &["RtlGetCurrentProcessorNumber"]),
    ) else {
        return;
    };
    let entry = import_entry(&t);
    let helper = |body: &str| cv(&t, "helper.c", body);
    let extra = [
        entry.to_str().unwrap(),
        kernel32.to_str().unwrap(),
        ntdll.to_str().unwrap(),
    ];
    let object = helper("int helper(void){return 42;}");
    link_replacing(&t, &object, &extra);
    let scratch = |t: &P| {
        let mut scratch = incremental(t, "scratch");
        let scratch = scratch.arg(&object).args(extra).env("BALD_CACHE", "0");
        assert_ok(&scratch.output().unwrap());
    };
    for (body, what) in [
        (
            "unsigned long GetCurrentProcessId(void);\
             int helper(void){return 42+(GetCurrentProcessId()!=0);}",
            "a DLL's second thunk",
        ),
        (
            "unsigned long GetCurrentProcessId(void);unsigned long RtlGetCurrentProcessorNumber(void);\
             int helper(void){return 42+(GetCurrentProcessId()!=0)+(RtlGetCurrentProcessorNumber()<9);}",
            "a new DLL's thunk",
        ),
    ] {
        helper(body);
        let out = link_replacing(&t, &object, &extra);
        assert!(
            stderr(&out).contains(" pe-replace:"),
            "{what}: {}",
            stderr(&out)
        );
        scratch(&t);
        let thunks = pdb_thunks(&t.path("app.pdb"));
        assert_eq!(thunks, pdb_thunks(&t.path("scratch.pdb")), "{what}");
        assert!(thunks.iter().any(|t| t.contains("Import:ntdll.dll")) == what.contains("new DLL"));
        // The linker module describes the import directory the patch wrote.
        let (rva, _) = pe_data_directory(&t.path("app.exe"), 1);
        let sections = readobj(&["--sections"], &t.path("app.exe"));
        let contributions = pdbutil(&["dump", "-section-contribs"], &t.path("app.pdb"));
        let (mut size, mut number, mut place) = (0, 0, None);
        for line in sections.lines().map(str::trim) {
            if let Some(value) = line.strip_prefix("VirtualSize: 0x") {
                size = u32::from_str_radix(value, 16).unwrap();
            }
            if let Some(value) = line.strip_prefix("VirtualAddress: 0x") {
                let base = u32::from_str_radix(value, 16).unwrap();
                number += 1;
                if (base..base + size).contains(&rva) {
                    place = Some(format!("{number:04}:{:04}, size = 20,", rva - base));
                }
            }
        }
        let place = place.unwrap();
        assert!(
            contributions.lines().any(|l| l.contains(&place)),
            "{what}: no contribution at {place}:\n{contributions}"
        );
    }
}

/// The PDB's public symbol names, sorted; empty without `llvm-pdbutil`.
fn pdb_publics(pdb: &Path) -> Vec<String> {
    if !has("llvm-pdbutil") {
        return Vec::new();
    }
    let dump = pdbutil(&["dump", "-publics"], pdb);
    let mut names: Vec<String> = (dump.lines())
        .filter_map(|line| Some(line.split('`').nth(1)?.to_owned()))
        .collect();
    names.sort();
    names
}

/// A cold archive member's zero-filled global turns read-only, its user
/// edited too: its new section belongs in `.rdata`, not in the `.bss` run
/// the global's old address lies in, which has no file bytes (writing it
/// there once overwrote the image's headers).
#[test]
fn cold_members_moving_data_between_sections_keep_the_headers() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = |body: &str| cv(&t, "peer.c", body);
    let other = t.cc("other.c", "int other(void){return 1;}");
    let lib = |peer: &Path| t.llvm_ar("peer.lib", &[peer, &other]);
    let entry = |decl: &str| {
        cv(
            &t,
            "entry.c",
            &format!(
                "int peer(void);extern {decl}unsigned peer_data[7];\
                 int entry(void){{return peer()+(int)peer_data[1];}}"
            ),
        )
    };
    let main = entry("");
    let archive = lib(&peer(
        "unsigned peer_data[7];int peer(void){return 40+(int)peer_data[0];}",
    ));
    let extra = [archive.to_str().unwrap()];
    link_replacing(&t, &main, &extra);
    assert_exit(&t, 40);
    let main = entry("const ");
    lib(&peer(
        "const unsigned peer_data[7]={1u,2u,3u,4u,5u,6u,7u};\
         int peer(void){return 40+(int)peer_data[0];}",
    ));
    link_replacing(&t, &main, &extra);
    assert_exit(&t, 43);
    let mut scratch = incremental(&t, "scratch");
    let scratch = scratch.arg(&main).args(extra).env("BALD_CACHE", "0");
    assert_ok(&scratch.output().unwrap());
    assert_eq!(
        read(&t, "app.exe")[..0x40],
        read(&t, "scratch.exe")[..0x40],
        "the DOS header changed"
    );
    readobj(&["--file-headers", "--sections"], &t.path("app.exe"));
}

/// An archive member's first edit patches too: the full link recorded only
/// where it lies, and the image's name table says where its definitions are.
#[test]
fn first_edits_of_cold_members_re_place() {
    if !tools() || !has("llvm-pdbutil") {
        return;
    }
    let t = P::new();
    let peer = |body: &str| cv(&t, "peer.c", body);
    let other = t.cc("other.c", "int other(void){return 1;}");
    let lib = |peer: &Path| t.llvm_ar("peer.lib", &[peer, &other]);
    let entry = cv(
        &t,
        "entry.c",
        "int peer(void);extern int peer_data;static int (*volatile const p)(void)=peer;\
         int entry(void){return p()+peer_data;}",
    );
    let archive = lib(&peer("int peer_data=2;int peer(void){return 40;}"));
    let extra = [archive.to_str().unwrap()];
    link_replacing(&t, &entry, &extra);
    assert_exit(&t, 42);
    // The function grows past its place: it moves, and its old address jumps.
    lib(&peer(
        "int peer_data=2;int peer(void){volatile int x=0;for(int i=0;i<10;i++){x+=i;x^=i*3;}return 41+(x&0);}",
    ));
    let out = link_replacing(&t, &entry, &extra);
    assert_patched(&out, "cold member's first edit");
    assert_exit(&t, 43);
    assert_pdb_matches(&t);
    let globals = pdbutil(&["dump", "-globals"], &t.path("app.pdb"));
    assert!(globals.contains("`peer`"), "{globals}");
    // It is hot now, and edits again.
    lib(&peer("int peer_data=2;int peer(void){return 42;}"));
    assert_patched(&link_replacing(&t, &entry, &extra), "second edit");
    assert_exit(&t, 44);
}

/// What nothing else uses need not keep its address or exist: a dropped
/// function and a grown array re-place. An unchanged user follows moving
/// data when the linker replays its recorded relocations.
#[test]
fn unused_definitions_move_and_unchanged_users_follow_data() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = cv(
        &t,
        "entry.c",
        "int helper(void);int entry(void){return helper();}",
    );
    let helper = |body: &str| cv(&t, "helper.c", body);
    let extra = [entry.to_str().unwrap()];
    let link = link_replacing;
    let object = helper(
        "int table[4]={1,2,3,4};int spare(void){return 7;}\
         int helper(void){return 32+table[3]+spare()-1;}",
    );
    link(&t, &object, &extra);
    assert_exit(&t, 42);
    // `table` grows past its place and `spare` goes: only helper.c used them.
    helper(
        "int table[64]={1,2,3,5};\
         int helper(void){return 32+table[3]+5;}",
    );
    assert_patched(
        &link(&t, &object, &extra),
        "grown unused data, dropped unused function",
    );
    assert_exit(&t, 42);
    // Now entry.c uses `table`; a later move must replay this unchanged user.
    let entry2 = cv(
        &t,
        "entry.c",
        "int helper(void);extern int table[];int entry(void){return helper()+table[0]-1;}",
    );
    assert_eq!(entry, entry2);
    assert_patched(&link(&t, &object, &extra), "new user of table");
    assert_exit(&t, 42);
    // Grow past its slot and change the first element so a stale reference
    // would read the old value and return 42 instead of 48.
    helper("int table[8192]={7,2,3,5};int helper(void){return 32+table[3]+5;}");
    let out = link(&t, &object, &extra);
    assert_patched(&out, "grown data with a replayed unchanged user");
    assert!(
        stderr(&out).contains("pe-replay-users:"),
        "{}",
        stderr(&out)
    );
    assert_pdb_matches(&t);
    assert_exit(&t, 48);
    assert!(null(&link(&t, &object, &extra)));
}

/// A cold member's first edit may drop a definition nothing else uses.
#[test]
fn cold_members_may_drop_unused_definitions() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = |body: &str| t.cc("peer.c", body);
    let entry = cv(
        &t,
        "entry.c",
        "int peer(void);int entry(void){return peer();}",
    );
    let archive = t.llvm_ar(
        "peer.lib",
        &[&peer(
            "int spare(void){return 1;}int peer(void){return 41+spare();}",
        )],
    );
    link_nopdb(&t, &[&entry, &archive]);
    assert_exit(&t, 42);
    t.llvm_ar("peer.lib", &[&peer("int peer(void){return 43;}")]);
    assert_patched(
        &link_nopdb(&t, &[&entry, &archive]),
        "dropped unused definition",
    );
    assert_exit(&t, 43);
}

/// A cold member's initializer-table entries stay in the table: they are
/// laid out again in their old place.
#[test]
fn cold_members_keep_initializer_entries_in_place() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = |value: u32| {
        t.cc(
            "peer.c",
            &format!(
                "static int ready;static void init(void){{ready={value};}}\n\
                 #pragma section(\".CRT$XCU\",read)\n\
                 __declspec(allocate(\".CRT$XCU\")) __attribute__((used)) static void (*peer_init)(void)=init;\n\
                 int peer(void){{init();return 40+ready;}}"
            ),
        )
    };
    let entry = cv(
        &t,
        "entry.c",
        "int peer(void);int entry(void){return peer();}",
    );
    let archive = t.llvm_ar("peer.lib", &[&peer(2)]);
    // As MSVC's libraries ask, .CRT is merged into .rdata, which has a
    // reserve the entry must still not move to.
    let link = || {
        let out = nopdb_command(&t, &[&entry, &archive])
            .arg("/merge:.CRT=.rdata")
            .output()
            .unwrap();
        assert_ok(&out);
        out
    };
    link();
    assert_exit(&t, 42);
    t.llvm_ar("peer.lib", &[&peer(3)]);
    assert_patched(&link(), "cold member with an initializer");
    assert_exit(&t, 43);
}

/// A new static initializer takes one of the spare null entries a full
/// link leaves at the end of the initializer table, and runs.
#[test]
fn new_static_initializers_take_spare_entries() {
    if !tools() {
        return;
    }
    let t = P::new();
    // A stand-in for the CRT: the table between .CRT$XCA and .CRT$XCZ,
    // walked as _initterm walks it, null entries skipped.
    let entry = t.cc(
        "entry.c",
        "typedef void (*init)(void);int total;\n\
         #pragma section(\".CRT$XCA\",read)\n\
         #pragma section(\".CRT$XCZ\",read)\n\
         __declspec(allocate(\".CRT$XCA\")) init first_init=0;\n\
         __declspec(allocate(\".CRT$XCZ\")) init last_init=0;\n\
         int entry(void){for(init*i=&first_init+1;i<&last_init;i++)if(*i)(*i)();return total;}",
    );
    let peer = |inits: &[u32]| {
        let mut body = String::from("extern int total;\n#pragma section(\".CRT$XCU\",read)\n");
        for (n, value) in inits.iter().enumerate() {
            body.push_str(&format!(
                "static void init{n}(void){{total+={value};}}\n\
                 __declspec(allocate(\".CRT$XCU\")) __attribute__((used)) static void (*entry{n})(void)=init{n};\n"
            ));
        }
        body.push_str("int peer(void){return 0;}");
        t.cc("peer.c", &body)
    };
    let user = t.cc(
        "user.c",
        "int peer(void);int use_peer(void){return peer();}",
    );
    let link = || {
        let out = Command::new(bald_executable())
            .args([
                "--no-fork",
                "--stats",
                "/incremental",
                "/entry:entry",
                "/subsystem:console",
                "/nodefaultlib",
                "/include:use_peer",
            ])
            .arg(format!("/out:{}", t.path("app.exe").display()))
            .arg(&entry)
            .arg(&user)
            .arg(t.path("peer.obj"))
            .env_remove("BALD_CACHE")
            .output()
            .unwrap();
        assert_ok(&out);
        out
    };
    peer(&[40]);
    link();
    assert_exit(&t, 40);
    peer(&[40, 2]);
    assert_patched(&link(), "a second initializer");
    assert_exit(&t, 42);
}

/// /GUARD:CF images re-place too: the valid call targets follow the
/// changed object, and a table that grows moves to the reserve.
#[test]
fn guard_cf_tables_follow_re_placed_objects() {
    if !tools() {
        return;
    }
    let t = P::new();
    let config = t.cc(
        "cfg-config.s",
        r#"
.text
check: retq
dispatch: jmpq *%rax
.def @feat.00; .scl 3; .type 0; .endef
.set @feat.00, 0x800
.data
.p2align 3
.globl __guard_check_icall_fptr
__guard_check_icall_fptr: .quad check
.globl __guard_dispatch_icall_fptr
__guard_dispatch_icall_fptr: .quad dispatch
.section .rdata,"dr"
.p2align 3
.globl _load_config_used
_load_config_used:
.long 192
.zero 108
.quad __guard_check_icall_fptr
.quad __guard_dispatch_icall_fptr
.quad __guard_fids_table
.quad __guard_fids_count
.long __guard_flags
.zero 12
.quad __guard_iat_table
.quad __guard_iat_count
.quad __guard_longjmp_table
.quad __guard_longjmp_count
"#,
    );
    let code = |body: &str| t.cc_flags(X64, "code.c", body, &["-Xclang", "-cfguard", "-O0"]);
    let link = |object: &Path| {
        let out = Command::new(bald_executable())
            .args([
                "--no-fork",
                "--stats",
                "/incremental",
                "/entry:entry",
                "/subsystem:console",
                "/nodefaultlib",
                "/guard:cf",
            ])
            .arg(format!("/out:{}", t.path("app.exe").display()))
            .arg(object)
            .arg(&config)
            .env_remove("BALD_CACHE")
            .output()
            .unwrap();
        assert_ok(&out);
        out
    };
    let fids = || {
        let directory = pe_data_directory(&t.path("app.exe"), 10);
        let config = read_at_rva(&t.path("app.exe"), u64::from(directory.0), 192);
        let u64_at = |at: usize| {
            u64::from(read_u32(&config, at)) | u64::from(read_u32(&config, at + 4)) << 32
        };
        let count = u64_at(136) as usize;
        let table = u64_at(128) - 0x140000000;
        let bytes = read_at_rva(&t.path("app.exe"), table, count * 4);
        (0..count)
            .map(|i| read_u32(&bytes, i * 4))
            .collect::<Vec<_>>()
    };
    let object = code(
        "static int a(void){return 40;}int (*volatile fp)(void);\
         int entry(void){fp=a;return fp()+2;}",
    );
    link(&object);
    assert_exit(&t, 42);
    let before = fids();
    code(
        "static int a(void){return 40;}static int b(void){return 41;}int (*volatile fp)(void);\
         int (*volatile gp)(void);int entry(void){fp=a;gp=b;return fp()+gp()-39;}",
    );
    assert_patched(&link(&object), "new address-taken function");
    assert_exit(&t, 42);
    let after = fids();
    assert_eq!(after.len(), before.len() + 1, "{before:x?} {after:x?}");
    assert!(
        after.windows(2).all(|w| w[0] < w[1]) && after.iter().all(|rva| rva % 16 == 0),
        "{after:x?}"
    );
}

/// ARM64 images re-place too: a moved function's old address becomes a
/// `b`, and the patched image runs.
#[test]
fn arm64_functions_re_place_through_a_branch() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = t.cc_arm64(
        "entry.c",
        "int helper(void);int (*volatile const p)(void)=helper;int entry(void){return p()+1;}",
    );
    let helper = |body: &str| t.cc_arm64("helper.c", body);
    let small = helper("int helper(void){return 41;}");
    link_nopdb(&t, &[&entry, &small]);
    let Some(code) = run_arm64_pe_payload(&t, &t.path("app.exe"), false) else {
        eprintln!("skipping: qemu-aarch64-static or cross-binutils unavailable");
        return;
    };
    assert_eq!(code, 42);
    let grown = helper(
        "static const char*const s=\"a new literal\";\
         int helper(void){volatile int x=0;for(int i=0;i<10;i++){x+=i;x^=i*3;}return 42+(x&0)+(s[0]!='a');}",
    );
    assert_patched(&link_nopdb(&t, &[&entry, &grown]), "grown ARM64 function");
    assert_eq!(
        run_arm64_pe_payload(&t, &t.path("app.exe"), false),
        Some(43)
    );
}

/// A C++ member's dynamic initializer keeps its table entry on a first edit.
#[test]
fn cold_cpp_members_keep_dynamic_initializers() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = |value: u32| {
        t.cc_flags(
            X64,
            "peer.cpp",
            &format!(
                "static int seed(){{return {value};}}static int ready=seed();\n\
                 extern \"C\" int peer(void){{return 40+ready;}}"
            ),
            &["-O0"],
        )
    };
    let entry = cv(
        &t,
        "entry.c",
        "int peer(void);int entry(void){return peer();}",
    );
    let archive = t.llvm_ar("peer.lib", &[&peer(2)]);
    link_nopdb(&t, &[&entry, &archive]);
    // Another object's patch first: the state is rewritten before the
    // member's first edit.
    cv(
        &t,
        "entry.c",
        "int peer(void);int entry(void){return peer()+0;}/* edit */",
    );
    assert_patched(&link_nopdb(&t, &[&entry, &archive]), "other object");
    t.llvm_ar("peer.lib", &[&peer(3)]);
    let out = link_nopdb(&t, &[&entry, &archive]);
    assert_patched(&out, "cold C++ member with a dynamic initializer");
}

/// A moved function stays in its new slot while it fits: its jump follows
/// it, and later edits do not use up the reserve.
#[test]
fn moved_sections_keep_their_new_slot() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = t.cc_flags(
        X64,
        "entry.c",
        "int helper(void);static int (*volatile const p)(void)=helper;int entry(void){return p();}",
        &["-O0"],
    );
    // About 100 KiB of code: past the reserve's minimum share several times
    // over if every edit moved it again.
    let helper = |extra: usize| {
        let mut body = String::from("int helper(void){volatile int x=0;");
        for i in 0..(6000 + extra) {
            body.push_str(&format!("x+={};", i % 7));
        }
        body.push_str("return 42+(x&0);}");
        t.cc_flags(X64, "helper.c", &body, &["-O0"])
    };
    link_nopdb(&t, &[&entry, &helper(0)]);
    assert_exit(&t, 42);
    // The first edit outgrows the slot and moves it; small ones follow.
    for extra in [6000, 6020, 6040, 6060, 6080, 6100, 6120, 6140, 6160, 6180] {
        let out = link_nopdb(&t, &[&entry, &helper(extra)]);
        assert_patched(&out, &format!("edit +{extra}"));
        assert_exit(&t, 42);
    }
}

/// A reserve that runs out is twice as large at the next full link.
#[test]
fn reserves_that_run_out_grow() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = t.cc_flags(
        X64,
        "entry.c",
        "int helper(void);static int (*volatile const p)(void)=helper;int entry(void){return p();}",
        &["-O0"],
    );
    let helper = |statements: usize| {
        let mut body = String::from("int helper(void){volatile int x=0;");
        for i in 0..statements {
            body.push_str(&format!("x+={};", i % 7));
        }
        body.push_str("return 42+(x&0);}");
        t.cc_flags(X64, "helper.c", &body, &["-O0"])
    };
    link_nopdb(&t, &[&entry, &helper(100)]);
    // Far past its slot and the reserve.
    let out = link_nopdb(&t, &[&entry, &helper(60000)]);
    assert_full(&out, "reserve run out");
    assert!(
        stderr(&out).contains("the reserve of .text is full"),
        "{}",
        stderr(&out)
    );
    let scales = fs::read_to_string(t.path("app.exe.bald-cache.pe-reserve")).unwrap();
    assert!(scales.contains(".text 2"), "{scales}");
    let text_size = |exe: &Path| {
        let sections = readobj(&["--sections"], exe);
        let at = sections.find("Name: .text").unwrap();
        let line = sections[at..]
            .lines()
            .find(|l| l.trim().starts_with("VirtualSize:"))
            .unwrap();
        u64::from_str_radix(line.trim().trim_start_matches("VirtualSize: 0x"), 16).unwrap()
    };
    let grown = text_size(&t.path("app.exe"));
    // The same inputs linked afresh have the default reserve.
    let scratch = Command::new(bald_executable())
        .args([
            "--no-fork",
            "/incremental",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!("/out:{}", t.path("scratch.exe").display()))
        .arg(&entry)
        .arg(t.path("helper.obj"))
        .env("BALD_CACHE", t.path("scratch-cache"))
        .output()
        .unwrap();
    assert_ok(&scratch);
    assert!(
        grown >= text_size(&t.path("scratch.exe")) + (256 << 10),
        "{grown:#x}"
    );
}

/// A patch pulls in archive members a full link would now add: a new
/// call's definer, and what that member needs in turn.
#[test]
fn patches_pull_in_new_members() {
    if !tools() {
        return;
    }
    let t = P::new();
    let linked = t.cc("linked.c", "int linked(void){return 40;}");
    let far = t.cc("far.c", "int far_helper(void){return 1;}");
    let near = t.cc(
        "near.c",
        "int far_helper(void);int near(void){return 1+far_helper();}",
    );
    let archive = t.llvm_ar("lib.lib", &[&linked, &near, &far]);
    let entry = |body: &str| t.cc("entry.c", body);
    let object = entry("int linked(void);int entry(void){return linked()+2;}");
    link_nopdb(&t, &[&object, &archive]);
    assert_exit(&t, 42);
    entry("int linked(void);int near(void);int entry(void){return linked()+near()+1;}");
    let out = link_nopdb(&t, &[&object, &archive]);
    assert_patched(&out, "new member and its dependency");
    assert_exit(&t, 43);
}

/// A name moving from one member to a new one (as rustc's codegen units
/// do) keeps its old address, as a jump to its new place.
#[test]
fn names_moving_to_new_members_keep_their_address() {
    if !tools() {
        return;
    }
    let t = P::new();
    let first = |body: &str| t.cc("first.c", body);
    let second = t.cc("second.c", "int moved(void){return 41;}");
    let entry = t.cc(
        "entry.c",
        "int moved(void);int stays(void);static int (*volatile const p)(void)=moved;\
         int entry(void){return p()+stays();}",
    );
    let archive = t.llvm_ar(
        "lib.lib",
        &[&first(
            "int moved(void){return 40;}int stays(void){return 2;}",
        )],
    );
    link_nopdb(&t, &[&entry, &archive]);
    assert_exit(&t, 42);
    // `moved` leaves first.c for a new member.
    std::fs::remove_file(&archive).unwrap();
    t.llvm_ar("lib.lib", &[&first("int stays(void){return 2;}"), &second]);
    let out = link_nopdb(&t, &[&entry, &archive]);
    assert_patched(&out, "a name moving to a new member");
    assert_exit(&t, 43);
}

/// rustc repartitioning a crate can turn an object's plain definition into
/// a COMDAT of the same name; the object keeps it.
#[test]
fn definitions_becoming_comdats_patch() {
    if !tools() {
        return;
    }
    let t = P::new();
    let unit = |body: &str| t.cc_flags(X64, "unit.cpp", body, &["-O1"]);
    let object = unit(r#"extern "C" int f(){return 40;} extern "C" int g(){return 2;}"#);
    let entry = t.cc(
        "entry.c",
        "int f(void);int g(void);static int (*volatile const p)(void)=f;\
         int entry(void){return p()+g();}",
    );
    link_nopdb(&t, &[&entry, &object]);
    assert_exit(&t, 42);
    unit(
        r#"extern "C" inline int f(){return 41;}
           extern "C" int g(){int (*volatile q)()=f;return q()-39;}"#,
    );
    let out = link_nopdb(&t, &[&entry, &object]);
    assert_patched(&out, "a definition becoming a COMDAT");
    assert_exit(&t, 43);
}

/// A shared COMDAT an object stops providing keeps its old copy in place
/// only as a stand-in for another object's. With no other copy, the patch
/// links in full, and the full link finds the name undefined.
#[test]
fn comdats_no_other_object_provides_link_in_full() {
    if !tools() {
        return;
    }
    let t = P::new();
    let unit = |body: &str| t.cc("unit.c", body);
    let object =
        unit("__declspec(selectany) int v=40;__declspec(selectany) int w=1;int f(void){return 2;}");
    let member = t.cc(
        "member.c",
        "__declspec(selectany) int w=1;int p(void){return 0;}",
    );
    let archive = t.llvm_ar("lib.lib", &[&member]);
    let entry = t.cc(
        "entry.c",
        "extern int v,w;int f(void);int p(void);int entry(void){return v+w+f()+p();}",
    );
    let inputs = [entry.as_path(), object.as_path(), archive.as_path()];
    link_nopdb(&t, &inputs);
    unit("__declspec(selectany) int v=40;int f(void){return 2;}");
    // The member still provides `w`: the old copy stands for its own.
    assert_patched(&link_nopdb(&t, &inputs), "a COMDAT a member provides");
    unit("int f(void){return 2;}");
    let out = Command::new(bald_executable())
        .args(["--no-fork", "--stats", "/incremental", "/entry:entry"])
        .args(["/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", t.path("app.exe").display()))
        .args(inputs)
        .env_remove("BALD_CACHE")
        .output()
        .unwrap();
    assert!(!out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("undefined symbol `v`"),
        "{}",
        stderr(&out)
    );
}

/// The old copy a patch keeps stands for the copy of the object that still
/// provides the COMDAT. Once that object changes, its copy may differ (a
/// header's inline variable changed, and only the objects defining it were
/// rebuilt), so the next patch links in full.
#[test]
fn comdat_stand_ins_follow_their_providers() {
    if !tools() {
        return;
    }
    let t = P::new();
    let a = |body: &str| t.cc("a.c", body);
    let b = |body: &str| t.cc("b.c", body);
    let objects = [
        t.cc(
            "entry.c",
            "extern int v;int fa(void);int fb(void);int entry(void){return v+fa()+fb();}",
        ),
        a("__declspec(selectany) int v=40;int fa(void){return 1;}"),
        b("__declspec(selectany) int v=40;int fb(void){return 1;}"),
    ];
    let refs: Vec<&Path> = objects.iter().map(PathBuf::as_path).collect();
    link_nopdb(&t, &refs);
    a("int fa(void){return 1;}");
    assert_patched(&link_nopdb(&t, &refs), "a's copy standing for b's");
    b("__declspec(selectany) int v=41;int fb(void){return 1;}");
    assert_full(&link_nopdb(&t, &refs), "b's copy changing");
    assert_exit(&t, 43);
}

/// With function sections, an object's empty `.text` shares its address
/// with the first function's COMDAT; one that never has duplicates moves
/// like a plain definition when an archive member takes the name over.
#[test]
fn function_section_comdats_move_to_new_members() {
    if !tools() {
        return;
    }
    let t = P::new();
    let unit = |body: &str| t.cc_flags(X64, "unit.c", body, &["-O1", "-ffunction-sections"]);
    let object = unit("int g(void){return 2;}int k(void){return 1;}");
    let member = t.cc("member.c", "int g(void){return 5;}");
    let archive = t.llvm_ar("lib.lib", &[&member]);
    let entry = t.cc(
        "entry.c",
        "int g(void);int k(void);static int (*volatile const p)(void)=g;\
         int entry(void){return p()+k();}",
    );
    link_nopdb(&t, &[&entry, &object, &archive]);
    assert_exit(&t, 3);
    unit("int k(void){return 1;}");
    let out = link_nopdb(&t, &[&entry, &object, &archive]);
    assert_patched(&out, "a function-section COMDAT moving to a member");
    assert_exit(&t, 6);
}

/// Data moving between objects, as rustc's codegen units trade statics,
/// keeps its address in the slot the object that gave it up left, so
/// unchanged objects using it need no change.
#[test]
fn used_data_moving_between_objects_keeps_its_address() {
    if !tools() {
        return;
    }
    let t = P::new();
    let a = |body: &str| t.cc("a.c", body);
    let b = |body: &str| t.cc("b.c", body);
    let objects = [
        t.cc(
            "entry.c",
            "extern int value;int fa(void);int fb(void);\
             int entry(void){return value+fa()+fb();}",
        ),
        a("int value=40;int fa(void){return 1;}"),
        b("int fb(void){return 1;}"),
    ];
    let refs: Vec<&Path> = objects.iter().map(PathBuf::as_path).collect();
    link_nopdb(&t, &refs);
    assert_exit(&t, 42);
    a("int fa(void){return 1;}");
    b("int value=41;int fb(void){return 1;}");
    let out = link_nopdb(&t, &refs);
    assert_patched(&out, "used data moving between objects");
    assert_exit(&t, 43);
}

/// A name a patch added may go again when every object using it, all laid
/// out by patches, changes with it.
#[test]
fn names_patches_added_can_go() {
    if !tools() {
        return;
    }
    let t = P::new();
    let a = |body: &str| t.cc("a.c", body);
    let b = |body: &str| t.cc("b.c", body);
    let objects = [
        t.cc(
            "entry.c",
            "int fa(void);int fb(void);int entry(void){return fa()+fb();}",
        ),
        a("int fa(void){return 1;}"),
        b("int fb(void){return 1;}"),
    ];
    let refs: Vec<&Path> = objects.iter().map(PathBuf::as_path).collect();
    link_nopdb(&t, &refs);
    assert_exit(&t, 2);
    a("int fresh(void){return 40;}int fa(void){return 1;}");
    b("int fresh(void);int fb(void){return fresh()+1;}");
    assert_patched(&link_nopdb(&t, &refs), "a new name");
    assert_exit(&t, 42);
    a("int fa(void){return 2;}");
    b("int fb(void){return 1;}");
    assert_patched(&link_nopdb(&t, &refs), "a new name going again");
    assert_exit(&t, 3);
}

/// A definition nothing uses that a patch moved may go in a later one.
#[test]
fn moved_unused_definitions_can_go_later() {
    if !tools() {
        return;
    }
    let t = P::new();
    let a = |body: &str| t.cc("a.c", body);
    let objects = [
        t.cc("entry.c", "int g(void);int entry(void){return g();}"),
        a("int f(int x){return x+1;}int g(void){return 2;}"),
    ];
    let refs: Vec<&Path> = objects.iter().map(PathBuf::as_path).collect();
    link_nopdb(&t, &refs);
    assert_exit(&t, 2);
    // `f` outgrows its slot and moves.
    let grown: String = (0..40).map(|i| format!("x=x*{}+{};", i + 3, i)).collect();
    a(&format!(
        "int f(int x){{{grown}return x;}}int g(void){{return 3;}}"
    ));
    assert_patched(&link_nopdb(&t, &refs), "an unused definition moving");
    assert_exit(&t, 3);
    a("int g(void){return 4;}");
    assert_patched(&link_nopdb(&t, &refs), "a moved unused definition going");
    assert_exit(&t, 4);
}

/// Asking for --stats (or running without fork) does not count as a new
/// command line: the next link still patches.
#[test]
fn stats_and_no_fork_leave_the_link_patchable() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = |body: &str| t.cc("entry.c", body);
    let object = entry("int entry(void){return 1;}");
    let plain = Command::new(bald_executable())
        .args([
            "/incremental",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!("/out:{}", t.path("app.exe").display()))
        .arg(&object)
        .env_remove("BALD_CACHE")
        .output()
        .unwrap();
    assert_ok(&plain);
    entry("int entry(void){return 2;}");
    assert_patched(&link_nopdb(&t, &[&object]), "--stats after a plain link");
    assert_exit(&t, 2);
}

/// With a PDB, a member pulled in gets a module of its own: its symbols,
/// lines and source files.
#[test]
fn pulled_members_keep_the_pdb_valid() {
    if !tools() || !has("llvm-pdbutil") {
        return;
    }
    let t = P::new();
    let linked = cv(&t, "linked.c", "int linked(void){return 40;}");
    let near = cv(&t, "near.c", "int near(void){return 1;}");
    let archive = t.llvm_ar("lib.lib", &[&linked, &near]);
    let extra = [archive.to_str().unwrap()];
    let entry = |body: &str| cv(&t, "entry.c", body);
    let object = entry("int linked(void);int entry(void){return linked()+2;}");
    link_replacing(&t, &object, &extra);
    assert_exit(&t, 42);
    entry("int linked(void);int near(void);int entry(void){return linked()+near()+1;}");
    assert_patched(
        &link_replacing(&t, &object, &extra),
        "pulled member with a PDB",
    );
    assert_exit(&t, 42);
    assert_pdb_matches(&t);
    let modules = pdbutil(&["dump", "-modules", "-files"], &t.path("app.pdb"));
    assert!(
        modules.contains("near.obj") && modules.contains("near.c"),
        "{modules}"
    );
    // Named as the full link names the member already linked: the member,
    // and the archive's absolute path for its object.
    let object_of = |member: &str| {
        let mut lines = modules.lines().map(str::trim);
        lines.find(|line| line.ends_with(&format!("| `{member}`:")));
        lines.next().map(str::to_owned)
    };
    let archive = std::path::absolute(&archive).unwrap();
    assert_eq!(
        object_of("near.obj"),
        Some(format!("Obj: `{}`:", archive.display())),
        "{modules}"
    );
    assert_eq!(object_of("near.obj"), object_of("linked.obj"), "{modules}");
    let symbols = pdbutil(&["dump", "-symbols", "-globals"], &t.path("app.pdb"));
    assert!(symbols.contains("`near`"), "{symbols}");
    let publics = pdbutil(&["dump", "-publics"], &t.path("app.pdb"));
    assert_eq!(publics.matches("`near`").count(), 1, "{publics}");
}

/// Objects built with relative source names (`-fdebug-compilation-dir=.`,
/// as reproducible builds do) get absolute ones in the PDB, and patches
/// name them as a full link does: an in-place patch byte for byte, a
/// re-placing one in the module's checksums and file list alike.
#[test]
fn patches_make_relative_source_names_absolute() {
    if !tools() || !has("llvm-pdbutil") {
        return;
    }
    let t = P::new();
    let compile = |body: &str| {
        fs::write(t.path("rel.c"), body).unwrap();
        assert_ok(
            &Command::new("clang")
                .current_dir(t.dir.path())
                .args([
                    "--target=x86_64-pc-windows-msvc",
                    "-c",
                    "rel.c",
                    "-o",
                    "rel.obj",
                ])
                .args(CODEVIEW_O0)
                .arg("-fdebug-compilation-dir=.")
                .output()
                .unwrap(),
        );
        t.path("rel.obj")
    };
    let base = "static int one(void){volatile int v=1;return v;}";
    let object = compile(&format!("{base}int entry(void){{return one()+40;}}"));
    let lines = |t: &P| pdbutil(&["dump", "-l", "-files"], &t.path("app.pdb"));
    link(&t, &object, &[]);
    assert!(!lines(&t).contains(".\\rel.c"), "{}", lines(&t));
    compile(&format!("{base}int entry(void){{return one()+41;}}"));
    assert_patched(&link(&t, &object, &[]), "in place");
    equal_to_scratch(&t, &object, &[]);
    compile(&format!(
        "{base}static int more(int v){{return v+one();}}int entry(void){{return more(41);}}"
    ));
    assert_patched(&link_replacing(&t, &object, &[]), "re-placing");
    let text = lines(&t);
    assert!(
        !text.contains(".\\rel.c") && !text.contains("no checksum"),
        "{text}"
    );
    assert_eq!(text.matches("rel.c (MD5: ").count(), 1, "{text}");
}

/// An incremental link keeps what /OPT:REF would drop, so an edit may call
/// a function a linked member defines that nothing called before.
#[test]
fn incremental_links_keep_unreferenced_sections() {
    if !tools() {
        return;
    }
    let t = P::new();
    let peer = t.cc_flags(
        X64,
        "peer.c",
        "int used(void){return 40;}int unused(void){return 3;}",
        &["-ffunction-sections"],
    );
    let archive = t.llvm_ar("peer.lib", &[&peer]);
    let entry = |body: &str| t.cc("entry.c", body);
    let object = entry("int used(void);int entry(void){return used()+2;}");
    let link = || {
        let out = nopdb_command(&t, &[&object, &archive])
            .arg("/opt:ref")
            .output()
            .unwrap();
        assert_ok(&out);
        out
    };
    link();
    assert_exit(&t, 42);
    entry("int used(void);int unused(void);int entry(void){return used()+unused();}");
    assert_patched(
        &link(),
        "a call to a function only /OPT:REF would have dropped",
    );
    assert_exit(&t, 43);
}

/// Data that only objects of the same patch use may move: they are all
/// relocated against its new place.
#[test]
fn data_moves_when_all_its_users_are_re_placed() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = |n: usize| {
        cv(
            &t,
            "entry.c",
            &format!(
                "extern int table[{n}];int helper(void);int entry(void){{return helper()+table[0];}}"
            ),
        )
    };
    let helper = |n: usize| {
        cv(
            &t,
            "helper.c",
            &format!("int table[{n}]={{2,3}};int helper(void){{return 40+table[{n}-1];}}"),
        )
    };
    let e = entry(4);
    let h = helper(4);
    link_replacing(&t, &e, &[h.to_str().unwrap()]);
    assert_exit(&t, 42);
    // Both users change together with the array, which outgrows its place.
    entry(8192);
    helper(8192);
    let out = link_replacing(&t, &e, &[h.to_str().unwrap()]);
    assert_patched(&out, "data whose users all re-place");
    assert_exit(&t, 42);
    assert_pdb_matches(&t);
    // Only its definer changes now: the other user keeps its address.
    helper(65536);
    let out = link_replacing(&t, &e, &[h.to_str().unwrap()]);
    assert_full(&out, "data an unchanged object uses");
}

/// rustc repartitioning a crate replaces codegen-unit objects with others
/// of new names: the patch removes the old ones and adds the new, and a
/// function that moved between them keeps its old address.
#[test]
fn codegen_units_coming_and_going_patch() {
    if !tools() {
        return;
    }
    let t = P::new();
    let unit = |name: &str, body: &str| {
        let object = t.cc(&format!("{name}.c"), body);
        let path = t.path(&format!("{name}.rcgu.o"));
        fs::copy(&object, &path).unwrap();
        path
    };
    let entry = t.cc(
        "entry.c",
        "int f(void);int g(void);static int (*volatile const p)(void)=g;int entry(void){return f()+p();}",
    );
    let first = unit("app.aaaa.1234567", "int f(void){return 40;}");
    let second = unit("app.bbbb.1234567", "int g(void){return 2;}");
    let link = |units: &[&Path]| {
        let out = Command::new(bald_executable())
            .args([
                "--no-fork",
                "--stats",
                "/incremental",
                "/entry:entry",
                "/subsystem:console",
                "/nodefaultlib",
                "/debug:full",
            ])
            .arg(format!("/out:{}", t.path("app.exe").display()))
            .arg(format!("/pdb:{}", t.path("app.pdb").display()))
            .arg(&entry)
            .args(units)
            .env_remove("BALD_CACHE")
            .output()
            .unwrap();
        assert_ok(&out);
        out
    };
    link(&[&first, &second]);
    assert_exit(&t, 42);
    fs::remove_file(&second).unwrap();
    // rustc deletes the image before each link; Windows keeps a hard link
    // of it beside the cache to put back.
    if cfg!(windows) {
        fs::remove_file(t.path("app.exe")).unwrap();
    }
    let third = unit(
        "app.cccc.7654321",
        "int h(void){return 1;}int g(void){return 2+h();}",
    );
    let out = link(&[&first, &third]);
    assert_patched(&out, "codegen units replaced");
    assert_exit(&t, 43);
    if has("llvm-pdbutil") {
        assert_pdb_matches(&t);
    }
    // Later edits patch too, with the cache still naming the old units.
    unit(
        "app.cccc.7654321",
        "int h(void){return 2;}int g(void){return 2+h();}",
    );
    assert_patched(&link(&[&first, &third]), "the new unit edited");
    assert_exit(&t, 44);
    t.cc(
        "entry.c",
        "int f(void);int g(void);static int (*volatile const p)(void)=g;int entry(void){return f()+p()+1;}",
    );
    assert_patched(&link(&[&first, &third]), "another object edited");
    assert_exit(&t, 45);
    if has("llvm-pdbutil") {
        assert_pdb_matches(&t);
    }
}

/// A library member that leaves its rebuilt archive (rustc dropping one
/// of a crate's codegen units) is removed, and what it defined moves to
/// the members that define it now.
#[test]
fn members_leaving_their_archive_are_removed() {
    if !tools() {
        return;
    }
    let t = P::new();
    let first = |body: &str| t.cc("first.c", body);
    let second = t.cc("second.c", "int g(void){return 2;}");
    let entry = t.cc(
        "entry.c",
        "int f(void);int g(void);static int (*volatile const p)(void)=g;int entry(void){return f()+p();}",
    );
    let archive = t.llvm_ar("lib.lib", &[&first("int f(void){return 40;}"), &second]);
    link_nopdb(&t, &[&entry, &archive]);
    assert_exit(&t, 42);
    fs::remove_file(&archive).unwrap();
    t.llvm_ar(
        "lib.lib",
        &[&first("int f(void){return 41;}int g(void){return 2;}")],
    );
    assert_patched(
        &link_nopdb(&t, &[&entry, &archive]),
        "a member left its archive",
    );
    assert_exit(&t, 43);
}

/// Maps can survive proven content edits, while every reported contribution
/// and symbol keeps its geometry. Re-placement is forbidden even when enabled.
#[test]
fn link_maps_patch_only_with_fixed_contribution_and_symbol_geometry() {
    if !tools() {
        return;
    }
    for styles in [vec!["lldmap"], vec!["map"], vec!["lldmap", "map"]] {
        let t = P::new();
        let object = t.cc("entry.c", "int entry(void){return 42;}");
        let flags: Vec<_> = styles
            .iter()
            .map(|style| format!("/{style}:{}", t.path(&format!("{style}.map")).display()))
            .collect();
        let flags: Vec<_> = flags.iter().map(String::as_str).collect();
        assert_full(&link_replacing(&t, &object, &flags), "cold map");
        let maps = || {
            styles
                .iter()
                .map(|style| read(&t, &format!("{style}.map")))
                .collect::<Vec<_>>()
        };
        let initial = maps();
        assert!(null(&link_replacing(&t, &object, &flags)));
        fs::remove_file(t.path(&format!("{}.map", styles[0]))).unwrap();
        assert!(null(&link_replacing(&t, &object, &flags)));
        assert_eq!(maps(), initial);
        for value in [43, 44, 42, 43] {
            // Recreate maps on the changed-input path too, including both
            // map styles simultaneously and external edits of existing maps.
            for (index, style) in styles.iter().enumerate() {
                let path = t.path(&format!("{style}.map"));
                if (value + index as i32) % 2 == 0 {
                    fs::remove_file(path).unwrap();
                } else {
                    fs::write(path, b"externally edited map").unwrap();
                }
            }
            t.cc("entry.c", &format!("int entry(void){{return {value};}}"));
            let edited = link_replacing(&t, &object, &flags);
            assert_patched(&edited, "map content edit with re-placement enabled");
            assert_eq!(maps(), initial);
            assert!(null(&link_replacing(&t, &object, &flags)));
            assert_exit(&t, value);
        }
        // A scratch link uses identical output/PDB paths. It invalidates the
        // old side-output proof; the next full link records the new generation.
        let scratch = || {
            let cached_image = read(&t, "app.exe");
            let cached_maps = maps();
            let out = incremental(&t, "app")
                .arg(&object)
                .args(&flags)
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            assert_ok(&out);
            assert_eq!(maps(), cached_maps);
            assert_eq!(read(&t, "app.exe"), cached_image);
        };
        scratch();
        assert_full(
            &link_replacing(&t, &object, &flags),
            "scratch replaced the side outputs",
        );
        let body = format!(
            "int entry(void){{volatile int x=43; {} return x;}}",
            "x += 1;".repeat(80)
        );
        t.cc("entry.c", &body);
        let grown = link_replacing(&t, &object, &flags);
        assert_full(&grown, "reported contribution size changed");
        assert!(stderr(&grown).contains("geometry"), "{}", stderr(&grown));
        assert_ne!(maps(), initial);
        assert!(null(&link_replacing(&t, &object, &flags)));
        scratch();
        assert_full(&link_replacing(&t, &object, &flags), "scratch replaced PDB");
        let cache = t.path("app.exe.bald-cache");
        let retained = PathBuf::from(format!("{}.relink-map", cache.display()));
        let original = fs::read(&retained).unwrap();
        let mut broken = original.clone();
        *broken.last_mut().unwrap() ^= 1;
        fs::write(&retained, broken).unwrap();
        fs::remove_file(t.path(&format!("{}.map", styles[0]))).unwrap();
        assert_full(&link_replacing(&t, &object, &flags), "corrupt retained map");
        assert!(null(&link_replacing(&t, &object, &flags)));
        // A well-sealed payload from the earlier image cannot be replayed.
        t.cc("entry.c", "int entry(void){return 44;}");
        assert_full(&link_replacing(&t, &object, &flags), "geometry shrank");
        fs::write(&retained, original).unwrap();
        fs::remove_file(t.path(&format!("{}.map", styles[0]))).unwrap();
        assert_full(&link_replacing(&t, &object, &flags), "old image generation");
        assert_eq!(maps(), initial);
    }
}

/// Map recovery must not hide a PDB edit or accept bytes recorded for another
/// map destination, even when the image itself has identical bytes.
#[test]
fn map_recovery_preserves_other_side_guards_and_binds_destination_paths() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc("entry.c", "int entry(void){return 42;}");
    let first = format!("/map:{}", t.path("first.map").display());
    let second = format!("/map:{}", t.path("second.map").display());
    assert_full(
        &link_replacing(&t, &object, &[&first, "/export:entry"]),
        "cold map",
    );
    let mut pdb = read(&t, "app.pdb");
    *pdb.last_mut().unwrap() ^= 1;
    fs::write(t.path("app.pdb"), pdb).unwrap();
    fs::remove_file(t.path("first.map")).unwrap();
    assert_full(
        &link_replacing(&t, &object, &[&first, "/export:entry"]),
        "PDB edit alongside missing map",
    );
    let artifact = t.path("app.exe.bald-cache.relink-map");
    let old_destination = fs::read(&artifact).unwrap();
    let image = read(&t, "app.exe");
    assert_full(
        &link_replacing(&t, &object, &[&second, "/export:entry"]),
        "new map destination",
    );
    assert_eq!(read(&t, "app.exe"), image);
    fs::write(&artifact, old_destination).unwrap();
    fs::remove_file(t.path("second.map")).unwrap();
    assert_full(
        &link_replacing(&t, &object, &[&second, "/export:entry"]),
        "record names another map path",
    );
    let without_exports = fs::read(&artifact).unwrap();
    let previous_map = read(&t, "second.map");
    let image = read(&t, "app.exe");
    let options = [&*second, "/export:entry", "/mapinfo:exports"];
    assert_full(
        &link_replacing(&t, &object, &options),
        "changed map options",
    );
    assert_eq!(read(&t, "app.exe"), image);
    assert_ne!(read(&t, "second.map"), previous_map);
    fs::write(&artifact, without_exports).unwrap();
    fs::remove_file(t.path("second.map")).unwrap();
    assert_full(
        &link_replacing(&t, &object, &options),
        "record belongs to old map options",
    );
    let expected = read(&t, "second.map");
    fs::write(t.path("second.map"), b"external edit").unwrap();
    assert!(null(&link_replacing(&t, &object, &options)));
    assert_eq!(read(&t, "second.map"), expected);
}

#[test]
fn image_base_aliases_survive_replacing_patches() {
    if !tools() {
        return;
    }
    let t = P::new();
    // A chain lld-link 23 applies: `base_alias` is referenced and sorts first.
    let aliases = t.cc("aliases.s", ".weak optional\n.set optional, __ImageBase\n.section .drectve,\"yn\"\n.ascii \" /alternatename:chosen=base_alias /alternatename:base_alias=optional /include:base_alias\"\n");
    let source = |offset: u32| {
        t.cc_flags(X64, "entry.c", &format!(
        "extern unsigned char chosen, __ImageBase; unsigned char *probe = &chosen + {offset};\nint entry(void){{return probe == &__ImageBase + {offset} ? 42 : 1;}}\n"
    ), &["-O0"])
    };
    let entry = source(0);
    assert_full(&link_nopdb(&t, &[&entry, &aliases]), "initial link");
    source(7);
    assert_patched(
        &link_nopdb(&t, &[&entry, &aliases]),
        "header alias relocation edit",
    );
    let base = u64::from_str_radix(
        header_field(&t.path("app.exe"), "ImageBase").trim_start_matches("0x"),
        16,
    )
    .unwrap();
    assert!(file_has_u64(&t.path("app.exe"), base + 7));
    assert_exit_in_prefix(&t.path("app.exe"), &t.path("wineprefix-base"), 42);
    assert!(null(&link_nopdb(&t, &[&entry, &aliases])));
    drop_cache(&t);
    assert_full(&link_nopdb(&t, &[&entry, &aliases]), "scratch link");
    assert!(file_has_u64(&t.path("app.exe"), base + 7));
    assert_exit_in_prefix(&t.path("app.exe"), &t.path("wineprefix-base"), 42);
}

/// lld-link applies `/alternatename:chosen=base_alias` only while
/// `base_alias` is referenced (its own alias, sorting first, then applies
/// first), so an edit dropping the reference leaves `chosen` undefined in a
/// relink as in a scratch link, and restoring it links again.
#[test]
fn an_alternatename_chain_follows_its_reference_across_relinks() {
    if !tools() {
        return;
    }
    let t = P::new();
    let aliases = t.cc("aliases.s", ".section .drectve,\"yn\"\n.ascii \" /alternatename:chosen=base_alias /alternatename:base_alias=target\"\n");
    let target = t.cc_flags(X64, "target.c", "int target(void){return 42;}", &["-O0"]);
    let source = |extra: &str| {
        t.cc_flags(
            X64,
            "entry.c",
            &format!("int chosen(void);{extra}int entry(void){{return chosen();}}"),
            &["-O0"],
        )
    };
    let reference = "int base_alias(void);int (*keep)(void)=base_alias;";
    let entry = source(reference);
    assert_full(
        &link_nopdb(&t, &[&entry, &aliases, &target]),
        "initial link",
    );
    assert_exit_in_prefix(&t.path("app.exe"), &t.path("wineprefix-chain"), 42);
    source("");
    let dropped = link_nopdb_output(&t, &[&entry, &aliases, &target]);
    assert!(!dropped.status.success(), "{}", stderr(&dropped));
    assert!(stderr(&dropped).contains("chosen"), "{}", stderr(&dropped));
    source(reference);
    link_nopdb(&t, &[&entry, &aliases, &target]);
    assert_exit_in_prefix(&t.path("app.exe"), &t.path("wineprefix-chain"), 42);
}

/// lld-link repeats its `/ALTERNATENAME` pass, and so applies
/// `chosen=middle` after `middle=target`, only when applying a pair loads
/// `target`'s member. An edit adding the first reference to another name
/// of that member loads it beforehand, and leaves `chosen` undefined in a
/// relink as in a scratch link.
#[test]
fn a_reference_loading_an_alias_targets_member_links_in_full() {
    if !tools() || !has("llvm-lib") {
        return;
    }
    let t = P::new();
    let aliases = t.cc("aliases.s", ".section .drectve,\"yn\"\n.ascii \" /alternatename:chosen=middle /alternatename:middle=target\"\n");
    let member = t.cc_flags(
        X64,
        "member.c",
        "int target(void){return 42;}int other(void){return 1;}",
        &["-O0"],
    );
    let library = t.llvm_lib("member.lib", &[&member]);
    let entry = t.cc_flags(
        X64,
        "entry.c",
        "int chosen(void);int middle(void);int (*keep)(void)=middle;\
         int entry(void){return chosen();}",
        &["-O0"],
    );
    let helper = |body: &str| t.cc_flags(X64, "helper.c", body, &["-O0"]);
    let object = helper("int helper(void){return 0;}");
    let inputs: [&Path; 4] = [&entry, &aliases, &object, &library];
    assert_full(&link_nopdb(&t, &inputs), "initial link");
    assert_exit_in_prefix(&t.path("app.exe"), &t.path("wineprefix-member"), 42);
    helper("int other(void);int helper(void){return other();}");
    let loaded = link_nopdb_output(&t, &inputs);
    assert!(!loaded.status.success(), "{}", stderr(&loaded));
    assert!(stderr(&loaded).contains("chosen"), "{}", stderr(&loaded));
}

/// A full link pulls no archive member for a name a loose object gives a
/// weak alias, so an edit adding such an alias for a name a linked member
/// defines must link in full rather than keep the member's definition.
#[test]
fn a_new_weak_alias_over_an_archive_member_links_in_full() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = cv(
        &t,
        "entry.c",
        "int chosen(void);int other(void);int entry(void){return chosen()+other();}",
    );
    let member = cv(
        &t,
        "member.c",
        "volatile unsigned long long marker = 0x5a17e0c3d2b1f48eULL;\
         int chosen(void){return (int)marker;}",
    );
    let archive = t.llvm_ar("chosen.lib", &[&member]);
    let helper = |body: &str| cv(&t, "helper.c", body);
    let plain = "int other(void){return 1;}";
    let weak = "int other(void){return 1;}__attribute__((weak)) int chosen(void){return 41;}";
    let edited = "int other(void){return 2;}__attribute__((weak)) int chosen(void){return 41;}";
    let extra = [entry.to_str().unwrap(), archive.to_str().unwrap()];
    let object = helper(plain);
    assert_full(&link_replacing(&t, &object, &extra), "first link");
    assert!(file_has_u64(&t.path("app.exe"), 0x5a17_e0c3_d2b1_f48e));
    helper(weak);
    let out = link_replacing(&t, &object, &extra);
    assert_full(&out, "weak alias added");
    assert!(stderr(&out).contains("a weak alias"), "{}", stderr(&out));
    assert!(!file_has_u64(&t.path("app.exe"), 0x5a17_e0c3_d2b1_f48e));
    assert_exit(&t, 42);
    // The alias, once linked, no longer stands in a patch's way.
    helper(edited);
    assert_patched(&link_replacing(&t, &object, &extra), "body edit");
    assert_exit(&t, 43);
}

/// A weak alias the full link saw lose to an archive member (pulled in for
/// another name it defines) is no reason to link in full: an edit beside it
/// re-places, and the member keeps the name, as a fresh link resolves it.
#[test]
fn a_weak_alias_an_archive_member_already_overrides_still_patches() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = cv(
        &t,
        "entry.c",
        "int chosen(void);int other(void);int needed(void);\
         int entry(void){return chosen()+other()+needed();}",
    );
    let member = cv(
        &t,
        "member.c",
        "volatile unsigned long long marker = 0x5a17e0c3d2b1f48eULL;\
         int chosen(void){return (int)(marker>>60);}int needed(void){return 30;}",
    );
    let archive = t.llvm_ar("chosen.lib", &[&member]);
    let helper = |other: u32| {
        cv(
            &t,
            "helper.c",
            &format!(
                "int other(void){{return {other};}}int pad{other}(void){{return 0;}}\
                 __attribute__((weak)) int chosen(void){{return 41;}}"
            ),
        )
    };
    let extra = [entry.to_str().unwrap(), archive.to_str().unwrap()];
    let object = helper(1);
    assert_full(&link_replacing(&t, &object, &extra), "first link");
    assert!(file_has_u64(&t.path("app.exe"), 0x5a17_e0c3_d2b1_f48e));
    for other in [2, 3] {
        helper(other);
        assert_patched(&link_replacing(&t, &object, &extra), "body edit");
        assert!(file_has_u64(&t.path("app.exe"), 0x5a17_e0c3_d2b1_f48e));
        assert_exit_in_prefix(&t.path("app.exe"), &t.path("wineprefix"), 35 + other as i32);
    }
}

/// Flip `path`'s last byte in place, keeping its size.
#[cfg(unix)]
fn flip_last_byte(path: &Path) {
    let bytes = fs::read(path).unwrap();
    let last = bytes.len() - 1;
    let file = fs::File::options().write(true).open(path).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&file, &[bytes[last] ^ 1], last as u64).unwrap();
}

/// On a filesystem with coarse times the cache records the image's digest,
/// which full links and patches take from the bytes they wrote rather than
/// read back: the untouched image null-links against it, and an edit within
/// the tick, which moves no time, relinks. Skipped without FUSE.
#[cfg(unix)]
#[test]
fn coarse_times_prove_the_image_by_the_digest_it_was_written_with() {
    if !tools() {
        return;
    }
    let Some(mount) = CoarseMount::new() else {
        return;
    };
    let t = P {
        dir: tempfile::tempdir_in(mount.path()).unwrap(),
    };
    let o = t.cc("entry.c", "int entry(void){return 42;}");
    let output = t.path("app.exe");
    CoarseMount::start_of_second();
    assert_full(&link(&t, &o, &[]), "first link");
    let image = read(&t, "app.exe");
    flip_last_byte(&output);
    assert_full(&link(&t, &o, &[]), "edited after a full link");
    assert_eq!(read(&t, "app.exe"), image);
    assert!(null(&link(&t, &o, &[])), "the written digest proves it");
    CoarseMount::start_of_second();
    t.cc("entry.c", "int entry(void){return 43;}");
    assert_patched(&link(&t, &o, &[]), "patch");
    let patched = read(&t, "app.exe");
    assert!(null(&link(&t, &o, &[])), "the patched digest proves it");
    flip_last_byte(&output);
    assert_full(&link(&t, &o, &[]), "edited after a patch");
    assert_eq!(read(&t, "app.exe"), patched);
}

/// Shared inspection ceilings belong to that proof, not to PE's larger
/// backend. A refusal there must still let the format try its own patch.
#[test]
fn shared_file_inspection_limit_still_tries_the_pe_backend() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = t.cc("entry.c", "int f000(void); int entry(void){return f000();}");
    let objects: Vec<_> = (0..129)
        .map(|i| {
            t.cc(
                &format!("f{i:03}.c"),
                &format!("int f{i:03}(void){{return 42;}}"),
            )
        })
        .collect();
    let inputs: Vec<_> = std::iter::once(entry.as_path())
        .chain(objects.iter().map(PathBuf::as_path))
        .collect();
    assert_full(&link_nopdb(&t, &inputs), "cold");
    assert!(null(&link_nopdb(&t, &inputs)));
    for value in [43, 42, 43] {
        for i in 0..129 {
            t.cc(
                &format!("f{i:03}.c"),
                &format!("int f{i:03}(void){{return {value};}}"),
            );
        }
        let out = link_nopdb(&t, &inputs);
        assert_patched(&out, "PE must retry after the shared 128-file ceiling");
        assert!(!stderr(&out).contains("fast relink declined"));
        assert!(null(&link_nopdb(&t, &inputs)));
        assert_exit(&t, value);
        let scratch = Command::new(bald_executable())
            .args([
                "--no-fork",
                "/incremental",
                "/entry:entry",
                "/subsystem:console",
                "/nodefaultlib",
            ])
            .arg(format!("/out:{}", t.path("scratch.exe").display()))
            .args(&inputs)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert_ok(&scratch);
        assert_eq!(read(&t, "app.exe"), read(&t, "scratch.exe"));
    }
}

#[test]
fn missing_nonmap_artifacts_replay_the_current_generation_after_pdb_patches() {
    if !tools() {
        return;
    }
    let t = P::new();
    let source = |value| {
        format!(
            "__attribute__((noinline)) int helper(void){{return {value};}} int entry(void){{return helper();}}"
        )
    };
    let object = cv(&t, "entry.c", &source(42));
    let flags = [
        "/manifest".to_owned(),
        "/export:entry".to_owned(),
        "/pdbaltpath:app.pdb".to_owned(),
        format!("/implib:{}", t.path("out.lib").display()),
        "--output-def".to_owned(),
        t.path("out.def").to_string_lossy().into_owned(),
    ];
    let flags: Vec<_> = flags.iter().map(String::as_str).collect();
    assert_full(&link_replacing(&t, &object, &flags), "cold");
    for (index, value) in [42, 43, 44, 42, 43].into_iter().enumerate() {
        if index != 0 {
            cv(&t, "entry.c", &source(value));
            let linked = link_replacing(&t, &object, &flags);
            assert!(
                patched(&linked) || stderr(&linked).contains("incremental replan:"),
                "{}",
                stderr(&linked)
            );
        }
        for name in ["app.pdb", "app.exe.manifest", "out.lib", "out.def"] {
            let expected = read(&t, name);
            fs::remove_file(t.path(name)).unwrap();
            let restored = link_replacing(&t, &object, &flags);
            assert!(null(&restored), "missing {name}: {}", stderr(&restored));
            assert_eq!(read(&t, name), expected, "{name}");
            assert!(null(&link_replacing(&t, &object, &flags)));
        }
    }
    let expected = read(&t, "out.def");
    fs::write(t.path("out.def"), b"external edit").unwrap();
    assert!(!null(&link_replacing(&t, &object, &flags)));
    assert_eq!(read(&t, "out.def"), expected);
    let image = read(&t, "app.exe");
    let pdb = read(&t, "app.pdb");
    assert_ok(
        &incremental(&t, "app")
            .arg(&object)
            .args(&flags)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap(),
    );
    assert!(
        read(&t, "app.exe") == image,
        "recovery differs from scratch image"
    );
    assert!(
        read(&t, "app.pdb") == pdb,
        "recovery differs from scratch PDB"
    );
}

fn import_entry(t: &P) -> PathBuf {
    cv(
        t,
        "entry.c",
        "unsigned long GetTickCount(void);int helper(void);\
         int entry(void){return helper()+(int)(GetTickCount()&0);}",
    )
}

#[test]
fn edits_to_unselected_native_thin_members_keep_the_fast_path() {
    if !tools() || !has("llvm-ar") {
        return;
    }
    let t = P::new();
    let entry = t.cc(
        "entry.c",
        "int provider(void); int entry(void){ return provider(); }",
    );
    let provider = t.cc("provider.c", "int provider(void){ return 42; }");
    let unused = t.cc("unused.c", "int unused(void){ return 7; }");
    let archive = t.path("thin.lib");
    let ar = || {
        let mut cmd = Command::new("llvm-ar");
        cmd.arg("crsT").arg(&archive).arg(&provider).arg(&unused);
        let out = cmd.output().unwrap();
        assert_ok(&out);
    };
    ar();
    let inputs = [entry.as_path(), archive.as_path()];
    link_nopdb(&t, &inputs);
    assert!(null(&link_nopdb(&t, &inputs)));
    let before = read(&t, "app.exe");
    t.cc("unused.c", "int unused(void){ return 9; }");
    // Extraction reads only the members the archive index selects, so an
    // unselected thin member is not an input and its edit relinks as null.
    assert!(
        null(&link_nopdb(&t, &inputs)),
        "unselected native thin member"
    );
    assert_eq!(before, read(&t, "app.exe"));
    assert!(null(&link_nopdb(&t, &inputs)));
}

/// A crash after a patch wrote everything but the final output identity
/// (`BALD_INTERNAL_TEST_COMMIT_CRASH`) must leave a cache no relink trusts,
/// for the in-place patch and the re-placing one, and on whole-second
/// timestamps too: the next link is full.
#[cfg(unix)]
#[test]
fn a_crash_before_the_commit_marker_forces_a_full_link() {
    use std::os::unix::process::ExitStatusExt as _;
    if !tools() {
        return;
    }
    let mount = CoarseMount::new();
    for (coarse, replace) in [(false, false), (false, true), (true, false), (true, true)] {
        let t = match (&mount, coarse) {
            (_, false) => P {
                dir: tempfile::tempdir().unwrap(),
            },
            (Some(mount), true) => P {
                dir: tempfile::tempdir_in(mount.path()).unwrap(),
            },
            (None, true) => continue,
        };
        let context = format!("coarse: {coarse}, re-placing: {replace}");
        let relink = |object: &Path| {
            if replace {
                link_replacing(&t, object, &[])
            } else {
                link(&t, object, &[])
            }
        };
        let o = t.cc("entry.c", "int entry(void){return 42;}");
        if coarse {
            CoarseMount::start_of_second();
        }
        assert_full(&relink(&o), &context);
        t.cc("entry.c", "int entry(void){return 43;}");
        let mut crashed = incremental(&t, "app");
        crashed
            .arg("--stats")
            .arg(&o)
            .env_remove("BALD_CACHE")
            .env("BALD_INTERNAL_TEST_COMMIT_CRASH", "1");
        if !replace {
            crashed.env("BALD_INTERNAL_TEST_PE_REPLACE", "0");
        }
        let crashed = crashed.output().unwrap();
        assert_eq!(
            crashed.status.signal(),
            Some(libc::SIGABRT),
            "{context}: the patch did not reach its commit: {}",
            stderr(&crashed)
        );
        assert_full(&relink(&o), &context);
        assert!(null(&relink(&o)), "{context}");
    }
}
