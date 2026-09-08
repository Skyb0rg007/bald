use bald_test_support::pe::*;
use std::{
    path::Path,
    process::{Command, Output},
};
fn link(t: &P, object: &Path, extra: &[&str]) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "--stats",
            "/incremental",
            "/entry:entry",
            "/nodefaultlib",
            "/debug:full",
        ])
        .arg(format!("/out:{}", t.path("app.exe").display()))
        .arg(format!("/pdb:{}", t.path("app.pdb").display()))
        .arg(object)
        .args(extra)
        .env_remove("BALD_CACHE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}
fn null(out: &Output) -> bool {
    String::from_utf8_lossy(&out.stderr).contains("null-link")
}
#[test]
fn null_touch_changed_input_and_side_output_recovery() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(void){return 42;}");
    assert!(!null(&link(&t, &o, &[])));
    let image = std::fs::read(t.path("app.exe")).unwrap();
    let pdb = std::fs::read(t.path("app.pdb")).unwrap();
    let result = link(&t, &o, &[]);
    assert!(null(&result), "{}", String::from_utf8_lossy(&result.stderr));
    assert!(null(&link(&t, &o, &[])));
    std::fs::OpenOptions::new()
        .write(true)
        .open(&o)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(std::time::SystemTime::now()))
        .unwrap();
    assert!(null(&link(&t, &o, &[])));
    for name in [
        "app.pdb",
        "app.exe",
        "app.exe.bald-cache",
        "app.exe.bald-cache.pe-outputs",
    ] {
        std::fs::remove_file(t.path(name)).unwrap();
        assert!(!null(&link(&t, &o, &[])), "missing {name}");
        assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
        assert_eq!(std::fs::read(t.path("app.pdb")).unwrap(), pdb);
        assert!(null(&link(&t, &o, &[])));
    }
    assert!(!null(&link(&t, &o, &["/subsystem:windows"])));
    assert!(null(&link(&t, &o, &["/subsystem:windows"])));
    t.cc("entry.c", "int entry(void){return 43;}");
    assert!(!null(&link(&t, &o, &[])));
    assert_ne!(std::fs::read(t.path("app.exe")).unwrap(), image);
}
#[test]
fn missing_library_candidate_appearing_invalidates_null() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o=t.cc("entry.c", "#pragma comment(linker, \"/defaultlib:helper\")\nint value(void); int entry(void){return value();}");
    let a = t.path("early");
    let b = t.path("late");
    std::fs::create_dir(&a).unwrap();
    std::fs::create_dir(&b).unwrap();
    let helper = t.cc("helper.c", "int value(void){return 42;}");
    let make_lib = |path: &Path| {
        let result = Command::new("llvm-ar")
            .args(["rcs"])
            .arg(path)
            .arg(&helper)
            .output()
            .unwrap();
        assert!(result.status.success());
    };
    make_lib(&b.join("helper.lib"));
    let dirs = [
        format!("/libpath:{}", a.display()),
        format!("/libpath:{}", b.display()),
    ];
    // /NODEFAULTLIB from the helper command is overridden for this test by
    // naming the searched archive explicitly instead of a directive.
    let args = [dirs[0].as_str(), dirs[1].as_str(), "-lhelper"];
    assert!(!null(&link(&t, &o, &args)));
    assert!(null(&link(&t, &o, &args)));
    make_lib(&a.join("helper.lib"));
    assert!(!null(&link(&t, &o, &args)));
    assert!(null(&link(&t, &o, &args)));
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
    let out = link(&t, &o, &[]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("patch-link"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let image = std::fs::read(t.path("app.exe")).unwrap();
    let pdb = std::fs::read(t.path("app.pdb")).unwrap();
    assert!(null(&link(&t, &o, &[])));
    std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
    link(&t, &o, &[]);
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
    assert_eq!(std::fs::read(t.path("app.pdb")).unwrap(), pdb);
    if cfg!(windows) {
        assert_eq!(
            Command::new(t.path("app.exe")).status().unwrap().code(),
            Some(43)
        );
    }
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
    let out = link(&t, &o, &["/debug:none"]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("patch-link"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(t.path("app.exe")).unwrap();
    std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
    link(&t, &o, &["/debug:none"]);
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), bytes);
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
    let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
    let bytes = std::fs::read(&path).unwrap();
    std::fs::rename(&path, t.path("previous.pdb")).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(mtime))
        .unwrap();
    assert!(!null(&link(&t, &o, &[])));
    for broken in [vec![], b"BPEPAT01".to_vec(), vec![0xff; 300]] {
        std::fs::write(t.path("app.exe.bald-cache.pe-patch"), broken).unwrap();
        t.cc("entry.c", "int entry(void){return 43;}");
        let out = link(&t, &o, &[]);
        assert!(!String::from_utf8_lossy(&out.stderr).contains("patch-link"));
        std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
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
    let before = std::fs::read(t.path("app.d")).unwrap();
    assert!(null(&link(&t, &o, &[&option])));
    assert_eq!(std::fs::read(t.path("app.d")).unwrap(), before);
    t.cc("entry.c", "int entry(void){return 43;}");
    link(&t, &o, &[&option]);
    assert_eq!(std::fs::read(t.path("app.d")).unwrap(), before);
}

#[test]
fn arm64_fixed_size_edit_matches_fresh_pdb_and_image() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc_target(
        "aarch64-pc-windows-msvc",
        "entry.c",
        "int entry(void){return 42;}",
    );
    link(&t, &o, &["/machine:arm64"]);
    t.cc_target(
        "aarch64-pc-windows-msvc",
        "entry.c",
        "int entry(void){return 43;}",
    );
    let out = link(&t, &o, &["/machine:arm64"]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("patch-link"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let image = std::fs::read(t.path("app.exe")).unwrap();
    let pdb = std::fs::read(t.path("app.pdb")).unwrap();
    std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
    link(&t, &o, &["/machine:arm64"]);
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
    assert_eq!(std::fs::read(t.path("app.pdb")).unwrap(), pdb);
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
    let out = link(&t, &o, &[]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("patch-link"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let image = std::fs::read(t.path("app.exe")).unwrap();
    std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
    link(&t, &o, &[]);
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
    t.cc("entry.s", &source(44, "second"));
    let out = link(&t, &o, &[]);
    assert!(!String::from_utf8_lossy(&out.stderr).contains("patch-link"));
    if cfg!(windows) {
        assert_eq!(
            Command::new(t.path("app.exe")).status().unwrap().code(),
            Some(44)
        );
    }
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
    let out = link(&t, &o, &[]);
    assert!(!String::from_utf8_lossy(&out.stderr).contains("patch-link"));
    let image = std::fs::read(t.path("app.exe")).unwrap();
    std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
    link(&t, &o, &[]);
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
}

fn full_link(out: &Output) -> bool {
    !null(out) && !String::from_utf8_lossy(&out.stderr).contains("patch-link")
}
fn equal_to_scratch(t: &P, object: &Path, extra: &[&str]) {
    let image = std::fs::read(t.path("app.exe")).unwrap();
    let pdb = std::fs::read(t.path("app.pdb")).unwrap();
    assert!(null(&link(t, object, extra)));
    std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
    let full = link(t, object, extra);
    assert!(full_link(&full));
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
    assert_eq!(std::fs::read(t.path("app.pdb")).unwrap(), pdb);
}

#[test]
fn codeview_edits_and_fallbacks_match_scratch() {
    if !tools() {
        return;
    }
    for target in ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"] {
        let t = P::new();
        let peer = t.cc_target(target, "peer.c", "int peer(void){return 39;}");
        let extra = [peer.to_str().unwrap()];
        let compile =
            |text: &str| t.cc_flags(target, "entry.c", text, &["-g", "-gcodeview", "-O0"]);
        let initial = if target.starts_with("aarch64") {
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
            let out = link(&t, &object, &extra);
            assert!(!null(&out));
            equal_to_scratch(&t, &object, &extra);
        }
        if cfg!(windows) && target.starts_with("x86_64") {
            assert_eq!(
                Command::new(t.path("app.exe")).status().unwrap().code(),
                Some(42)
            );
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
        t.cc("entry.s", &format!(
        ".text\n.globl entry\nentry:\n .fill {padding},1,0x90\n leaq value(%rip),%rcx\n movl (%rcx),%eax\n retq\n.data\nvalue: .long 42\n .quad entry\n {second}\n"
    ))
    };
    let object = compile(2, ".quad 0");
    link(&t, &object, &extra);
    for (padding, second) in [(5, ".quad value"), (2, ".quad entry"), (2, ".quad 0")] {
        compile(padding, second);
        let out = link(&t, &object, &extra);
        assert!(full_link(&out), "{}", String::from_utf8_lossy(&out.stderr));
        equal_to_scratch(&t, &object, &extra);
    }
    if cfg!(windows) {
        assert_eq!(
            Command::new(t.path("app.exe")).status().unwrap().code(),
            Some(42)
        );
    }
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
        t.cc_flags("x86_64-pc-windows-msvc","entry.c",&format!("struct Big {{{members}}}; int entry(void){{struct Big *value=0;return value==0?42:43;}}"),&["-g","-gcodeview","-O0"])
    };
    let object = compile(1);
    link(&t, &object, &extra);
    let small = std::fs::metadata(t.path("app.pdb")).unwrap().len();
    compile(1000);
    let out = link(&t, &object, &extra);
    assert!(full_link(&out), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(std::fs::metadata(t.path("app.pdb")).unwrap().len() > small);
    equal_to_scratch(&t, &object, &extra);
    compile(1);
    let out = link(&t, &object, &extra);
    assert!(full_link(&out), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::metadata(t.path("app.pdb")).unwrap().len(), small);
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
        let regs = if grow {
            &['b', 's', 'd', '2', '3'][..]
        } else {
            &['b', 's', 'd'][..]
        };
        let names = regs
            .iter()
            .map(|r| match r {
                'b' => "rbx",
                's' => "rsi",
                'd' => "rdi",
                '2' => "r12",
                _ => "r13",
            })
            .collect::<Vec<_>>();
        let push = names
            .iter()
            .map(|r| format!("pushq %{r}\n.seh_pushreg %{r}\n"))
            .collect::<String>();
        let pop = names
            .iter()
            .rev()
            .map(|r| format!("popq %{r}\n"))
            .collect::<String>();
        t.cc("entry.s", &format!(".text\n.globl entry\n.seh_proc entry\nentry:\n{push}subq $32,%rsp\n.seh_stackalloc 32\n.seh_endprologue\nmovl $42,%eax\naddq $32,%rsp\n{pop}retq\n.seh_endproc\n"))
    };
    let object = compile(false);
    link(&t, &object, &extra);
    for grow in [true, false] {
        compile(grow);
        let out = link(&t, &object, &extra);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("patch-link"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        equal_to_scratch(&t, &object, &extra);
        if cfg!(windows) {
            assert_eq!(
                Command::new(t.path("app.exe")).status().unwrap().code(),
                Some(42)
            );
        }
    }
}

#[test]
fn merged_data_uses_destination_code_padding_after_incremental_edits() {
    if !tools() {
        return;
    }
    for target in ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"] {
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
            let out = link(&t, &object, &extra);
            assert!(String::from_utf8_lossy(&out.stderr).contains("patch-link"));
            equal_to_scratch(&t, &object, &extra);
        }
    }
}

#[test]
fn fixed_codeview_lines_and_checksums_patch_without_rebuilding_pdb() {
    if !tools() {
        return;
    }
    for target in ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"] {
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
            let out = link(&t, &object, &[]);
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("patch-link"),
                "{target}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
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
        t.cc_flags(
            "x86_64-pc-windows-msvc",
            "entry.c",
            &format!(
                "{}int entry(void){{volatile int v=0;\n{body}return v;}}\n",
                "\n".repeat(lines)
            ),
            &["-g", "-gcodeview", "-O0"],
        )
    };
    let object = compile(0);
    link(&t, &object, &[]);
    let before = std::fs::read(t.path("app.pdb")).unwrap();
    compile(5);
    let out = link(&t, &object, &[]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("patch-link"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let after = std::fs::read(t.path("app.pdb")).unwrap();
    assert!(before.iter().zip(&after).filter(|(a, b)| a != b).count() > 700);
    equal_to_scratch(&t, &object, &[]);
    // Preserve identity and mtime so the range proof itself must catch damage.
    let at = before
        .iter()
        .zip(&after)
        .enumerate()
        .rfind(|(_, (a, b))| a != b)
        .unwrap()
        .0;
    let path = t.path("app.pdb");
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    let mut corrupted = after;
    corrupted[at] ^= 0x80;
    std::fs::write(&path, corrupted).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(modified))
        .unwrap();
    compile(0);
    let out = link(&t, &object, &[]);
    assert!(full_link(&out), "{}", String::from_utf8_lossy(&out.stderr));
    equal_to_scratch(&t, &object, &[]);
}

#[test]
fn archive_members_keep_guid_identity_without_per_member_patch_records() {
    if !tools() {
        return;
    }
    let t = P::new();
    let member = t.cc("peer.c", "int peer(void){return 39;}");
    let archive = t.path("peer.lib");
    let pack = || {
        assert!(
            Command::new("llvm-ar")
                .arg("rcs")
                .arg(&archive)
                .arg(&member)
                .status()
                .unwrap()
                .success()
        );
    };
    pack();
    let compile = |n| {
        t.cc_flags(
            "x86_64-pc-windows-msvc",
            "entry(member).c",
            &format!("int peer(void);int entry(void){{return peer()+{n};}}"),
            &["-g", "-gcodeview"],
        )
    };
    let object = compile(3);
    let extra = [archive.to_str().unwrap()];
    link(&t, &object, &extra);
    // Keep code and all resolution metadata identical; only source checksum changes.
    t.cc_flags(
        "x86_64-pc-windows-msvc",
        "entry(member).c",
        "int peer(void);int entry(void){return peer()+3;} /* edit */",
        &["-g", "-gcodeview"],
    );
    let out = link(&t, &object, &extra);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("patch-link"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    equal_to_scratch(&t, &object, &extra);
    t.cc("peer.c", "int peer(void){return 40;}");
    pack();
    let out = link(&t, &object, &extra);
    assert!(full_link(&out), "{}", String::from_utf8_lossy(&out.stderr));
    equal_to_scratch(&t, &object, &extra);
}

#[test]
fn exact_match_debug_comdats_remain_protected() {
    if !tools() {
        return;
    }
    let t = P::new();
    let compile = |checksum| {
        t.cc("entry.s", &format!(".text\n.globl entry\nentry: movl $42,%eax\nretq\n.section .debug$S,\"dr\",same_contents,debug_key\n.globl debug_key\ndebug_key:\n.long 4,0xf4,8,0\n.byte 1,1,{checksum},0\n"))
    };
    let object = compile(42);
    link(&t, &object, &[]);
    compile(43);
    let out = link(&t, &object, &[]);
    assert!(full_link(&out), "{}", String::from_utf8_lossy(&out.stderr));
    equal_to_scratch(&t, &object, &[]);
}

#[test]
fn function_growth_repairs_pdb_sizes_and_reuses_slots() {
    if !tools() {
        return;
    }
    for target in ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"] {
        let t = P::new();
        let compile = |n| {
            t.cc_flags(
                target,
                "entry.c",
                &format!(
                    "int entry(void){{volatile int value=42;\n{}return value;}}\n",
                    "value+=1;\n".repeat(n)
                ),
                &["-g", "-gcodeview", "-O0"],
            )
        };
        let object = compile(14);
        link(&t, &object, &[]);
        for n in [15, 14, 15] {
            compile(n);
            let out = link(&t, &object, &[]);
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("patch-link"),
                "{target}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            if cfg!(windows) && target.starts_with("x86_64") {
                assert_eq!(
                    Command::new(t.path("app.exe")).status().unwrap().code(),
                    Some(42 + n as i32)
                );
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
        t.cc_flags("x86_64-pc-windows-msvc","entry.c",&format!("struct Box {{{kind} {name};}};int entry(void){{struct Box volatile box={{42}};return 42;}}"),&["-g","-gcodeview","-O0"])
    };
    let object = compile("int", "value");
    link(&t, &object, &[]);
    for (kind, name) in [
        ("unsigned", "value"),
        ("unsigned", "value_with_a_much_longer_name"),
        ("int", "value"),
    ] {
        compile(kind, name);
        let out = link(&t, &object, &[]);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("patch-link"),
            "{kind}/{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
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
        t.cc_flags(
            "x86_64-pc-windows-msvc",
            "entry.c",
            &format!(
                "int entry(void){{volatile int value=42;\n{}return value;}}\n",
                "value+=1;\n".repeat(n)
            ),
            &["-g", "-gcodeview", "-O0"],
        )
    };
    let object = compile(1100);
    link(&t, &object, &["/pdbpagesize:512"]);
    let before = std::fs::metadata(t.path("app.pdb")).unwrap().len();
    compile(1400);
    let out = link(&t, &object, &["/pdbpagesize:512"]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("patch-link"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(std::fs::metadata(t.path("app.pdb")).unwrap().len() > before);
    equal_to_scratch(&t, &object, &["/pdbpagesize:512"]);
    compile(1100);
    let out = link(&t, &object, &["/pdbpagesize:512"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("patch-link"));
    assert_eq!(std::fs::metadata(t.path("app.pdb")).unwrap().len(), before);
    equal_to_scratch(&t, &object, &["/pdbpagesize:512"]);
}

#[test]
fn shared_type_payload_changes_fall_back() {
    if !tools() {
        return;
    }
    let t = P::new();
    let compile = |kind| {
        t.cc_flags("x86_64-pc-windows-msvc", "entry.c", &format!("struct Box {{{kind} value;}};int peer(void);int entry(void){{struct Box volatile box={{42}};return peer();}}"), &["-g", "-gcodeview", "-O0"])
    };
    let peer = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "peer.c",
        "struct Box {int value;};int peer(void){struct Box volatile box={42};return box.value;}",
        &["-g", "-gcodeview", "-O0"],
    );
    let extra = [peer.to_str().unwrap()];
    let object = compile("int");
    link(&t, &object, &extra);
    compile("unsigned");
    let out = link(&t, &object, &extra);
    assert!(full_link(&out), "{}", String::from_utf8_lossy(&out.stderr));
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
        t.cc_flags("x86_64-pc-windows-msvc", "entry.c", &format!("int peer(void);int entry(void){{volatile int value=0;\n{}return value+peer();}}\nint last(void){{return peer();}}", "value+=1;\n".repeat(n)), &["-g", "-gcodeview", "-O0", "-ffunction-sections"])
    };
    let object = compile(8);
    link(&t, &object, &extra);
    for n in [9, 8] {
        compile(n);
        let out = link(&t, &object, &extra);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("patch-link"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if cfg!(windows) {
            assert_eq!(
                Command::new(t.path("app.exe")).status().unwrap().code(),
                Some(42 + n as i32)
            );
        }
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
        t.cc_flags("x86_64-pc-windows-msvc", "entry.c", &format!("struct Box {{int {name};}};int peer(void);int entry(void){{struct Box volatile box={{42}};return peer();}}"), &["-g", "-gcodeview", "-O0"])
    };
    let peer = |prefix| {
        t.cc_flags(
            "x86_64-pc-windows-msvc",
            "peer.c",
            &format!("{prefix}int peer(void){{return 42;}}"),
            &["-g", "-gcodeview", "-O0"],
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
        let out = link(&t, &object, &extra);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("patch-link"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    equal_to_scratch(&t, &object, &extra);
}
