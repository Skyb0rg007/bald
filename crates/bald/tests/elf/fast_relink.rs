#![cfg(not(windows))]

//! ELF end-to-end tests: fast relink.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::glibc_static_available;
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use bald_test_support_dynamic::elf_dynamic::clang_llvmgold_available;
use bald_test_support_elf::elf_cache::{
    DRIFT_F_BASE, DRIFT_F_EDIT, DRIFT_MAIN, FAST_A_ASM, FAST_START_ASM, assert_verdict,
};
use bald_test_support_elf::elf_harness::{
    assert_success, driver, link_image, write_file, x86_64_host,
};
use std::process::Command;

const DRIFT_FLAGS: &[&str] = &["-O1", "-ffunction-sections", "-fno-pic"];
const UNCACHED: &[(&str, &str)] = &[("BALD_CACHE", "0")];

/// Rewrite `path` with its own bytes: a new mtime, the same content.
fn churn(path: &std::path::Path) {
    let bytes = std::fs::read(path).unwrap();
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn full_relink_overwrites_poisoned_tail_padding() {
    use std::os::unix::fs::MetadataExt as _;
    if !elf_x86_64_host() {
        return;
    }
    for padding in 1..=8 {
        let mut t = TestDir::new();
        t.compile(
            "start.s",
            &format!(
                ".global _start\n.text\n_start: mov $60,%eax; xor %edi,%edi; syscall\n\
                 .section .trailing,\"\",@progbits\n.fill {padding},1,42\n"
            ),
            &[],
        );
        let exe = t.path("out");
        let link = || {
            link_image(
                &t,
                "out",
                &["--no-fork", "--build-id=sha1"],
                &[("BALD_CACHE", "off")],
            )
        };
        let fresh = link();
        let inode = std::fs::metadata(&exe).unwrap().ino();
        std::fs::write(&exe, vec![0xa5; fresh.len()]).unwrap();
        link();
        assert_eq!(std::fs::metadata(&exe).unwrap().ino(), inode);
        assert_eq!(std::fs::read(&exe).unwrap(), fresh, "padding {padding}");
        assert_eq!(run(&exe).status.code(), Some(0));
    }
}

#[test]
fn fast_relink_null_and_touch() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(0x2a));
    let cache = t.path("out.bald-cache");
    assert_eq!(
        std::fs::read(&cache).unwrap()[102],
        0,
        "full link armed hint"
    );

    // Unchanged relink: null.
    let (_, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "null");
    assert_eq!(
        std::fs::read(&cache).unwrap()[102],
        1,
        "null link did not arm hint"
    );

    // Timestamp churn with identical bytes: still null (content-verified).
    churn(&t.path("a.o"));
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "null");
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // A full link clears the hint even when it only updates the cache in place.
    let (_, out) = t.link(&["--no-fork", "--stats", "--incremental"]);
    assert_verdict(&out, "full");
    assert_eq!(
        std::fs::read(&cache).unwrap()[102],
        0,
        "full link kept hint"
    );
}

#[test]
fn same_size_edits_that_keep_the_mtime_still_relink() {
    if !x86_64_host() {
        return;
    }
    // `cp -p` rewrites a file in place and restores its mtime; `rsync -a`
    // renames a new file into place with the old mtime. Size and mtime alone
    // would call either input unchanged and null-link a stale output.
    for rename in [false, true] {
        let mut t = TestDir::new();
        t.compile("a.s", FAST_A_ASM, &[]);
        t.compile("start.s", FAST_START_ASM, &[]);
        let (exe, out) = t.link(&["--no-fork", "--stats"]);
        assert_verdict(&out, "full");
        assert_eq!(run(&exe).status.code(), Some(0x2a));

        let object = t.path("a.o");
        let mtime = std::fs::metadata(&object).unwrap().modified().unwrap();
        let mut bytes = std::fs::read(&object).unwrap();
        let imm = bytes
            .windows(5)
            .position(|w| w == [0xb8, 0x2a, 0, 0, 0])
            .expect("movl $0x2a, %eax");
        bytes[imm + 1] = 0x2b;
        let written = if rename {
            t.path("a.o.new")
        } else {
            object.clone()
        };
        std::fs::write(&written, &bytes).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&written)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        if rename {
            std::fs::rename(&written, &object).unwrap();
        }
        assert_eq!(
            std::fs::metadata(&object).unwrap().modified().unwrap(),
            mtime
        );

        let (exe, out) = t.link(&["--no-fork", "--stats"]);
        assert_eq!(
            run(&exe).status.code(),
            Some(0x2b),
            "rename={rename}: stale output\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn an_input_rewritten_while_the_cache_is_written_still_relinks() {
    if !x86_64_host() {
        return;
    }
    // The fork parent returns before its child hashes the inputs for the
    // cache. A mapped input rewritten in that window (same size, new mtime)
    // once had its new bytes hashed beside its old times, so the next link
    // took the new mtime for a touch and null-linked a stale output.
    let mut t = TestDir::new();
    const DATA: usize = 60 << 20; // mapped, and under the 64 MiB rehash cap
    t.compile(
        "start.s",
        ".globl _start\n.text\n_start: movzbl marker(%rip), %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let big = t.compile(
        "big.s",
        &format!(
            ".data\n.fill {}, 1, 0\n.globl marker\nmarker: .byte 1\n",
            DATA - 1
        ),
        &[],
    );
    // The marker is the last byte of the one section DATA bytes long.
    let bytes = std::fs::read(&big).unwrap();
    let field = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
    let shoff = field(0x28);
    let shnum = u16::from_le_bytes([bytes[0x3c], bytes[0x3d]]) as usize;
    let marker = (0..shnum)
        .map(|i| shoff + i * 64)
        .find(|&header| field(header + 0x20) == DATA)
        .map(|header| field(header + 0x18) + DATA - 1)
        .unwrap();
    assert_eq!(bytes[marker], 1);
    let set_marker = |value: u8| {
        use std::os::unix::fs::FileExt as _;
        let file = std::fs::File::options().write(true).open(&big).unwrap();
        file.write_all_at(&[value], marker as u64).unwrap();
    };
    let link = || {
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(t.path(""))
            .args(["start.o", "big.o", "-o", "out"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    link();
    set_marker(2);
    // Let the teardown child finish writing the cache.
    let cache = t.path("out.bald-cache");
    for _ in 0..100 {
        if cache.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::thread::sleep(std::time::Duration::from_secs(1));
    link();
    assert_eq!(run(&t.path("out")).status.code(), Some(2), "stale output");
}

#[test]
fn a_loaded_shared_library_is_relinked_not_patched_in_place() {
    use std::os::unix::fs::MetadataExt as _;
    if !x86_64_host() {
        return;
    }
    // A patch writes into the existing output, and every process with it
    // mapped would see the bytes change; a library nothing has loaded is
    // patched as before, keeping its file.
    let mut t = TestDir::new();
    let object = t.compile(
        "a.s",
        ".globl value\n.type value,@function\nvalue:\n lea msg(%rip), %rsi\n \
         .fill 24, 1, 0x90\n movl $0x2a, %eax\n ret\n.data\nmsg: .byte 0\n",
        &[],
    );
    let library = t.path("lib.so");
    let link = || {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "--stats", "-shared", "-o"])
            .arg(&library)
            .arg(&object)
            .output()
            .unwrap()
    };
    let set_value = |value: u8| {
        let mut bytes = std::fs::read(&object).unwrap();
        let at = bytes
            .windows(5)
            .position(|w| w[0] == 0xb8 && w[2..] == [0, 0, 0])
            .expect("movl $imm, %eax");
        bytes[at + 1] = value;
        std::fs::write(&object, bytes).unwrap();
    };
    assert_verdict(&link(), "full");

    let file = std::fs::File::open(&library).unwrap();
    // SAFETY: a read-only view of a file this test owns.
    let loaded = unsafe { memmap2::Mmap::map(&file) }.unwrap();
    drop(file);
    let before = loaded.to_vec();
    set_value(0x2b);
    assert_verdict(&link(), "full");
    assert_eq!(&loaded[..], &before[..], "a loaded library was patched");
    drop(loaded);

    let inode = std::fs::metadata(&library).unwrap().ino();
    set_value(0x2c);
    assert_verdict(&link(), "patch");
    assert_eq!(std::fs::metadata(&library).unwrap().ino(), inode);
    let leftovers = std::fs::read_dir(t.path(""))
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.starts_with('.') && name.contains(".bald-"))
        .collect::<Vec<_>>();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn fast_relink_patch_matches_scratch_link() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_success(&out);
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // Same-size edit: the imm32 constant changes, shape does not.
    t.obj("a.s", &FAST_A_ASM.replace("$0x2a", "$0x3b"), &[]);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x3b));

    assert_eq!(
        std::fs::read(&exe).unwrap(),
        link_image(&t, "scratch", &["--no-fork"], &[]),
        "patched output differs from a scratch full link"
    );
}

const GDB_VALUE_C: &str = "int value(void) { volatile int tmp = 0x2a; return tmp; }\n";
/// An object without symbols gets no patch fingerprint, hence `extra`.
const GDB_EXTRA_ASM: &str = ".text\n.globl extra\nextra: ret\n\
    .section .debug_addr,\"\",@progbits\n.quad 0x11\n";
const GDB_START_C: &str = r#"
extern int value(void);
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(value()));
    __builtin_unreachable();
}
"#;

#[test]
fn gdb_index_relinks_patch_only_when_its_sources_hold() {
    if !x86_64_host() {
        return;
    }
    let flags = ["-g", "-O1", "-ggnu-pubnames", "-fno-pic"];
    let mut t = TestDir::new();
    t.compile("a.c", GDB_VALUE_C, &flags);
    t.compile("start.c", GDB_START_C, &flags);
    t.compile("extra.s", GDB_EXTRA_ASM, &[]);
    let args = ["--no-fork", "--stats", "--gdb-index", "-no-pie"];
    let scratch = |t: &TestDir| {
        link_image(
            t,
            "scratch",
            &["--no-fork", "--gdb-index", "-no-pie"],
            UNCACHED,
        )
    };
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    let first = std::fs::read(&exe).unwrap();
    assert!(
        readelf_stdout(&["-S"], &exe).contains(" .gdb_index "),
        "no .gdb_index"
    );

    // The index lives inside the output, so an unchanged relink reuses it.
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "null");
    assert_eq!(std::fs::read(&exe).unwrap(), first);

    // A code-only edit leaves every section the index reads alone.
    t.obj("a.c", &GDB_VALUE_C.replace("0x2a", "0x3b"), &flags);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x3b));
    assert_eq!(std::fs::read(&exe).unwrap(), scratch(&t), "code-only patch");

    // A hashed build ID covers .gdb_index in a full link as in a patch.
    let hashed = [&args[..], &["--build-id=fast"]].concat();
    t.link_ok(&hashed);
    t.obj("a.c", &GDB_VALUE_C.replace("0x2a", "0x4c"), &flags);
    let (exe, out) = t.link(&hashed);
    assert_verdict(&out, "patch");
    let scratch_args = ["--no-fork", "--gdb-index", "-no-pie", "--build-id=fast"];
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        link_image(&t, "scratch", &scratch_args, UNCACHED),
        "hashed build ID"
    );
    t.link_ok(&args);

    // An index source the patch path can rewrite on its own: no unit refers
    // to these .debug_addr bytes, and they carry no relocations.
    t.obj("extra.s", &GDB_EXTRA_ASM.replace("0x11", "0x22"), &[]);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("rebuilt .gdb_index"), "{err}");
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        scratch(&t),
        "debug-source edit"
    );
}

/// On a REL target the in-place `.gdb_index` step must still rehash the
/// build ID: a patch hashes the finished file, so a full link that kept the
/// pre-index ID would differ from it.
#[test]
fn rel_target_gdb_index_build_ids_match_between_patch_and_full_link() {
    if !x86_64_host() {
        return;
    }
    let flags = ["-m32", "-g", "-O1", "-fno-pic"];
    let mut t = TestDir::new();
    t.compile("a.c", GDB_VALUE_C, &flags);
    t.compile(
        "start.c",
        "int value(void);\nvoid _start(void) { value(); for (;;) {} }\n",
        &flags,
    );
    let scratch_args = [
        "-m",
        "elf_i386",
        "--no-fork",
        "--gdb-index",
        "--build-id=sha1",
    ];
    let args = [&scratch_args[..], &["--stats"]].concat();
    t.link_ok(&args);
    t.obj("a.c", &GDB_VALUE_C.replace("0x2a", "0x3b"), &flags);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        link_image(&t, "scratch", &scratch_args, UNCACHED),
        "patched build ID differs from a full link's"
    );
}

#[test]
fn debug_edits_never_patch_compressed_debug_output() {
    if !x86_64_host() {
        return;
    }
    for compress in ["none", "zlib"] {
        let mut t = TestDir::new();
        t.compile("start.s", FAST_START_ASM, &[]);
        t.compile("value.s", ".globl value\nvalue: mov $7, %eax\nret\n", &[]);
        t.compile("extra.s", GDB_EXTRA_ASM, &[]);
        let flag = format!("--compress-debug-sections={compress}");
        let args = ["--no-fork", "--stats", flag.as_str()];
        let (_, out) = t.link(&args);
        assert_verdict(&out, "full");

        // Only .debug_addr changes; compressed, it has no copy job to patch.
        t.obj("extra.s", &GDB_EXTRA_ASM.replace("0x11", "0x22"), &[]);
        let (exe, out) = t.link(&args);
        let err = String::from_utf8_lossy(&out.stderr);
        if compress == "none" {
            assert_verdict(&out, "patch");
        } else {
            assert_verdict(&out, "full");
            // Derived contributions now fail the fingerprint proof before
            // a copy-job patch is constructed.
            assert!(
                err.contains("changed inputs are not safely patchable"),
                "{err}"
            );
        }
        assert_eq!(
            std::fs::read(&exe).unwrap(),
            link_image(&t, "scratch", &["--no-fork", flag.as_str()], UNCACHED),
            "{compress}"
        );
    }
}

#[test]
fn debug_bytes_beside_a_relocated_field_patch() {
    if !x86_64_host() {
        return;
    }
    // A relocated address with data right after it, like a DWARF 5 file
    // entry's string offset and source MD5. Debug sections never relax, so
    // only the field itself comes from the old output.
    const DEBUG_FIELD_ASM: &str = ".text\n.globl dbg\ndbg: ret\n\
        .section .debug_addr,\"\",@progbits\n.quad value\n.byte 0x11\n";
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    t.compile("dbg.s", DEBUG_FIELD_ASM, &[]);
    let (_, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");

    t.obj("dbg.s", &DEBUG_FIELD_ASM.replace("0x11", "0x22"), &[]);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "patch");
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        link_image(&t, "scratch", &["--no-fork"], UNCACHED),
        "patched output differs from a scratch full link"
    );
}

#[test]
fn icf_relinks_refold_instead_of_patching() {
    if !x86_64_host() {
        return;
    }
    let function = |name: &str, value: &str| {
        format!(
            ".section .text.{name},\"ax\",@progbits\n.globl {name}\n{name}: movl ${value}, %eax\nret\n"
        )
    };
    let start = ".globl _start\n_start: call f\nmov %eax, %ebx\ncall g\nadd %eax, %ebx\n\
                 mov %ebx, %edi\nmov $60, %eax\nsyscall\n";
    let mut t = TestDir::new();
    t.compile("start.s", start, &[]);
    t.compile("f.s", &function("f", "0x2a"), &[]);
    t.compile("g.s", &function("g", "0x2a"), &[]);
    let args = ["--no-fork", "--stats", "--icf=all"];
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(84));

    // g no longer matches f; a patch would leave them folded.
    t.obj("g.s", &function("g", "0x2b"), &[]);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--icf"), "{err}");
    assert_eq!(run(&exe).status.code(), Some(85));
}

#[test]
fn rewrite_endbr_relinks_preserve_the_landing_pad_transformation() {
    if !x86_64_host() {
        return;
    }
    // f's address is never taken: replacing its bytes must retain the NOP
    // transformation and publish the current pre-transformation facts.
    const IBT: &str = ".section .note.gnu.property,\"a\"\n.p2align 3\n.long 4, 16, 5\n\
        .asciz \"GNU\"\n.long 0xc0000002, 4, 3\n.p2align 3\n";
    let function = |value: &str| {
        format!(
            ".section .text.f,\"ax\",@progbits\n.globl f\n.type f,@function\n\
                 f: endbr64\nmovl ${value}, %eax\nret\n{IBT}"
        )
    };
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        &format!("{FAST_START_ASM}{IBT}").replace("value", "f"),
        &[],
    );
    t.compile("f.s", &function("0x2a"), &[]);
    let args = ["--no-fork", "--stats", "-z", "rewrite-endbr"];
    let (_, out) = t.link(&args);
    assert_verdict(&out, "full");

    t.obj("f.s", &function("0x2b"), &[]);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x2b));
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        link_image(
            &t,
            "scratch",
            &["--no-fork", "-z", "rewrite-endbr"],
            UNCACHED
        ),
    );
}

#[test]
fn comdat_and_relocation_edits_patch_or_fall_back_like_scratch_links() {
    if !x86_64_host() {
        return;
    }
    // Both objects carry the same COMDAT function; the link keeps a.o's.
    let comdat = |value: &str| {
        format!(
            ".section .text.shared,\"axG\",@progbits,shared,comdat\n.weak shared\n\
             shared: movl ${value}, %eax\nret\n"
        )
    };
    let user = |name: &str, value: &str, call: &str| {
        format!(
            "{}.text\n.globl {name}\n{name}: {call}\nret\n\
             .globl {name}_other\n{name}_other: movl $0x5d, %eax\nret\n",
            comdat(value)
        )
    };
    let start = ".globl _start\n_start: call first\nmov %eax, %edi\nmov $60, %eax\nsyscall\n";
    let mut t = TestDir::new();
    t.compile("start.s", start, &[]);
    t.compile("a.s", &user("first", "0x2a", "call shared"), &[]);
    t.compile("b.s", &user("second", "0x2a", "nop"), &[]);
    let args = ["--no-fork", "--stats"];
    let scratch = |t: &TestDir| link_image(t, "scratch", &["--no-fork"], UNCACHED);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // The discarded copy changes: the output must not.
    t.obj("b.s", &user("second", "0x3b", "nop"), &[]);
    let (exe, out) = t.link(&args);
    assert_eq!(std::fs::read(&exe).unwrap(), scratch(&t), "{out:?}");
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // The kept copy changes in place: a patch compared with the output.
    t.obj("a.s", &user("first", "0x4c", "call shared"), &[]);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x4c));
    assert_eq!(std::fs::read(&exe).unwrap(), scratch(&t));

    // Retargeting the call changes only a.o's relocation table: the code
    // bytes and symbols stay the same, so only the aggregate sees it.
    t.obj("a.s", &user("first", "0x4c", "call first_other"), &[]);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(0x5d));
    assert_eq!(std::fs::read(&exe).unwrap(), scratch(&t));
}

#[test]
fn map_file_relinks_restore_the_proven_map() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let map_path = t.path("out.map");
    let map = format!("-Map={}", map_path.display());
    let args = ["--no-fork", "--stats", map.as_str()];
    let (_, out) = t.link(&args);
    assert_verdict(&out, "full");
    let expected = std::fs::read(&map_path).unwrap();
    std::fs::remove_file(&map_path).unwrap();
    let (_, out) = t.link(&args);
    assert_verdict(&out, "null");
    assert_eq!(std::fs::read(&map_path).unwrap(), expected);
    std::fs::write(&map_path, b"untrusted report").unwrap();
    let (_, out) = t.link(&args);
    assert_verdict(&out, "null");
    assert_eq!(std::fs::read(&map_path).unwrap(), expected);
}

/// Rewrite every SHT_RELA table of the object at `path` as SHT_CREL, the
/// way LLVM 19's `--crel` emits it (explicit addends, unscaled offsets).
/// The CREL bytes go at the end of the file; the old tables become dead.
fn convert_to_crel(path: &std::path::Path) {
    const SHT_RELA: u32 = 4;
    const SHT_CREL: u32 = 0x4000_0014;
    fn uleb(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                return out.push(byte);
            }
            out.push(byte | 0x80);
        }
    }
    fn sleb(out: &mut Vec<u8>, mut value: i64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0) {
                return out.push(byte);
            }
            out.push(byte | 0x80);
        }
    }
    let u16_at = |d: &[u8], o: usize| u16::from_le_bytes(d[o..o + 2].try_into().unwrap());
    let u32_at = |d: &[u8], o: usize| u32::from_le_bytes(d[o..o + 4].try_into().unwrap());
    let u64_at = |d: &[u8], o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    let mut data = std::fs::read(path).unwrap();
    let shoff = u64_at(&data, 0x28) as usize;
    let shnum = u16_at(&data, 0x3c) as usize;
    for i in 0..shnum {
        let sh = shoff + i * 64;
        if u32_at(&data, sh + 4) != SHT_RELA {
            continue;
        }
        let (offset, size) = (
            u64_at(&data, sh + 24) as usize,
            u64_at(&data, sh + 32) as usize,
        );
        let records: Vec<(u64, u64, i64)> = data[offset..offset + size]
            .as_chunks::<24>()
            .0
            .iter()
            .map(|r| (u64_at(r, 0), u64_at(r, 8), u64_at(r, 16) as i64))
            .collect();
        let mut crel = Vec::new();
        uleb(&mut crel, (records.len() as u64) << 3 | 4);
        let (mut offset, mut symbol, mut kind, mut addend) = (0u64, 0u32, 0u32, 0i64);
        for &(r_offset, r_info, r_addend) in &records {
            let delta = r_offset - offset;
            let (new_symbol, new_kind) = ((r_info >> 32) as u32, r_info as u32);
            let flags = u8::from(new_symbol != symbol)
                | u8::from(new_kind != kind) << 1
                | u8::from(r_addend != addend) << 2;
            let rest = delta >> 4;
            crel.push(((delta << 3) as u8 & 0x7f) | flags | if rest != 0 { 0x80 } else { 0 });
            if rest != 0 {
                uleb(&mut crel, rest);
            }
            if flags & 1 != 0 {
                sleb(&mut crel, i64::from(new_symbol.wrapping_sub(symbol) as i32));
            }
            if flags & 2 != 0 {
                sleb(&mut crel, i64::from(new_kind.wrapping_sub(kind) as i32));
            }
            if flags & 4 != 0 {
                sleb(&mut crel, r_addend.wrapping_sub(addend));
            }
            (offset, symbol, kind, addend) = (r_offset, new_symbol, new_kind, r_addend);
        }
        let at = data.len() as u64;
        data.extend_from_slice(&crel);
        data[sh + 4..sh + 8].copy_from_slice(&SHT_CREL.to_le_bytes());
        data[sh + 24..sh + 32].copy_from_slice(&at.to_le_bytes());
        data[sh + 32..sh + 40].copy_from_slice(&(crel.len() as u64).to_le_bytes());
        data[sh + 56..sh + 64].copy_from_slice(&1u64.to_le_bytes());
    }
    std::fs::write(path, data).unwrap();
}

#[test]
fn crel_objects_patch_like_rela_ones() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let a = t.compile("a.s", FAST_A_ASM, &[]);
    let start = t.compile("start.s", FAST_START_ASM, &[]);
    let rela = link_image(&t, "rela", &["--no-fork"], UNCACHED);
    convert_to_crel(&a);
    convert_to_crel(&start);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        rela,
        "CREL inputs link like RELA"
    );

    // Same-size edit outside the relocation windows: a window patch.
    let a = t.obj("a.s", &FAST_A_ASM.replace("$0x2a", "$0x3b"), &[]);
    convert_to_crel(&a);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x3b));
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        link_image(&t, "scratch", &["--no-fork"], UNCACHED),
        "patched output differs from a scratch full link"
    );
}

#[test]
fn fast_relink_patches_sections_with_neighbouring_relocations() {
    if !x86_64_host() {
        return;
    }
    // Compiled code puts relocations a few bytes apart, so their restore
    // windows overlap.
    let dense = FAST_A_ASM.replace(
        "lea msg(%rip), %rsi",
        "lea msg(%rip), %rsi\n    lea msg(%rip), %rdi",
    );
    let mut t = TestDir::new();
    t.compile("a.s", &dense, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let (_, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");

    t.obj("a.s", &dense.replace("$0x2a", "$0x3b"), &[]);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x3b));
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        link_image(&t, "scratch", &["--no-fork"], UNCACHED),
        "patched output differs from a scratch full link"
    );
}

#[test]
fn rustc_shaped_relinks_restore_the_deleted_output() {
    if !x86_64_host() {
        return;
    }
    // rustc puts `symbols.o` and an empty `raw-dylibs` search directory in a
    // fresh `rustcXXXXXX` directory, and deletes the output, before each link.
    let mut t = TestDir::new();
    // Exercise the large-output retention path while keeping a Cargo uplift
    // hard link alive across deletion, null restoration and a body patch.
    let assembly =
        format!("{FAST_A_ASM}\n.section .debug_retention,\"\",@progbits\n.zero 20971520\n");
    t.compile("a.s", &assembly, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let symbols = t.obj("symbols.s", "", &[]);
    let link = |t: &mut TestDir, temp: &str| {
        let dir = t.path(temp);
        std::fs::create_dir_all(dir.join("raw-dylibs")).unwrap();
        let moved = dir.join("symbols.o");
        std::fs::copy(&symbols, &moved).unwrap();
        t.objects.retain(|o| !o.ends_with("symbols.o"));
        t.objects.push(moved);
        let search = format!("-L{}", dir.join("raw-dylibs").display());
        let _ = std::fs::remove_file(t.path("out"));
        let out = t.link(&["--no-fork", "--incremental", "--stats", &search]);
        std::fs::remove_dir_all(dir).unwrap();
        out
    };
    let (exe, out) = link(&mut t, "rustcAAAAAA");
    assert_verdict(&out, "full");
    let peer = t.path("cargo-uplift");
    std::fs::hard_link(&exe, &peer).unwrap();
    let original = std::fs::read(&peer).unwrap();
    let (exe, out) = link(&mut t, "rustcBBBBBB");
    assert_verdict(&out, "null");
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    t.obj("a.s", &assembly.replace("$0x2a", "$0x4d"), &[]);
    let (exe, out) = link(&mut t, "rustcCCCCCC");
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x4d));
    assert_eq!(std::fs::read(&peer).unwrap(), original);
    let image = std::fs::read(&exe).unwrap();
    t.objects.retain(|o| !o.ends_with("symbols.o"));
    t.objects.push(symbols);
    let args = ["--no-fork", "--incremental"];
    assert_eq!(image, link_image(&t, "scratch", &args, UNCACHED));
}

#[test]
fn positional_renames_patch_without_incremental() {
    if !x86_64_host() {
        return;
    }
    // rustc renames its codegen units on every link, without --incremental
    // too. An object naming its own FILE keeps that name; one without has
    // a FILE name synthesized from its path, which the patch rewrites.
    for prefix in [".file \"unit.s\"\n", ""] {
        let mut t = TestDir::new();
        t.compile("a.s", &format!("{prefix}{FAST_A_ASM}"), &[]);
        t.compile("start.s", FAST_START_ASM, &[]);
        let args = ["--no-fork", "--stats"];
        let (_, out) = t.link(&args);
        assert_verdict(&out, "full");
        let renamed = t.path("b.o");
        std::fs::rename(&t.objects[0], &renamed).unwrap();
        t.objects[0] = renamed;
        let (exe, out) = t.link(&args);
        assert_verdict(&out, if prefix.is_empty() { "patch" } else { "null" });
        assert_eq!(run(&exe).status.code(), Some(0x2a));
        assert_fresh_image(&t, &exe, &["--no-fork"]);
        let edited = t.obj(
            "c.s",
            &format!("{prefix}{}", FAST_A_ASM.replace("$0x2a", "$0x4d")),
            &[],
        );
        std::fs::remove_file(&t.objects[0]).unwrap();
        t.objects[0] = edited;
        let (exe, out) = t.link(&args);
        assert_verdict(&out, "patch");
        assert_eq!(run(&exe).status.code(), Some(0x4d));
        assert_fresh_image(&t, &exe, &["--no-fork"]);
    }
}

#[test]
fn fast_relink_follows_positional_input_renames() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let args = ["--no-fork", "--incremental", "--stats"];
    let (_exe, out) = t.link(&args);
    assert_verdict(&out, "full");

    // Rust changes the hash in each codegen object's filename after an edit.
    // Preserve position and path length, move the exact same bytes, and prove
    // that the relaxed command identity still requires a content check.
    let renamed = t.path("b.o");
    std::fs::rename(&t.objects[0], &renamed).unwrap();
    t.objects[0] = renamed;
    let (exe, out) = t.link(&args);
    // The renamed input's synthesized FILE symbol must match a fresh link.
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x2a));
    assert_fresh_image(&t, &exe, &["--no-fork", "--incremental"]);

    // The cache paths and strict command hash were committed in place, so a
    // repeat invocation is an ordinary stat-only null link.
    let (_, out) = t.link(&args);
    assert_verdict(&out, "null");

    // A real shape-preserving edit at the renamed path still enters the
    // existing patch proof, and the result keeps its scratch-identity rule.
    t.obj("b.s", &FAST_A_ASM.replace("$0x2a", "$0x4d"), &[]);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x4d));

    // And the two events may occur in one invocation, which is Cargo's real
    // shape: a fresh hashed name whose bytes also contain the source edit.
    let combined = t.obj("c.s", &FAST_A_ASM.replace("$0x2a", "$0x5e"), &[]);
    std::fs::remove_file(&t.objects[0]).unwrap();
    t.objects[0] = combined;
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x5e));

    // Variable-length path rewrites would require moving cache fields; the
    // production fast path deliberately refuses them.
    let longer = t.path("longer-name.o");
    std::fs::rename(&t.objects[0], &longer).unwrap();
    t.objects[0] = longer;
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(0x5e));

    assert_eq!(
        std::fs::read(exe).unwrap(),
        link_image(
            &t,
            "rename-scratch",
            &["--no-fork", "--incremental"],
            UNCACHED
        )
    );
}

#[test]
fn fast_relink_patches_more_than_eight_files() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    const FILES: usize = 64;
    for i in 0..FILES {
        t.compile(
            &format!("f{i}.s"),
            &format!(".globl value{i}\nvalue{i}:\n    movl ${i}, %eax\n    ret\n"),
            &[],
        );
    }
    let mut start = String::from(".globl _start\n_start:\n    xorl %edi, %edi\n");
    for i in 0..FILES {
        start.push_str(&format!("    call value{i}\n    addl %eax, %edi\n"));
    }
    start.push_str("    movl $60, %eax\n    syscall\n");
    t.compile("start.s", &start, &[]);
    let args = ["--no-fork", "--stats"];
    let (exe, out) = t.link(&args);
    assert_success(&out);
    assert_eq!(run(&exe).status.code(), Some(224));

    // The old eight-file limit forced this otherwise-valid batch through a
    // full link. Every edit preserves object and section shape.
    for i in 0..FILES {
        t.obj(
            &format!("f{i}.s"),
            &format!(
                ".globl value{i}\nvalue{i}:\n    movl ${}, %eax\n    ret\n",
                i + 1
            ),
            &[],
        );
    }
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(32));

    assert_eq!(
        std::fs::read(&exe).unwrap(),
        link_image(&t, "scratch", &["--no-fork"], &[]),
        "multi-file patch differs from a scratch full link"
    );

    // One real edit amid same-content rewrites still patches, and the
    // repaired cache makes the next link a null.
    for i in 1..FILES {
        churn(&t.path(&format!("f{i}.o")));
    }
    t.obj(
        "f0.s",
        ".globl value0\nvalue0:\n    movl $2, %eax\n    ret\n",
        &[],
    );
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(33));

    assert_eq!(
        std::fs::read(&exe).unwrap(),
        link_image(&t, "scratch-mixed", &["--no-fork"], UNCACHED)
    );

    let (_, out) = t.link(&args);
    assert_verdict(&out, "null");

    // One rejecting proof cancels the whole (parallel-sized) batch.
    for i in 1..FILES {
        churn(&t.path(&format!("f{i}.o")));
    }
    t.obj(
        "f0.s",
        ".globl value0\nvalue0:\n    nop\n    movl $2, %eax\n    ret\n",
        &[],
    );
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(33));

    assert_eq!(
        std::fs::read(exe).unwrap(),
        link_image(&t, "scratch-reject", &["--no-fork"], UNCACHED)
    );
}

#[test]
fn fast_relink_shape_drift_falls_back_to_full() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let (_, out) = t.link(&["--no-fork", "--stats"]);
    assert_success(&out);

    // A size-changing edit (extra instruction) must be a full link.
    t.obj(
        "a.s",
        &FAST_A_ASM.replace("    ret", "    nop\n    ret"),
        &[],
    );
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // An addend edit changes the relocation section, not just bytes.
    t.obj(
        "a.s",
        &FAST_A_ASM.replace("lea msg(%rip)", "lea msg+1(%rip)"),
        &[],
    );
    let (_, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
}

#[test]
fn incremental_mode_layout_is_deterministic_and_runs() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let exe = t.link_ok(&["--no-fork", "--incremental"]);
    assert_eq!(run(&exe).status.code(), Some(0x2a));
    let first = std::fs::read(&exe).unwrap();

    // Deterministic: a scratch incremental link reproduces the bytes.
    assert_eq!(
        first,
        link_image(&t, "scratch", &["--no-fork", "--incremental"], &[])
    );

    // Padded layout differs from the unpadded one (the slack is real)...
    assert_ne!(first, link_image(&t, "plain", &["--no-fork"], &[]));

    // ...and the whole fast-relink ladder still composes with the mode:
    // an unchanged relink is null, a same-shape edit patches, and the
    // patch equals a scratch incremental link.
    let (_, out) = t.link(&["--no-fork", "--incremental", "--stats"]);
    assert_success(&out);
    let (_, out) = t.link(&["--no-fork", "--incremental", "--stats"]);
    assert_verdict(&out, "null");
    t.obj("a.s", &FAST_A_ASM.replace("$0x2a", "$0x4d"), &[]);
    let (exe, out) = t.link(&["--no-fork", "--incremental", "--stats"]);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x4d));
}

#[test]
fn incremental_size_drift_patches_in_place() {
    if !x86_64_host() {
        return;
    }
    // The edited function owns its section, and helper2's own section gives
    // the transplant a cross-section PLT32 to move.
    const DRIFT_A: &str = r#"
.section .text.value,"ax",@progbits
.globl value
value:
    lea msg(%rip), %rsi
    call helper2
    movl $0x2a, %eax
    ret
.section .text.helper2,"ax",@progbits
.globl helper2
helper2:
    ret
.data
msg: .byte 1
"#;
    let mut t = TestDir::new();
    t.compile("a.s", DRIFT_A, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let args = ["--no-fork", "--incremental", "--stats"];
    let (exe, out) = t.link(&args);
    assert_success(&out);
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // Grow the function AND move its relocations (insert at the top):
    // still inside the ~18-byte section's quantized slot.
    t.obj(
        "a.s",
        &DRIFT_A.replace("value:\n", "value:\n    .fill 8, 1, 0x90\n"),
        &[],
    );
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // The invariant: identical to a from-scratch incremental link.
    assert_fresh_image(&t, &exe, &["--no-fork", "--incremental"]);

    // Shrink back (also a drift patch), then overflow the slot (full link).
    t.obj("a.s", DRIFT_A, &[]);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    t.obj(
        "a.s",
        &DRIFT_A.replace("value:\n", "value:\n    .fill 200, 1, 0x90\n"),
        &[],
    );
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(0x2a));
}

/// A function whose slot ends short of the next, more aligned, section: a
/// resize patch refills its slot from the new end, and the full link's
/// no-ops restart at the slot's end too, so the patch matches a scratch
/// link (x86's no-ops differ by length).
#[test]
fn incremental_slot_padding_matches_a_full_link() {
    if !x86_64_host() {
        return;
    }
    const A: &str = r#"
.section .text.value,"ax",@progbits
.globl value
value:
    lea msg(%rip), %rsi
    movl $0x2a, %eax
    ret
.section .text.aligned,"ax",@progbits
.p2align 8
.globl aligned
aligned:
    ret
.data
msg: .byte 1
"#;
    let mut t = TestDir::new();
    t.compile("a.s", A, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let args = ["--no-fork", "--incremental", "--stats"];
    let (_, out) = t.link(&args);
    assert_success(&out);
    // Grown by 7 bytes, within the slot.
    t.obj(
        "a.s",
        &A.replace("value:\n", "value:\n    .fill 7, 1, 0x90\n"),
        &[],
    );
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(0x2a));
    assert_fresh_image(&t, &exe, &["--no-fork", "--incremental"]);
    // A full link over the patched output writes the same bytes again.
    std::fs::remove_file(t.path("out.bald-cache")).unwrap();
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    assert_fresh_image(&t, &exe, &["--no-fork", "--incremental"]);
}

/// With `--emit-relocs` the output carries the input relocations at their
/// output offsets: a resize in the slot moves those past it, which a patch
/// does not rewrite, so the edit links in full and matches a scratch link.
#[test]
fn incremental_size_drift_with_emitted_relocs_links_in_full() {
    if !x86_64_host() {
        return;
    }
    const A: &str = r#"
.section .text.value,"ax",@progbits
.globl value
value:
    lea msg(%rip), %rsi
    call helper2
    movl $0x2a, %eax
    ret
.section .text.helper2,"ax",@progbits
.globl helper2
helper2:
    ret
.data
msg: .byte 1
"#;
    let mut t = TestDir::new();
    t.compile("a.s", A, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let args = ["--no-fork", "--incremental", "--emit-relocs", "--stats"];
    let (_, out) = t.link(&args);
    assert_success(&out);
    t.obj(
        "a.s",
        &A.replace("value:\n", "value:\n    .fill 8, 1, 0x90\n"),
        &[],
    );
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(0x2a));
    assert_fresh_image(&t, &exe, &["--no-fork", "--incremental", "--emit-relocs"]);
}

#[test]
fn incremental_c_function_edit_patches() {
    if !x86_64_host() {
        return;
    }
    // A C body edit moves the size and st_size; no unwind tables here (the
    // next test has them).
    const FLAGS: &[&str] = &[
        "-O1",
        "-ffunction-sections",
        "-fno-asynchronous-unwind-tables",
        "-fno-pic",
    ];
    let mut t = TestDir::new();
    t.compile(
        "f.c",
        "int value(int x) { int a = x + 7; return a * 3; }\n",
        FLAGS,
    );
    t.compile("main.c", DRIFT_MAIN, FLAGS);
    let args = ["--no-fork", "--incremental", "--stats"];
    let (exe, out) = t.link(&args);
    assert_success(&out);
    assert_eq!(run(&exe).status.code(), Some(36));

    // Body edit: size and st_size both change.
    t.obj(
        "f.c",
        "int value(int x) { int a = x + 7; a *= 3; return a + 10; }\n",
        FLAGS,
    );
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(46));

    // Identity vs scratch, including the repaired st_size in the symtab.
    assert_fresh_image(&t, &exe, &["--no-fork", "--incremental"]);
}

#[test]
fn incremental_c_eh_frame_edit_patches() {
    if !x86_64_host() {
        return;
    }
    // With unwind tables the FDE's pc_range and CFI advance both drift (the
    // extern call gives value() a real frame).
    let mut t = TestDir::new();
    t.compile("h.c", "int helper(int x) { return x * 2; }\n", DRIFT_FLAGS);
    t.compile(
        "f.c",
        "int helper(int);\nint value(int x) { int a = helper(x) + 7; return a * 3; }\n",
        DRIFT_FLAGS,
    );
    t.compile("main.c", DRIFT_MAIN, DRIFT_FLAGS);
    let args = ["--no-fork", "--incremental", "--stats"];
    let (exe, out) = t.link(&args);
    assert_success(&out);
    assert_eq!(run(&exe).status.code(), Some(51));

    t.obj(
        "f.c",
        "int helper(int);\nint value(int x) { int a = helper(x) + 7; a *= 3; a ^= 12; return a + 10; }\n",
        DRIFT_FLAGS,
    );
    let (exe, out) = t.link(&args);
    assert_verdict(&out, "patch");
    assert_eq!(run(&exe).status.code(), Some(73));

    // The repaired FDE must match a scratch incremental link.
    assert_fresh_image(&t, &exe, &["--no-fork", "--incremental"]);
}

#[test]
fn incremental_shared_lib_exported_edit_patches() {
    if !x86_64_host() {
        return;
    }
    // An exported symbol's st_size is repaired in both .symtab and .dynsym.
    const FLAGS: &[&str] = &["-fPIC"];
    // Fixed assembly sizes keep both bodies in the 96-byte slot regardless
    // of the host C compiler's instruction selection: 22 then 23 bytes.
    let body = |padding| {
        format!(
            ".section .text.value,\"ax\",@progbits\n.globl value\n.type value,@function\n\
             value:\n.rept {padding}\nnop\n.endr\nmov $10,%eax\nret\n\
             .size value,.-value\n.section .note.GNU-stack,\"\",@progbits\n"
        )
    };
    for (strip, large) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut t = TestDir::new();
        if large {
            let mut source = String::from(".text\n.type many_base,@function\nmany_base: ret\n");
            for i in 0..131073 {
                source.push_str(&format!(
                    ".globl many_export_{i}\n.set many_export_{i},many_base\n"
                ));
            }
            source.push_str(".section .note.GNU-stack,\"\",@progbits\n");
            t.compile("many.s", &source, &["-fPIC"]);
        }
        t.compile("lib.s", &body(16), FLAGS);
        let mut args = vec!["--no-fork", "--incremental", "-shared", "--stats"];
        if strip {
            args.push("-s");
        }
        let (_so, out) = t.link(&args);
        assert_success(&out);

        t.obj("lib.s", &body(17), FLAGS);
        let (so, out) = t.link(&args);
        assert_verdict(&out, "patch");
        assert_eq!(
            std::fs::read(&so).unwrap(),
            link_image(&t, "scratch.so", &args, &[]),
            "strip={strip}, large={large}"
        );
    }
}

#[test]
fn output_identical_across_thread_counts() {
    if !x86_64_host() {
        return;
    }
    // Sharding depends only on command-line order, never on scheduling.
    // Cross-file calls, shared mergeable strings and per-function sections.
    const FLAGS: &[&str] = &["-O1", "-ffunction-sections"];
    let mut t = TestDir::new();
    for i in 0..12 {
        t.compile(
            &format!("f{i}.c"),
            &format!(
                "int g{next}(int);\nconst char *s{i} = \"shared string {k}\";\n\
                 int g{i}(int x) {{ return g{next}(x) * 3 + {i}; }}\n",
                next = i + 1,
                k = i % 3
            ),
            FLAGS,
        );
    }
    t.compile(
        "f12.c",
        "const char *s12 = \"shared string 0\";\nint g12(int x) { return x + 1; }\n",
        FLAGS,
    );
    t.compile(
        "main.s",
        ".globl _start\n.text\n_start:\n mov $5, %edi\n call g0\n mov %eax, %edi\n mov $60, %rax\n syscall\n",
        &[],
    );
    let deflt = link_image(&t, "out.def", &["--no-fork"], &[]);
    for threads in ["1", "2", "3"] {
        let image = link_image(
            &t,
            &format!("out.{threads}"),
            &["--no-fork"],
            &[("RAYON_NUM_THREADS", threads)],
        );
        assert_eq!(deflt, image, "default vs {threads} threads");
    }
}

#[test]
fn corrupted_cache_never_changes_output() {
    if !x86_64_host() {
        return;
    }
    // The cache is untrusted: truncation, bit flips or bad magic may cost a
    // full relink but never change the output, with inputs unchanged or
    // rewritten with the same bytes (so verification reads the blob).
    let mut t = TestDir::new();
    t.compile(
        "f.c",
        "int value(int x) { int a = x + 7; a *= 3; return a + 10; }\n",
        DRIFT_FLAGS,
    );
    t.compile("main.c", DRIFT_MAIN, DRIFT_FLAGS);
    let args = ["--no-fork", "--incremental"];
    let exe = t.link_ok(&args);
    let reference = std::fs::read(&exe).unwrap();
    assert_eq!(run(&exe).status.code(), Some(46));
    let cache_path = std::path::PathBuf::from(format!("{}.bald-cache", exe.display()));
    // The cache is written by a detached teardown pass; force it into
    // existence by relinking until it appears (bounded).
    for _ in 0..50 {
        if cache_path.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        t.link_ok(&args);
    }
    let pristine = std::fs::read(&cache_path).expect("cache file never appeared");
    assert!(pristine.len() > 200, "cache suspiciously small");

    let f_obj = t.objects[0].clone();
    let mut variants: Vec<Vec<u8>> = Vec::new();
    for cut in [0usize, 7, 63, pristine.len() / 3, pristine.len() - 1] {
        variants.push(pristine[..cut.min(pristine.len())].to_vec());
    }
    for &off in &[
        0usize,
        5,
        40,
        71,
        pristine.len() / 4,
        pristine.len() / 2,
        pristine.len() - 9,
    ] {
        let mut v = pristine.clone();
        let i = off.min(v.len() - 1);
        v[i] ^= 0x5a;
        variants.push(v);
    }
    let mut garbage = pristine;
    garbage[..8].copy_from_slice(b"NOTCACHE");
    variants.push(garbage);

    for (k, v) in variants.iter().enumerate() {
        for rewrite in [false, true] {
            std::fs::write(&cache_path, v).unwrap();
            if rewrite {
                churn(&f_obj);
            }
            let (exe, out) = t.link(&args);
            assert!(
                out.status.success(),
                "variant {k} churn {rewrite} failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                std::fs::read(&exe).unwrap(),
                reference,
                "variant {k} churn {rewrite} changed the output"
            );
        }
    }
}

#[test]
fn more_than_64k_sections_links_and_runs() {
    if !x86_64_host() {
        return;
    }
    // Past 0xff00 sections the count lives in section 0 and symbols need
    // SHT_SYMTAB_SHNDX; the entry calls into one of the last sections.
    let mut src = String::with_capacity(4 << 20);
    src.push_str(".globl _start\n.section .text.start,\"ax\"\n_start:\n call fend\n mov $60, %eax\n syscall\n");
    for i in 0..65400 {
        src.push_str(&format!(".section .t{i},\"ax\"\n.globl f{i}\nf{i}: ret\n"));
    }
    src.push_str(".section .text.zz,\"ax\"\n.globl fend\nfend:\n mov $7, %edi\n ret\n");
    let mut t = TestDir::new();
    t.compile("big.s", &src, &[]);
    let (exe, out) = t.link(&["--no-fork"]);
    assert_success(&out);
    let bytes = std::fs::read(&exe).unwrap();
    let shoff = usize::try_from(u64::from_le_bytes(bytes[0x28..0x30].try_into().unwrap())).unwrap();
    assert_eq!(
        u16::from_le_bytes(bytes[0x3c..0x3e].try_into().unwrap()),
        0,
        "extended section count must be stored in section zero"
    );
    assert_eq!(
        u16::from_le_bytes(bytes[0x3e..0x40].try_into().unwrap()),
        0xffff,
        "extended section-name index must use SHN_XINDEX"
    );
    let section_count = u64::from_le_bytes(bytes[shoff + 32..shoff + 40].try_into().unwrap());
    let section_names = u32::from_le_bytes(bytes[shoff + 40..shoff + 44].try_into().unwrap());
    assert!(section_count >= 0xff00);
    assert_eq!(u64::from(section_names), section_count - 1);
    assert_eq!(run(&exe).status.code(), Some(7));
}

#[test]
fn executable_auto_exports_definitions_a_dso_touches() {
    // Without --export-dynamic, executable definitions a linked (bald-built)
    // DSO references, function and data alike, must still reach .dynsym.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let dir = t.dir.path().to_str().unwrap().to_string();

    let libsrc = write_file(
        &t,
        "impl.c",
        "extern int exe_state;\nint exe_hook(int);\n\
         int lib_go(int x) { exe_state += 7; return exe_hook(x) + exe_state; }\n",
    );
    let so = t.path("libback.so");
    output_ok(
        driver(&t, "gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc),
        "gcc -shared",
    );

    let mainsrc = write_file(
        &t,
        "main.c",
        "int exe_state = 3;\nint exe_hook(int x) { return x * 2; }\n\
         int lib_go(int);\nint main(void) { return lib_go(5); }\n",
    );
    let exe = t.path("main.out");
    output_ok(
        driver(&t, "gcc")
            .args(["-no-pie", "-o"])
            .arg(&exe)
            .arg(&mainsrc)
            .args(["-L", &dir, "-lback"]),
        "gcc",
    );
    // lib_go: exe_state 3+7=10, exe_hook(5)=10, return 20. A miss on the
    // export gives a load-time unresolved error or a wrong sum.
    let res = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(20),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
}

#[test]
fn tampered_output_recovers_byte_identical() {
    if !x86_64_host() {
        return;
    }
    // The output's size, mtime and inode feed the null-link proof; a relink
    // after any tampering must restore the pristine bytes.
    let mut t = TestDir::new();
    t.compile("f.c", DRIFT_F_BASE, DRIFT_FLAGS);
    t.compile("main.c", DRIFT_MAIN, DRIFT_FLAGS);
    let args = ["--no-fork", "--incremental"];
    let exe = t.link_ok(&args);
    let reference = std::fs::read(&exe).unwrap();

    // Truncation (partial write / crash).
    let half = reference.len() / 2;
    std::fs::write(&exe, &reference[..half]).unwrap();
    let exe = t.link_ok(&args);
    assert_eq!(std::fs::read(&exe).unwrap(), reference, "after truncation");

    // Same-length corruption (bytes flipped, size unchanged).
    let mut bad = reference.clone();
    bad[reference.len() / 3] ^= 0xff;
    std::fs::write(&exe, &bad).unwrap();
    let exe = t.link_ok(&args);
    assert_eq!(std::fs::read(&exe).unwrap(), reference, "after corruption");

    // Deletion.
    std::fs::remove_file(&exe).unwrap();
    let exe = t.link_ok(&args);
    assert_eq!(std::fs::read(&exe).unwrap(), reference, "after deletion");
}

#[test]
fn concurrent_identical_links_stay_correct() {
    if !x86_64_host() {
        return;
    }
    // Racing identical links on one output must leave the right image and
    // an untorn cache for the next relink.
    let mut t = TestDir::new();
    t.compile("f.c", DRIFT_F_BASE, DRIFT_FLAGS);
    t.compile("main.c", DRIFT_MAIN, DRIFT_FLAGS);
    let args = ["--no-fork", "--incremental"];
    let exe = t.link_ok(&args);
    let reference = std::fs::read(&exe).unwrap();

    for _round in 0..3 {
        let children: Vec<_> = (0..4)
            .map(|_| {
                Command::new(env!("CARGO_BIN_EXE_bald"))
                    .arg("-o")
                    .arg(&exe)
                    .args(args)
                    .args(&t.objects)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for mut c in children {
            assert!(c.wait().unwrap().success());
        }
        assert_eq!(
            std::fs::read(&exe).unwrap(),
            reference,
            "racers corrupted the output"
        );
    }
    let exe = t.link_ok(&args);
    assert_eq!(std::fs::read(&exe).unwrap(), reference, "post-race relink");
    assert_eq!(run(&exe).status.code(), Some(50));
}

#[test]
fn lto_relink_never_takes_the_null_path() {
    if !x86_64_host() {
        return;
    }
    // A stat sweep cannot vouch for the plugin's compilation.
    if !glibc_static_available() || !clang_llvmgold_available() {
        eprintln!("skipping: glibc static or LLVMgold not installed");
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "m.c",
        "static int inner(int x) { return x * 6; }\nint main(void) { return inner(7); }\n",
    );
    let obj = t.path("m.o");
    output_ok(
        Command::new("clang")
            .args(["-O2", "-flto", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&obj),
        "clang -flto",
    );
    let exe = t.path("m.out");
    let link = || {
        output_ok(
            driver(&t, "clang")
                .args(["-flto", "-no-pie", "-o"])
                .arg(&exe)
                .arg(&obj)
                .arg("-Wl,--stats"),
            "clang -flto link",
        )
    };
    link();
    assert_eq!(run(&exe).status.code(), Some(42));
    let second = link();
    let err = String::from_utf8_lossy(&second.stderr);
    assert!(err.contains("bald:"), "bald did not link:\n{err}");
    assert!(!err.contains("null-link"), "LTO relink null-linked:\n{err}");
    assert_eq!(run(&exe).status.code(), Some(42));
}

/// Build `value` (from `base`) and `main.s` for AArch64, link incrementally,
/// rebuild `value` from `edit` and relink: the verdict must be `verdict` and
/// the image identical to a scratch link.
fn aarch64_relink(value: &str, flags: &[&str], base: &str, edit: &str, main: &str, verdict: &str) {
    let compile = |t: &TestDir, name: &str, source: &str, flags: &[&str]| {
        let src = write_file(t, name, source);
        let obj = src.with_extension("o");
        output_ok(
            Command::new("clang")
                .args(["-target", "aarch64-linux-gnu"])
                .args(flags)
                .arg("-c")
                .arg(&src)
                .arg("-o")
                .arg(&obj),
            "clang",
        );
        obj
    };
    let mut t = TestDir::new();
    t.objects = vec![
        compile(&t, value, base, flags),
        compile(&t, "main.s", main, &[]),
    ];
    let args = ["--no-fork", "--incremental", "--stats"];
    assert_success(&t.link(&args).1);
    compile(&t, value, edit, flags);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, verdict);
    assert_fresh_image(&t, &exe, &["--no-fork", "--incremental"]);
}

const AARCH64_MAIN: &str =
    ".globl helper\nhelper: ret\n.globl _start\n_start:\n bl value\n mov w8, #93\n svc #0\n";

/// A leaf-function drift: slot resize, st_size and .eh_frame FDE repair.
#[test]
fn aarch64_incremental_drift_patches_and_matches_scratch() {
    if !x86_64_host() {
        return;
    }
    if !available("clang") {
        eprintln!("skipping: clang not available");
        return;
    }
    aarch64_relink(
        "f.c",
        &["-O1", "-ffunction-sections", "-fno-pic"],
        DRIFT_F_BASE,
        DRIFT_F_EDIT,
        ".globl _start\n_start:\n bl value\n mov w8, #93\n svc #0\n",
        "patch",
    );
}

/// Only a same-size immediate beyond the BL relocation's window changes.
#[test]
fn aarch64_incremental_same_size_relocation_window_patches() {
    if !x86_64_host() {
        return;
    }
    if !available("clang") {
        eprintln!("skipping: clang not available");
        return;
    }
    aarch64_relink(
        "value.s",
        &[],
        ".section .text.value,\"ax\"\n.globl value\nvalue:\n bl helper\n .fill 24, 1, 0\n mov w0, #42\n ret\n",
        ".section .text.value,\"ax\"\n.globl value\nvalue:\n bl helper\n .fill 24, 1, 0\n mov w0, #43\n ret\n",
        AARCH64_MAIN,
        "patch",
    );
}

/// A moved BL changes an instruction-encoded CALL26 relocation, which the
/// resize path (raw ABS/PREL fields only) must leave to a full link.
#[test]
fn aarch64_incremental_moved_instruction_relocation_falls_back() {
    if !x86_64_host() {
        return;
    }
    if !available("clang") {
        eprintln!("skipping: clang not available");
        return;
    }
    aarch64_relink(
        "value.s",
        &[],
        ".section .text.value,\"ax\"\n.globl value\nvalue:\n .fill 4, 1, 0\n bl helper\n ret\n",
        ".section .text.value,\"ax\"\n.globl value\nvalue:\n .fill 8, 1, 0\n bl helper\n ret\n",
        AARCH64_MAIN,
        "full",
    );
}

/// A Cortex-A8 erratum site at `_start + 0xffe`: `site` is the 32-bit
/// instruction before the branch, which makes it one, or two 16-bit ones,
/// which do not.
fn arm_a8_source(site: &str) -> String {
    format!(
        "\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n\t.text\n\t.balign 4096\n\
         \t.globl _start\n\t.type _start, %function\n\t.thumb_func\n_start:\n\tb.w 1f\n\
         \t.org 0x800\n2:\tmovs r0, #42\n\tmovs r7, #1\n\tsvc #0\n\
         \t.org 0xffa\n1:\t{site}\n\tb.w 2b\n"
    )
}

/// 32-bit ARM's erratum stubs depend on the code: an edit that creates or
/// removes a Cortex-A8 site (GNU ld's default fix for ARMv7-A) keeps the
/// layout but must relink in full, as every ARM link does, since its
/// inputs record no patch blob.
#[test]
fn arm_erratum_sites_relink_in_full() {
    if !x86_64_host() {
        return;
    }
    if !available("arm-linux-gnueabihf-as") {
        eprintln!("skipping: arm-linux-gnueabihf-as not available");
        return;
    }
    let assemble = |t: &TestDir, source: &str| {
        let src = write_file(t, "a8.s", source);
        let obj = src.with_extension("o");
        output_ok(
            Command::new("arm-linux-gnueabihf-as")
                .arg(&src)
                .arg("-o")
                .arg(&obj),
            "arm-linux-gnueabihf-as",
        );
        obj
    };
    let (wide, narrow) = ("mov.w r1, #1", "nop\n\tnop");
    for (base, edit) in [(wide, narrow), (narrow, wide)] {
        let mut t = TestDir::new();
        t.objects = vec![assemble(&t, &arm_a8_source(base))];
        let args = ["--no-fork", "--stats"];
        assert_success(&t.link(&args).1);
        assemble(&t, &arm_a8_source(edit));
        let (exe, out) = t.link(&args);
        assert_verdict(&out, "full");
        // Not equal outright: a failure would print both images.
        let fresh = link_image(&t, "scratch", &["--no-fork"], UNCACHED);
        assert!(std::fs::read(&exe).unwrap() == fresh, "{base} to {edit}");
    }
}

/// The libraries GNU ld loads for a shared library's DT_NEEDED are inputs
/// of the link: rebuilding one, or a library appearing earlier on the
/// search path, relinks rather than reusing the cached output.
#[test]
fn a_library_loaded_for_dt_needed_is_an_input_of_the_relink_cache() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    std::fs::create_dir_all(t.path("dep")).unwrap();
    fn shared(t: &mut TestDir, path: &str, source: &str, extra: &[&str]) {
        let object = t.obj("lib.s", source, &[]);
        let soname = format!("-soname={}", path.rsplit('/').next().unwrap());
        output_ok(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["-shared", &soname, "-o"])
                .arg(t.path(path))
                .arg(object)
                .args(extra),
            "bald -shared",
        );
    }
    let libl = |callback: &str| {
        format!(".text\n.globl lfun\n.type lfun,@function\nlfun:\n jmp {callback}@PLT\n")
    };
    shared(&mut t, "dep/libl.so", &libl("cb1"), &[]);
    let needs_libl = t.path("dep/libl.so").display().to_string();
    shared(
        &mut t,
        "liba.so",
        ".text\n.globl afun\n.type afun,@function\nafun:\n jmp lfun@PLT\n",
        &[&needs_libl],
    );
    t.compile(
        "main.s",
        ".text\n.globl _start\n_start:\n call afun@PLT\n mov $60, %eax\n syscall\n\
         .globl cb1\n.type cb1,@function\ncb1:\n ret\n\
         .globl cb2\n.type cb2,@function\ncb2:\n ret\n",
        &[],
    );
    let liba = t.path("liba.so").display().to_string();
    let search = format!("{}:{}", t.path("first").display(), t.path("dep").display());
    let flags = [
        "--no-fork",
        "--stats",
        "-pie",
        "-dynamic-linker",
        "/lib64/ld-linux-x86-64.so.2",
        "-rpath-link",
        &search,
        &liba,
    ];
    let out_path = t.path("out");
    let callbacks = |out: &std::process::Output, verdict: &str| {
        assert_verdict(out, verdict);
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &out_path);
        let defined = |name: &str| {
            symbols.lines().any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields.len() >= 8 && fields[6] != "UND" && fields[7] == name
            })
        };
        (defined("cb1"), defined("cb2"))
    };
    let (_, out) = t.link(&flags);
    assert_eq!(callbacks(&out, "full"), (true, false));
    let (_, out) = t.link(&flags);
    assert_eq!(callbacks(&out, "null"), (true, false));
    // libl.so now calls cb2.
    std::thread::sleep(std::time::Duration::from_millis(20));
    shared(&mut t, "dep/libl.so", &libl("cb2"), &[]);
    let (_, out) = t.link(&flags);
    assert_eq!(callbacks(&out, "full"), (false, true));
    // A libl.so in a directory searched first, which did not exist.
    std::fs::create_dir_all(t.path("first")).unwrap();
    shared(&mut t, "first/libl.so", &libl("cb1"), &[]);
    let (_, out) = t.link(&flags);
    assert_eq!(callbacks(&out, "full"), (true, false));
}

/// GNU ld searches the directories ld.so.conf lists for a DT_NEEDED entry,
/// expanding its `include` globs. A conf file the glob matches only later
/// changes what the link finds (ld.bfd then exports cb1 for libl.so), so
/// the globbed directory is an input of the relink cache, while a link
/// with nothing changed stays a null one.
#[test]
fn an_ld_so_conf_include_glob_is_an_input_of_the_relink_cache() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for dir in ["sr/etc/ld.so.conf.d", "sr/opt/x"] {
        std::fs::create_dir_all(t.path(dir)).unwrap();
    }
    std::fs::write(t.path("sr/etc/ld.so.conf"), "include ld.so.conf.d/*.conf\n").unwrap();
    let object = t.obj(
        "libl.s",
        ".text\n.globl lfun\n.type lfun,@function\nlfun:\n jmp cb1@PLT\n",
        &[],
    );
    let libl = t.path("sr/opt/x/libl.so");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["-shared", "-soname=libl.so", "-o"])
            .arg(&libl)
            .arg(object),
        "bald -shared libl.so",
    );
    let object = t.obj(
        "liba.s",
        ".text\n.globl afun\n.type afun,@function\nafun:\n jmp lfun@PLT\n",
        &[],
    );
    let liba = t.path("liba.so");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["-shared", "-soname=liba.so", "-o"])
            .arg(&liba)
            .arg(object)
            .arg(&libl),
        "bald -shared liba.so",
    );
    t.compile(
        "main.s",
        ".text\n.globl _start\n_start:\n call afun@PLT\n mov $60, %eax\n syscall\n\
         .globl cb1\n.type cb1,@function\ncb1:\n ret\n",
        &[],
    );
    let sysroot = format!("--sysroot={}", t.path("sr").display());
    let liba = liba.display().to_string();
    let flags = [
        "--no-fork",
        "--stats",
        "-pie",
        "--warn-unresolved-symbols",
        &sysroot,
        &liba,
    ];
    let out_path = t.path("out");
    let exports_cb1 = |out: &std::process::Output, verdict: &str| {
        assert_verdict(out, verdict);
        readelf_stdout(&["--dyn-syms", "-W"], &out_path)
            .lines()
            .any(|line| line.ends_with(" cb1") && !line.contains(" UND "))
    };
    // A directory changed within a timestamp tick is racy: it would send
    // every link to a full one until it settles.
    let settle = || std::thread::sleep(std::time::Duration::from_millis(50));
    settle();
    let (_, out) = t.link(&flags);
    assert!(!exports_cb1(&out, "full"));
    let (_, out) = t.link(&flags);
    assert!(!exports_cb1(&out, "null"));
    std::fs::write(t.path("sr/etc/ld.so.conf.d/x.conf"), "/opt/x\n").unwrap();
    settle();
    let (_, out) = t.link(&flags);
    assert!(exports_cb1(&out, "full"));
    let (_, out) = t.link(&flags);
    assert!(exports_cb1(&out, "null"));
}

/// Archive patches keep the membership order and every unselected member.
/// Multiple selected members need independent resealed blobs on every edit.
#[test]
fn rebuilt_archives_patch_members_and_reject_selection_changes() {
    if !elf_x86_64_host() || !available("llvm-ar") {
        return;
    }
    for (format, unwind) in [("gnu", false), ("gnu", true), ("bsd", false), ("bsd", true)] {
        let mut t = TestDir::new();
        // An unselected member can change without re-placing any object,
        // including in an image without unwind tables.
        let (begin, end) = if unwind {
            (".cfi_startproc\n", ".cfi_endproc\n")
        } else {
            ("", "")
        };
        t.compile("start.s", &format!(".global _start\n.text\n_start: {begin}call f; mov %eax,%ebx; call g; add %ebx,%eax; mov %eax,%edi; mov $60,%eax; syscall\n{end}"), &[]);
        t.compile(
            "g.s",
            ".global g\n.section .text.g,\"ax\"\ng: mov $2,%eax; ret\n.size g,.-g\n",
            &[],
        );
        t.compile("unused.s", ".global unused\n.text\nunused: ret\n", &[]);
        let update = |t: &mut TestDir, value: i32| {
            t.compile(
                "f.s",
                &format!(
                    ".global f\n.section .text.f,\"ax\"\nf: mov ${value},%eax; ret\n.size f,.-f\n"
                ),
                &[],
            );
        };
        update(&mut t, 40);
        std::fs::write(t.path("lib.rmeta"), b"metadata before").unwrap();
        let archive = t.path("lib.a");
        let pack = |reversed: bool| {
            let _ = std::fs::remove_file(&archive);
            let names = if reversed {
                ["g.o", "f.o", "unused.o", "lib.rmeta"]
            } else {
                ["f.o", "g.o", "unused.o", "lib.rmeta"]
            };
            let out = Command::new("llvm-ar")
                .arg(format!("--format={format}"))
                .arg("rcs")
                .arg(&archive)
                .args(names.map(|name| t.path(name)))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let link = |scratch: bool| {
            let folder = t.path(if scratch { "scratch" } else { "cached" });
            std::fs::create_dir_all(&folder).unwrap();
            let output = folder.join("out");
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command
                .args([
                    "--no-fork",
                    "--stats",
                    "--incremental",
                    "--eh-frame-hdr",
                    "--build-id=sha1",
                    "-o",
                ])
                .arg(&output)
                .arg(t.path("start.o"))
                .arg(&archive);
            if scratch {
                command.env("BALD_CACHE", "0");
            } else {
                command.env("BALD_CACHE", t.path("cache"));
            }
            let result = command.output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            (output, result)
        };
        pack(false);
        assert_verdict(&link(false).1, "full");
        assert_verdict(&link(false).1, "null");
        // Recompile at the same source and object paths on each edit.
        for value in [41, 42, 40, 41] {
            std::fs::write(t.path("lib.rmeta"), format!("metadata {value}")).unwrap();
            let source = t.path("f.s");
            std::fs::write(
                &source,
                format!(
                    ".global f\n.section .text.f,\"ax\"\nf: mov ${value},%eax; ret\n.size f,.-f\n"
                ),
            )
            .unwrap();
            output_ok(
                Command::new("cc")
                    .arg("-c")
                    .arg(&source)
                    .arg("-o")
                    .arg(t.path("f.o")),
                "compile archive member",
            );
            pack(false);
            let (output, result) = link(false);
            assert_verdict(&result, "patch");
            let (scratch, _) = link(true);
            assert_eq!(
                std::fs::read(&output).unwrap(),
                std::fs::read(scratch).unwrap()
            );
            assert_eq!(run(&output).status.code(), Some(value + 2));
            assert_verdict(&link(false).1, "null");
        }
        // A repeated whole archive places two copies behind the same member
        // key. Its index cannot prove both copies, so edited links stay full.
        let repeated_archive = t.path("repeat.a");
        let repack = || {
            let _ = std::fs::remove_file(&repeated_archive);
            output_ok(
                Command::new("llvm-ar")
                    .arg(format!("--format={format}"))
                    .arg("rcs")
                    .arg(&repeated_archive)
                    .arg(t.path("f.o"))
                    .arg(t.path("g.o")),
                "pack repeated archive",
            );
        };
        repack();
        let repeated = |scratch: bool| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            let out = t.path(if scratch { "repeat-scratch" } else { "repeat" });
            command
                .args([
                    "--no-fork",
                    "--stats",
                    "--incremental",
                    "--allow-multiple-definition",
                    "-o",
                ])
                .arg(&out)
                .arg(t.path("start.o"))
                .arg("--whole-archive")
                .arg(&repeated_archive)
                .arg(&repeated_archive);
            if scratch {
                command.env("BALD_CACHE", "0");
            } else {
                command.env("BALD_CACHE", t.path("repeat.cache"));
            }
            let result = command.output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            (out, result)
        };
        assert_verdict(&repeated(false).1, "full");
        std::fs::write(
            t.path("f.s"),
            ".global f\n.section .text.f,\"ax\"\nf: mov $42,%eax; ret\n.size f,.-f\n",
        )
        .unwrap();
        output_ok(
            Command::new("cc")
                .arg("-c")
                .arg(t.path("f.s"))
                .arg("-o")
                .arg(t.path("f.o")),
            "compile repeated member",
        );
        repack();
        let (out, result) = repeated(false);
        assert_verdict(&result, "full");
        assert_eq!(
            std::fs::read(&out).unwrap(),
            std::fs::read(repeated(true).0).unwrap()
        );
        assert_eq!(run(&out).status.code(), Some(44));
        // Reordering the same members can change layout: do not patch it.
        pack(true);
        assert_verdict(&link(false).1, "full");
        // An unselected member's body cannot change selection; its
        // definitions can, which the in-place patch refuses. In an rlib the
        // re-placing patch sees that nothing needs the new name: the image
        // stays a fresh link's.
        for (source, verdict) in [
            (".global unused\n.text\nunused: nop; ret\n", "patch"),
            (
                ".global unused\n.global extra\n.text\nunused: nop; ret\nextra: ret\n",
                "null",
            ),
        ] {
            std::fs::write(t.path("unused.s"), source).unwrap();
            output_ok(
                Command::new("cc")
                    .arg("-c")
                    .arg(t.path("unused.s"))
                    .arg("-o")
                    .arg(t.path("unused.o")),
                "compile unselected member",
            );
            pack(true);
            let (output, result) = link(false);
            assert_verdict(&result, verdict);
            assert_eq!(
                std::fs::read(&output).unwrap(),
                std::fs::read(link(true).0).unwrap()
            );
        }
    }
}

/// x86-64 relocations cost less to apply than to prove, so a structural
/// replan applies every one of them directly and still matches scratch.
#[test]
fn structural_replans_apply_x86_64_relocations_directly_and_match_scratch() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("anchor.s", ".section .text.fixed,\"ax\",@progbits\n.globl fixed\nfixed: ret\n.section .text.anchor,\"ax\",@progbits\n.globl anchor\nanchor: call fixed\nret\n", &[]);
    let source = |added| {
        format!(
            ".section .text.value,\"ax\",@progbits\n.globl value\nvalue: mov $42,%eax\nret\n{}",
            if added {
                ".section .text.extra,\"ax\",@progbits\n.globl extra\nextra: ret\n"
            } else {
                ""
            }
        )
    };
    t.compile("value.s", &source(false), &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let args = ["--no-fork", "--incremental", "--stats", "--build-id=sha1"];
    assert_success(&t.link(&args).1);
    for added in [true, false, true, false] {
        t.obj("value.s", &source(added), &[]);
        let (image, output) = t.link(&args);
        assert_success(&output);
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        let relocated = diagnostic
            .split(" bytes; ")
            .nth(1)
            .and_then(|tail| tail.split(' ').next()?.parse::<usize>().ok())
            .unwrap_or(0);
        assert_eq!(relocated, 0, "{diagnostic}");
        assert_eq!(run(&image).status.code(), Some(42));
        let scratch = link_image(&t, "scratch", &args, UNCACHED);
        assert!(
            std::fs::read(&image).unwrap() == scratch,
            "replan differs from scratch"
        );
        assert_verdict(&t.link(&args).1, "null");
    }
}

fn assert_fresh_image(t: &TestDir, image: &std::path::Path, flags: &[&str]) {
    assert_eq!(
        std::fs::read(image).unwrap(),
        link_image(t, "scratch", flags, &[])
    );
}

/// Each rebuild of an rlib renames its codegen units with a fresh session
/// component and rewrites its metadata member, an ELF object that defines
/// nothing. An edit beside a call, in a renamed unit, still patches, and so
/// does a body edit in a member the link never selected.
#[test]
fn rebuilt_rlibs_patch_renamed_units() {
    if !elf_x86_64_host() || !available("llvm-ar") {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        ".global _start\n.text\n_start: call f; mov %eax,%edi; mov $60,%eax; syscall\n",
        &[],
    );
    let rlib = t.path("librw.rlib");
    let build = |t: &TestDir, session: &str, value: i32| {
        let units = [
            (
                "0aaaaaaaaaaaaaaaaaaaaaaaa",
                format!(
                    ".file \"f.rs\"\n.global f\n.section .text.f,\"ax\"\nf: call g; mov ${value},%eax; ret\n"
                ),
            ),
            (
                "1bbbbbbbbbbbbbbbbbbbbbbbb",
                ".file \"g.rs\"\n.global g\n.section .text.g,\"ax\"\ng: ret\n".to_owned(),
            ),
            (
                "2cccccccccccccccccccccccc",
                format!(
                    ".file \"u.rs\"\n.global unused\n.section .text.unused,\"ax\"\nunused: mov ${value},%eax; ret\n"
                ),
            ),
        ];
        let mut members = Vec::new();
        for (unit, source) in units {
            let object = t.path(&format!("rw-0123456789abcdef.{unit}.{session}.rcgu.o"));
            let assembly = t.path(&format!("{unit}.s"));
            std::fs::write(&assembly, source).unwrap();
            output_ok(
                Command::new("cc")
                    .arg("-c")
                    .arg(&assembly)
                    .arg("-o")
                    .arg(&object),
                "compile codegen unit",
            );
            members.push(object);
        }
        let metadata = t.path("lib.rmeta");
        let assembly = t.path("rmeta.s");
        std::fs::write(
            &assembly,
            format!(".section .rmeta,\"\"\n.ascii \"metadata {value}\"\n"),
        )
        .unwrap();
        output_ok(
            Command::new("cc")
                .arg("-c")
                .arg(&assembly)
                .arg("-o")
                .arg(&metadata),
            "compile metadata",
        );
        members.push(metadata);
        let _ = std::fs::remove_file(&rlib);
        output_ok(
            Command::new("llvm-ar").arg("rcs").arg(&rlib).args(&members),
            "pack rlib",
        );
        for member in members {
            std::fs::remove_file(member).unwrap();
        }
    };
    let link = |t: &TestDir, scratch: bool| {
        let output = t.path(if scratch { "scratch" } else { "out" });
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        command
            .args(["--no-fork", "--stats", "-o"])
            .arg(&output)
            .arg(t.path("start.o"))
            .arg(&rlib)
            .env(
                "BALD_CACHE",
                if scratch { "0".into() } else { t.path("cache") },
            );
        let result = command.output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        (output, result)
    };
    build(&t, "abc1234", 40);
    assert_verdict(&link(&t, false).1, "full");
    for (session, value) in [("def5678", 41), ("0k1m2n3", 42), ("zz99yy8", 40)] {
        build(&t, session, value);
        let (output, result) = link(&t, false);
        assert_verdict(&result, "patch");
        let (scratch, _) = link(&t, true);
        assert_eq!(
            std::fs::read(&output).unwrap(),
            std::fs::read(scratch).unwrap()
        );
        assert_eq!(run(&output).status.code(), Some(value));
    }
}
