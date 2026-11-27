#![cfg(target_os = "linux")]
//! Cached ELF links whose ICF folds, debug indexes or dependency files
//! change: each reused image or side output matches a fresh link.

use bald_test_support_elf::elf_metadata::crc32;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::ffi::OsStr;
use std::path::Path;

fn stderr(t: &AsmLinks, linker: &Path, args: &[&str], cache: impl AsRef<OsStr>) -> String {
    let output = t.run_cached(linker, args, cache);
    let log = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{} {args:?}:\n{log}", linker.display());
    log
}

/// Section `name` of `image`, as `llvm-objcopy --dump-section` writes it.
fn dump(t: &AsmLinks, image: &str, name: &str) -> Vec<u8> {
    t.tool("llvm-objcopy", &["--dump-section", &format!("{name}=section.bin"), image, "inspected.o"]);
    std::fs::read(t.path("section.bin")).unwrap()
}

fn words(bytes: &[u8]) -> Vec<u64> {
    bytes.chunks(8).map(|word| u64::from_le_bytes(word.try_into().unwrap())).collect()
}

fn read(t: &AsmLinks, name: &str) -> Vec<u8> {
    std::fs::read(t.path(name)).unwrap()
}

/// The earlier input is the ICF leader, but sorting places the other
/// function first when they differ. Its address stays fixed across folds,
/// and prepending command-line assignments shifts the script's command
/// indexes without moving the sorted target. Full links recompute ICF;
/// unchanged links still reuse the image. Retained images may reserve
/// trap-filled room between the one-byte functions.
#[test]
fn icf_fold_changes_invalidate_debug_chunks() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objcopy"], false) else { return };
    t.obj(
        "follower",
        ".section .text.a,\"ax\",@progbits\n.globl follower\n.type follower,@function\nfollower: .Lfollower: ret\n\
         .section .debug_ranges,\"\",@progbits\n.quad .Lfollower,.Lfollower+1\n\
         .section .debug_line,\"\",@progbits\n.quad .Lfollower,.Lfollower+1\n",
    );
    t.obj("external", ".section .debug_ranges,\"\",@progbits\n.quad follower,follower+1\n");
    t.write(
        "sort.ld",
        "SECTIONS { . = 0x400000; .text : { *(SORT_BY_NAME(.text.*)) } .debug_ranges 0 : { *(.debug_ranges) } }",
    );
    let cache = t.path("icf-cache");
    let shared =
        ["--icf=all", "-e", "leader", "--defsym=unused=7", "-T", "sort.ld", "leader.o", "follower.o", "external.o"];
    let args = [&["--incremental", "--stats"][..], &shared, &["-o", "out"]].concat();
    let bald = t.bald("ld.lld");
    for (step, instruction) in ["nop", "ret", "nop", "ret"].into_iter().enumerate() {
        t.obj(
            "leader",
            &format!(
                ".section .text.z,\"ax\",@progbits\n.globl leader\n.type leader,@function\nleader: {instruction}\n"
            ),
        );
        let route = stderr(&t, &bald, &args, &cache);
        if step > 0 {
            assert!(route.contains("icf:"), "{route}");
        }
        let start = if instruction == "nop" { [0x40_0000, 0x40_0001] } else { [1, 1] };
        assert_eq!(words(&dump(&t, "out", ".debug_ranges")), [start, start].concat(), "{instruction}");
        assert_eq!(words(&dump(&t, "out", ".debug_line")), [0x40_0000, 0x40_0001], "{instruction}");
        t.run_ok(&reference_lld_path(Flavor::LdLld), &[&shared[..], &["-o", "reference"]].concat());
        for image in ["out", "reference"] {
            let text: Vec<u8> = dump(&t, image, ".text").into_iter().filter(|&byte| byte != 0xcc).collect();
            assert_eq!(text, if instruction == "ret" { &[0xc3][..] } else { &[0xc3, 0x90] }, "{image} {instruction}");
        }
        let image = read(&t, "out");
        assert!(stderr(&t, &bald, &args, &cache).contains("null-link"));
        assert_eq!(read(&t, "out"), image);
        let warm = (dump(&t, "out", ".debug_ranges"), dump(&t, "out", ".debug_line"));
        let fresh = [&args[..args.len() - 1], &["fresh"]].concat();
        stderr(&t, &bald, &fresh, "0");
        assert_eq!(warm, (dump(&t, "fresh", ".debug_ranges"), dump(&t, "fresh", ".debug_line")), "{instruction}");
    }
}

#[test]
fn absent_debug_indexes_shrink_reused_outputs() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    t.obj("large", ".data\n.space 262144\n");
    let bald = t.bald("bald");
    for cache in ["0".into(), t.path("cache").into_os_string()] {
        for flags in [&["--gdb-index", "--debug-names"][..], &["--gdb-index"], &["--debug-names"]] {
            let what = format!("{cache:?} {flags:?}");
            stderr(&t, &bald, &["-o", "out", "entry.o", "large.o"], &cache);
            let large = read(&t, "out").len();
            let link = |output| stderr(&t, &bald, &[flags, &["entry.o", "-o", output]].concat(), &cache);
            link("out");
            let reused = read(&t, "out");
            link("fresh");
            let fresh = read(&t, "fresh");
            assert!(fresh.len() < large, "{what}");
            assert_eq!(reused.len(), fresh.len(), "{what}: old output tail survived");
            assert!(reused == fresh, "{what}");
            link("out");
            assert!(read(&t, "out") == fresh, "{what}");
        }
    }
}

#[test]
fn index_payload_transitions_match_fresh_images() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objcopy", "readelf"], false) else { return };
    t.write("unit.c", "int indexed(int x) { return x + 42; }");
    t.write(
        "index-layout.ld",
        "SECTIONS { .text 0x400000 : { *(.text) } .debug_info 0 : { *(.debug_info) } .data 0x402000 : { *(.data) } }",
    );
    t.tool("clang", &["-g", "-gdwarf-4", "-ggnu-pubnames", "-c", "unit.c", "-o", "debug.o"]);
    t.obj("plain", ".text\n.globl indexed\nindexed: ret\n");
    let bald = t.bald("bald");
    let cache = t.path("index-cache");
    for flags in [
        &["--gdb-index"][..],
        &["--debug-names"],
        &["--gdb-index", "--debug-names"],
        &["--gdb-index", "--compress-debug-sections=zlib"],
        &["--gdb-index", "--debug-names", "--separate-debug-file=out.debug"],
    ] {
        let split = flags.contains(&"--separate-debug-file=out.debug");
        for object in ["debug.o", "plain.o", "debug.o", "plain.o"] {
            let what = format!("{flags:?} {object}");
            let args = [
                &["--threads=1", "--stats", "--build-id=sha1"][..],
                flags,
                &["-T", "index-layout.ld", "entry.o", object],
            ];
            let args = args.concat();
            stderr(&t, &bald, &[&args[..], &["-o", "out"]].concat(), &cache);
            let warm = read(&t, "out");
            let debug = split.then(|| read(&t, "out.debug"));
            if let Some(debug) = &debug {
                let link = dump(&t, "out", ".gnu_debuglink");
                let stored = u32::from_le_bytes(link[link.len() - 4..].try_into().unwrap());
                assert_eq!(stored, crc32(debug), "{what}");
            }
            stderr(&t, &bald, &[&args[..], &["-o", "fresh"]].concat(), "0");
            assert!(warm == read(&t, "fresh"), "{what}");
            if let Some(debug) = debug {
                assert!(debug == read(&t, "out.debug"), "{what}");
            }
            assert!(t.readelf("-n").contains("Build ID:"), "{what}");
            assert_eq!(words(&dump(&t, "out", ".data"))[0], 1, "{what}");
            let u16_at = |at: usize| usize::from(u16::from_le_bytes(warm[at..at + 2].try_into().unwrap()));
            let u64_at = |at: usize| u64::from_le_bytes(warm[at..at + 8].try_into().unwrap()) as usize;
            for index in 0..u16_at(60) {
                let at = u64_at(40) + index * u16_at(58);
                let nobits = u32::from_le_bytes(warm[at + 4..at + 8].try_into().unwrap()) == 8;
                assert!(nobits || u64_at(at + 24) + u64_at(at + 32) <= warm.len(), "{what}: section {index}");
            }
        }
    }
}

#[test]
fn dependency_order_is_independent_of_loader_scheduling() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-ar"], false) else { return };
    t.obj("zeta", ".data\n.space 1048576\n");
    t.obj("alpha", ".data\n.quad 7\n");
    t.obj("z-script", ".data\n.quad 8\n");
    t.obj("a-script", ".data\n.quad 9\n");
    t.tool("llvm-ar", &["rcs", "libempty.a"]);
    t.write("inputs.ld", "INPUT(z-script.o a-script.o)");
    let inputs =
        ["zeta.o", "-L.", "-lempty", "--start-group", "entry.o", "alpha.o", "--end-group", "inputs.ld", "zeta.o"];
    let expected = ["zeta.o", "libempty.a", "entry.o", "alpha.o", "inputs.ld", "z-script.o", "a-script.o"];
    let listed = || -> Vec<String> {
        let deps = String::from_utf8(read(&t, "deps")).unwrap();
        let targets = deps.lines().filter_map(|line| line.strip_suffix(':'));
        targets.map(|path| path.strip_prefix("./").unwrap_or(path).to_owned()).collect()
    };
    t.run_ok(
        &reference_lld_path(Flavor::LdLld),
        &[&["-o", "reference", "--dependency-file=deps"][..], &inputs].concat(),
    );
    assert_eq!(listed(), expected);
    let bald = t.bald("ld.lld");
    for cache in ["0".into(), t.path("dependency-cache").into_os_string()] {
        for threads in [4, 1, 4, 4] {
            let threads = format!("--threads={threads}");
            let args = [&["-o", "out", &threads, "--stats", "--dependency-file=deps"][..], &inputs].concat();
            stderr(&t, &bald, &args, &cache);
            assert_eq!(listed(), expected, "{cache:?} {threads}");
            let before = read(&t, "deps");
            let log = stderr(&t, &bald, &args, &cache);
            assert!(cache == "0" || log.contains("null-link"), "{log}");
            assert_eq!(read(&t, "deps"), before, "{cache:?} {threads}");
        }
    }
}

/// incremental_relinks covers the dependency file of a null link.
#[test]
fn a_patch_keeps_the_full_link_dependency_order() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    t.obj("zeta", ".data\n.quad 1\n");
    t.obj("alpha", ".text\n.globl alpha\nalpha: mov $7,%eax\nret\n");
    let cache = t.path("patch-cache");
    let bald = t.bald("bald");
    let args = ["-o", "out", "--threads=4", "--stats", "--dependency-file=deps", "zeta.o", "entry.o", "alpha.o"];
    stderr(&t, &bald, &args, &cache);
    let before = read(&t, "deps");
    let mut object = read(&t, "alpha.o");
    let at = object.windows(5).position(|window| window == [0xb8, 7, 0, 0, 0]).unwrap();
    object[at + 1] = 9;
    std::fs::write(t.path("alpha.o"), object).unwrap();
    assert!(stderr(&t, &bald, &args, &cache).contains("patch-link"));
    assert_eq!(read(&t, "deps"), before);
}

#[test]
fn special_dependency_paths_replay_through_null_and_edited_links() {
    let Some(t) = AsmLinks::ready(&["clang", "make"], false) else { return };
    let base = t.obj("main", ".text\n.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n");
    t.write("generated #$.map", "{ global: *; };");
    for (index, input) in ["object space.o", "obj#$.o", "tab\t.o", "tail\\", r"colon\:name.o"].into_iter().enumerate() {
        std::fs::copy(t.path(&base), t.path(input)).unwrap();
        t.obj("aux", ".data\n.long 42\n");
        std::fs::rename(t.path("aux.o"), t.path("generated #$.o")).unwrap();
        let output = format!("out:put{index}");
        let args = [
            "--stats",
            "--incremental",
            "--version-script=generated #$.map",
            input,
            "generated #$.o",
            "generated #$.o",
            "--dependency-file=deps.mk",
            "-o",
            &output,
        ];
        let cache = t.path(&format!("cache{index}"));
        let mut original = None;
        for stage in ["cold", "null", "edited"] {
            if stage == "edited" {
                t.obj("aux", ".data\n.long 43\n");
                std::fs::rename(t.path("aux.o"), t.path("generated #$.o")).unwrap();
            }
            let _ = std::fs::remove_file(t.path("deps.mk"));
            stderr(&t, &t.bald("bald"), &args, &cache);
            let report = read(&t, "deps.mk");
            let count = |needle: &[u8]| report.windows(needle.len()).filter(|window| *window == needle).count();
            assert_eq!(count(b"generated\\ \\#$$.o"), 2, "{input:?} {stage}");
            assert_eq!(count(b"generated\\ \\#$$.map"), 2, "{input:?} {stage}");
            let original = original.get_or_insert_with(|| report.clone());
            assert!(*original == report, "{input:?} {stage}: dependency order changed");
            t.tool("make", &["-rR", "-n", "-f", "deps.mk", &output]);
        }
        let before = read(&t, &output);
        stderr(&t, &t.bald("bald"), &args, "0");
        assert!(before == read(&t, &output), "{input:?}: cached output differs from fresh");
        assert!(original.unwrap() == read(&t, "deps.mk"), "{input:?}: fresh dependency file differs");
        t.tool(t.path(&output), &[]);
    }
}
