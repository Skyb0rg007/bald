//! ld.lld's distributed ThinLTO outputs: `--thinlto-index-only` schedules,
//! `--thinlto-prefix-replace` directories and per-module index and import
//! files, against LLD.

use bald_test_support_base::elf_core::{elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::available;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn links(tools: &[&str]) -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if let Some(tool) = tools.iter().find(|tool| !available(tool)) {
        eprintln!("skipping: {tool} missing");
        return None;
    }
    Some(AsmLinks::new())
}

fn read(t: &AsmLinks, name: &str) -> String {
    std::fs::read_to_string(t.path(name)).unwrap()
}

#[test]
fn prefix_replace_keeps_a_separate_native_object_directory() {
    let Some(t) = links(&["clang"]) else { return };
    std::fs::create_dir(t.path("old")).unwrap();
    let ir = t.compile("clang", "old/ir.c", &["-flto=thin"], "int value(void){return 1;}\n");
    let lld = t.bald("ld.lld");
    t.link_ok(&lld, &["-shared", &ir, "--thinlto-index-only=objects.list", "--thinlto-prefix-replace=old;new;native"]);
    assert!(t.path("new/ir.c.o.thinlto.bc").is_file());
    assert!(!t.path("new;native").exists());
    assert_eq!(read(&t, "objects.list"), "native/ir.c.o\n");
    assert!(!t.path("out").exists());
    t.link_ok(
        &lld,
        &[
            "-shared",
            &ir,
            "--thinlto-index-only=unused.list",
            "--thinlto-index-only=objects.list",
            "--thinlto-prefix-replace=old;new;native",
            "--thinlto-prefix-replace=old;last",
        ],
    );
    assert_eq!(read(&t, "objects.list"), "last/ir.c.o\n");
    t.link_ok(&lld, &["-shared", &ir, "--thinlto-index-only=objects.list", "--thinlto-prefix-replace=old;last;"]);
    assert_eq!(read(&t, "objects.list"), "last/ir.c.o\n");
}

#[test]
fn emitted_index_and_import_files_do_not_stop_the_link() {
    let Some(t) = links(&["clang"]) else { return };
    let ir = t.compile("clang", "ir.c", &["-flto=thin"], "int value(void){return 1;}\n");
    t.link_ok(&t.bald("ld.lld"), &["-shared", &ir, "--thinlto-emit-index-files", "--thinlto-emit-imports-files"]);
    assert!(std::fs::read(t.path(&format!("{ir}.thinlto.bc"))).unwrap().starts_with(b"BC"));
    assert!(t.path(&format!("{ir}.imports")).is_file());
    assert!(std::fs::read(t.path("out")).unwrap().starts_with(b"\x7fELF"));
}

/// The reference LLD, then bald as `bald -flavor gnu`.
fn drivers(t: &AsmLinks) -> [(PathBuf, &'static [&'static str]); 2] {
    [(reference_lld_path(Flavor::LdLld), &[]), (t.bald("ld.bfd"), &["-flavor", "gnu", "--no-fork"])]
}

fn run(t: &AsmLinks, program: &Path, args: &[&str]) -> String {
    let mut command = Command::new(program);
    command.current_dir(t.path("")).env("BALD_CACHE", "0").args(args);
    String::from_utf8_lossy(&output_ok(&mut command, &format!("{} {args:?}", program.display())).stdout).into_owned()
}

fn assert_summary(t: &AsmLinks, index: &str) {
    let dump = run(t, Path::new("llvm-bcanalyzer"), &["-dump", index]);
    assert!(dump.contains("GLOBALVAL_SUMMARY_BLOCK"), "{index}");
}

/// `name` without its archive member offsets (`lib.a(m.o at 86)`).
fn without_offsets(name: &str) -> String {
    let mut rest = name;
    let mut kept = String::new();
    while let Some(at) = rest.find(" at ") {
        let digits = rest[at + 4..].bytes().take_while(u8::is_ascii_digit).count();
        let closed = digits > 0 && rest[at + 4 + digits..].starts_with(')');
        kept.push_str(&rest[..at]);
        if !closed {
            kept.push_str(" at ");
        }
        rest = &rest[at + if closed { 4 + digits } else { 4 }..];
    }
    kept + rest
}

/// One identical source path across the compilations checks that module
/// identity comes from the selected input, not `source_filename` metadata.
/// Indexes of a module no longer selected may stay on disk, as with LLD, but
/// the new schedule must not list it. The backend job runs on bald's indexes
/// only: the reference LLD may write indexes of a newer LLVM than clang reads.
#[test]
fn index_only_schedules_list_selected_modules_and_drop_stale_ones() {
    if links(&["clang", "llvm-ar", "llvm-bcanalyzer"]).is_none() {
        return;
    }
    for prefix in [false, true] {
        let mut schedules = Vec::new();
        for n in 0..2 {
            let t = AsmLinks::new();
            let (driver, leading) = drivers(&t).into_iter().nth(n).unwrap();
            let clang = Path::new("clang");
            let ar = Path::new("llvm-ar");
            std::fs::create_dir(t.path("old")).unwrap();
            for (name, source) in [
                ("root", "int used(void); int result(void){return used();}"),
                ("used", "int used(void){return 42;}"),
                ("unused", "int unused(void){return 19;}"),
            ] {
                t.write("same.c", source);
                run(&t, clang, &["-flto=thin", "-O2", "-c", "same.c", "-o", &format!("old/{name}.o")]);
            }
            run(&t, ar, &["rcs", "old/lib.a", "old/used.o", "old/unused.o"]);
            let mut flags = vec!["--thinlto-index-only=schedule", "--thinlto-emit-imports-files"];
            if prefix {
                flags.push("--thinlto-prefix-replace=old;indexes;native");
            }
            let selected = |symbol: &str| {
                let args = [leading, &["-shared", "-u", symbol, "old/root.o", "old/lib.a"], &flags, &["-o", "out"]];
                run(&t, &driver, &args.concat());
                let listing = read(&t, "schedule");
                let normalized: Vec<String> = listing
                    .lines()
                    .map(|name| without_offsets(name).replace("native/", "old/").replace("indexes/", "old/"))
                    .collect();
                let case = format!("{} prefix={prefix} -u {symbol}: {normalized:?}", driver.display());
                let mut distinct = normalized.clone();
                distinct.sort();
                distinct.dedup();
                assert_eq!(distinct.len(), normalized.len(), "{case}");
                assert!(normalized.iter().any(|name| name == "old/root.o"), "{case}");
                assert!(normalized.iter().any(|name| name == "old/lib.a(used.o)"), "{case}");
                assert_eq!(normalized.iter().any(|name| name == "old/lib.a(unused.o)"), symbol == "unused", "{case}");
                for listed in listing.lines() {
                    let module = listed.replace("native/", "indexes/");
                    assert_summary(&t, &format!("{module}.thinlto.bc"));
                    assert!(t.path(&format!("{module}.imports")).exists(), "{case}: {module}.imports");
                }
                normalized
            };
            let mut schedule = selected("unused");
            run(&t, ar, &["d", "old/lib.a", "unused.o"]);
            schedule.push("SECOND".to_owned());
            schedule.extend(selected("result"));
            if !prefix && n == 1 {
                // Make archive module IDs resolvable to downstream LLVM jobs.
                for line in read(&t, "schedule").lines().filter(|line| line.contains('(')) {
                    let member = line.split_once('(').unwrap().1;
                    let member = member.split(" at ").next().unwrap().trim_end_matches(')');
                    let output = output_ok(
                        Command::new(ar).current_dir(t.path("")).args(["p", "old/lib.a", member]),
                        "llvm-ar p",
                    );
                    std::fs::write(t.path(line), output.stdout).unwrap();
                }
                let index = t.path("old/root.o.thinlto.bc");
                let index = format!("-fthinlto-index={}", index.display());
                run(&t, clang, &["-c", "-x", "ir", "old/root.o", &index, "-o", "backend.o"]);
                assert!(std::fs::read(t.path("backend.o")).unwrap().starts_with(b"\x7fELF"));
            }
            schedules.push(schedule);
        }
        assert_eq!(schedules[0], schedules[1], "prefix={prefix}");
    }
}

#[test]
fn archive_members_with_one_basename_keep_distinct_indexes() {
    if links(&["clang", "llvm-ar", "llvm-bcanalyzer"]).is_none() {
        return;
    }
    for n in 0..2 {
        let t = AsmLinks::new();
        let (driver, leading) = drivers(&t).into_iter().nth(n).unwrap();
        for (name, symbol) in [("a", "first"), ("b", "second")] {
            std::fs::create_dir(t.path(name)).unwrap();
            let source = t.path(&format!("{name}/same.c"));
            std::fs::write(&source, format!("int {symbol}(void){{return 42;}}")).unwrap();
            let object = t.path(&format!("{name}/same.o"));
            run(
                &t,
                Path::new("clang"),
                &["-flto=thin", "-c", source.to_str().unwrap(), "-o", object.to_str().unwrap()],
            );
        }
        run(&t, Path::new("llvm-ar"), &["qc", "duplicate.a", "a/same.o", "b/same.o"]);
        let args = ["-shared", "-u", "first", "-u", "second", "duplicate.a", "--thinlto-index-only=jobs"];
        run(&t, &driver, &[leading, &args, &["--thinlto-emit-imports-files", "-o", "out"]].concat());
        let jobs = read(&t, "jobs");
        let jobs: Vec<&str> = jobs.lines().collect();
        assert_eq!(jobs.len(), 2, "{}: {jobs:?}", driver.display());
        assert_ne!(jobs[0], jobs[1], "{}", driver.display());
        for job in jobs {
            assert_summary(&t, &format!("{job}.thinlto.bc"));
            assert!(t.path(&format!("{job}.imports")).exists(), "{job}.imports");
        }
    }
}

/// Modules re-wrapped by `llvm-cat -b` carry no fast summary; the schedule
/// still lists only the selected ones, the same for LLD and bald under both
/// personalities, across selection changes.
#[test]
fn opaque_thin_modules_schedule_only_selected_members() {
    let Some(t) = links(&["clang", "llvm-ar", "llvm-cat", "llvm-bcanalyzer"]) else { return };
    std::fs::create_dir(t.path("old")).unwrap();
    for (name, source) in [
        ("root", "int used(void); int result(void){return used();}"),
        ("used", "int used(void){return 42;}"),
        ("unused", "int unused(void){return 19;}"),
    ] {
        t.write("thin.c", source);
        run(&t, Path::new("clang"), &["-flto=thin", "-O2", "-c", "thin.c", "-o", "thin.bc"]);
        run(&t, Path::new("llvm-cat"), &["-b", "thin.bc", "-o", &format!("old/{name}.bc")]);
    }
    run(&t, Path::new("llvm-ar"), &["rcs", "old/libthin.a", "old/used.bc", "old/unused.bc"]);
    let bald: &[&str] = &["--no-fork", "--threads=1", "-m", "elf_x86_64"];
    let linkers = [(reference_lld_path(Flavor::LdLld), &[][..]), (t.bald("ld.bfd"), bald), (t.bald("ld.lld"), bald)];
    let mut schedules = Vec::new();
    for (linker, leading) in linkers {
        let mut observed = Vec::new();
        for include_unused in [false, true, false] {
            let mut flags = vec!["-shared", "-u", "result", "--thinlto-index-only=jobs"];
            flags.extend(["--thinlto-prefix-replace=old;indexes;native", "--thinlto-emit-imports-files"]);
            if include_unused {
                flags.extend(["-u", "unused"]);
            }
            run(&t, &linker, &[leading, &flags, &["old/root.bc", "old/libthin.a", "-o", "out"]].concat());
            let jobs = read(&t, "jobs");
            let jobs: Vec<&str> = jobs.lines().collect();
            let normalized: Vec<String> = jobs.iter().map(|name| without_offsets(name)).collect();
            let case = format!("{} unused={include_unused}: {jobs:?}", linker.display());
            assert_eq!(jobs.len(), if include_unused { 3 } else { 2 }, "{case}");
            let mut distinct = normalized.clone();
            distinct.sort();
            distinct.dedup();
            assert_eq!(distinct.len(), jobs.len(), "{case}");
            assert_eq!(jobs.iter().any(|name| name.contains("unused.bc")), include_unused, "{case}");
            assert!(jobs.iter().any(|name| name.contains("root.bc")), "{case}");
            for name in &jobs {
                let path = name.replace("native/", "indexes/");
                assert_summary(&t, &format!("{path}.thinlto.bc"));
                assert!(t.path(&format!("{path}.imports")).exists(), "{case}: {path}.imports");
            }
            observed.push(normalized);
        }
        schedules.push(observed);
    }
    assert_eq!(schedules[0], schedules[1]);
    assert_eq!(schedules[0], schedules[2]);
}
