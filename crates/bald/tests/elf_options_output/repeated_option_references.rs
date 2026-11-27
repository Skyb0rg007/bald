//! Repeated and conflicting command-line options, compared with GNU ld 2.44
//! and LLD: which spelling wins, which accumulate, and the outputs each
//! choice leaves.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::Flavor;

/// The bracketed values of each `readelf -dW` row tagged `tag`.
fn dynamic_values(t: &AsmLinks, tag: &str) -> Vec<String> {
    t.readelf("-dW")
        .lines()
        .filter(|line| line.contains(&format!("({tag})")))
        .filter_map(|line| Some(line.split_once('[')?.1.split_once(']')?.0.to_owned()))
        .collect()
}

#[test]
fn text_addresses_take_the_last_spelling_or_lld_prefers_ttext() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    for (pair, text) in t.pairs().iter().zip([0x600000, 0x500000]) {
        for linker in pair {
            t.link_ok(
                linker,
                &[
                    "entry.o",
                    "-Ttext=0x500000",
                    "--section-start",
                    ".text=0x600000",
                    "--section-start=.data=0x700000",
                    "-Tdata",
                    "0x800000",
                ],
            );
            let symbols = t.symbols();
            assert_eq!((symbols["_start"], symbols["datum"]), (text, 0x800000), "{}", linker.display());
            for options in [
                &["-Ttext=0x500000", "-Ttext", "0x600000"][..],
                &["--section-start=.text=0x500000", "--section-start=.text=0x600000"],
            ] {
                t.link_ok(linker, &[&["entry.o"], options].concat());
                assert_eq!(t.symbols()["_start"], 0x600000, "{} {options:?}", linker.display());
            }
        }
    }
}

#[test]
fn the_last_undefined_symbol_policy_wins() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    t.obj("missing", ".data\n.quad missing_symbol\n");
    let ignore = "--unresolved-symbols=ignore-all";
    for linker in t.pairs().iter().flatten() {
        for strict in [&["--no-undefined"][..], &["-z", "defs"], &["-zdefs"]] {
            let late: Vec<&str> = [&["-shared", "missing.o", ignore], strict].concat();
            t.link_fails(linker, &late, "missing_symbol");
            t.link_ok(linker, &[&["-shared", "missing.o"], strict, &[ignore]].concat());
        }
    }
}

#[test]
fn gnu_keeps_the_last_filter_and_lld_keeps_every_filter() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    let options = ["--filter=first.so", "--filter", "second.so", "-F", "third.so", "--filter=last.so"];
    let expected: [&[&str]; 2] = [&["last.so"], &["first.so", "second.so", "third.so", "last.so"]];
    for (pair, expected) in t.pairs().iter().zip(expected) {
        for linker in pair {
            t.link_ok(linker, &[&["-shared", "entry.o"], &options[..]].concat());
            assert_eq!(dynamic_values(&t, "FILTER"), expected, "{}", linker.display());
        }
    }
}

#[test]
fn gnu_reads_r_of_an_existing_file_as_just_symbols_and_lld_as_an_rpath() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    t.obj("absolute", ".globl absolute\n.set absolute,123\n");
    let expected: [&[&str]; 2] = [&[], &["absolute.o"]];
    for (pair, expected) in t.pairs().iter().zip(expected) {
        for linker in pair {
            for options in [&["-R", "absolute.o"][..], &["-Rabsolute.o"]] {
                t.link_ok(linker, &[&["-shared", "entry.o"], options].concat());
                let mut paths = dynamic_values(&t, "RUNPATH");
                paths.extend(dynamic_values(&t, "RPATH"));
                assert_eq!(paths, expected, "{} {options:?}", linker.display());
            }
        }
    }
}

#[test]
fn the_default_build_id_is_sha1() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    for linker in t.pairs().iter().flatten() {
        t.link_ok(linker, &["entry.o", "--build-id"]);
        let notes = t.readelf("-nW");
        let id = notes.split_once("Build ID: ").unwrap().1.split_whitespace().next().unwrap();
        assert_eq!(id.len(), 40, "{}: {id}", linker.display());
    }
}

#[test]
fn y_replaces_the_default_search_path_after_l_directories() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf", "ar"], true) else { return };
    let request = t.obj("request", ".data\n.quad from_library\n");
    std::fs::create_dir(t.path("libraries")).unwrap();
    std::fs::create_dir(t.path("explicit")).unwrap();
    let library = t.obj("library", ".data\n.globl from_library\nfrom_library: .quad 7\n");
    t.tool("ar", &["rcs", "libraries/libfound.a", &library]);
    let explicit = t.obj("explicit", ".data\n.globl from_library\nfrom_library: .quad 9\n");
    t.tool("ar", &["rcs", "explicit/libfound.a", &explicit]);
    for linker in [gnu_ld(), t.bald("bald")] {
        t.link_ok(&linker, &["entry.o", &request, "-Y", "nonexistent:libraries", "-lfound"]);
        assert!(t.has_symbol("from_library"), "{}", linker.display());
        t.link_ok(&linker, &["entry.o", &request, "-Y", "nonexistent", "-Y", "P,libraries", "-Lexplicit", "-lfound"]);
        assert!(t.readelf("-x.data").contains("09000000"), "{}", linker.display());
    }
}

#[test]
fn joined_and_separate_auxiliary_names_accumulate() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    for linker in [gnu_ld(), t.bald("bald")] {
        t.link_ok(&linker, &["-shared", "entry.o", "-ffirst.so", "--auxiliary=second.so", "-f", "third.so"]);
        assert_eq!(dynamic_values(&t, "AUXILIARY"), ["first.so", "second.so", "third.so"], "{}", linker.display());
    }
}

#[test]
fn lld_does_not_warn_of_an_rwx_segment_by_default() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let rwx = t.obj("rwx", ".section .rwx,\"awx\",@progbits\n.byte 0\n.section .note.GNU-stack,\"\",@progbits\n");
    for linker in t.lld_pair(Flavor::LdLld) {
        let output = t.link(&linker, &["entry.o", &rwx, "--fatal-warnings"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success() && !stderr.contains("warning:"), "{}: {stderr}", linker.display());
    }
}

#[test]
fn lld_shared_ignores_no_pie_but_rejects_pie() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], false) else { return };
    for linker in t.lld_pair(Flavor::LdLld) {
        for options in [
            &["-shared", "-no-pie"][..],
            &["-no-pie", "-shared"],
            &["-shared", "-pie", "-no-pie"],
            &["-pie", "-no-pie", "-shared"],
        ] {
            t.link_ok(&linker, &[&["entry.o"], options].concat());
            assert!(t.readelf("-hW").contains("DYN"), "{} {options:?}", linker.display());
        }
        for options in [["-shared", "-pie"], ["-pie", "-shared"]] {
            let output = t.link(&linker, &[&["entry.o"], &options[..]].concat());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{} {options:?}", linker.display());
            assert!(stderr.contains("-shared") && stderr.contains("-pie"), "{}: {stderr}", linker.display());
        }
    }
}
