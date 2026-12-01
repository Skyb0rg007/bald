//! Map files named by a directory, archive extraction traces and
//! `--why-extract`, and `-y` symbol traces, compared with GNU ld 2.44 and
//! LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::Flavor;
use std::path::Path;

fn stdout_lines(output: &std::process::Output) -> Vec<String> {
    String::from_utf8_lossy(&output.stdout).lines().map(str::to_owned).collect()
}

#[test]
fn map_destination_precedence_matches_each_driver() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let input = std::fs::read(t.path("entry.o")).unwrap();
    for (index, pair) in t.pairs().into_iter().enumerate() {
        let lld = index == 1;
        t.set_env("BALD_PERSONALITY", if lld { "lld" } else { "gnu" });
        for linker in pair {
            let base = ["entry.o", "-o", "out"];
            let expected = t.run_ok(&linker, &[&base[..], &["--print-map"]].concat()).stdout;
            assert!(!expected.is_empty());
            for file in ["--Map=retained.map", "-Map=retained.map"] {
                for file_last in [false, true] {
                    let options = if file_last { ["--print-map", file] } else { [file, "--print-map"] };
                    let why = format!("{} {options:?}", linker.display());
                    let file_wins = !lld && file_last;
                    t.write("retained.map", "previous map");
                    let output = t.run_ok(&linker, &[&base[..], &options].concat());
                    assert_eq!(output.stdout, if file_wins { Vec::new() } else { expected.clone() }, "{why}");
                    let map = std::fs::read(t.path("retained.map")).unwrap();
                    assert_eq!(map, if file_wins { expected.clone() } else { b"previous map".to_vec() }, "{why}");
                    if !file_wins {
                        for ignored in ["missing/map", "entry.o"] {
                            let file = format!("--Map={ignored}");
                            let options =
                                if file_last { ["--print-map", file.as_str()] } else { [file.as_str(), "--print-map"] };
                            let output = t.run_ok(&linker, &[&base[..], &options].concat());
                            assert_eq!(output.stdout, expected, "{} {options:?}", linker.display());
                            assert_eq!(std::fs::read(t.path("entry.o")).unwrap(), input);
                            assert!(!t.path("missing").exists());
                        }
                    }
                }
            }
            for options in [["--Map=-", "--print-map"], ["--print-map", "--Map=-"]] {
                let output = t.run_ok(&linker, &[&base[..], &options].concat());
                assert_eq!(output.stdout, expected, "{} {options:?}", linker.display());
            }
        }
    }
}

/// A `-Map` directory receives `<output>.map`, also for an output a script
/// names. GNU ld 2.42 diagnoses a missing map directory but returns success;
/// bald's nonzero status does not follow that quirk.
#[test]
fn a_map_directory_holds_a_map_named_after_the_output() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    for directory in ["maps", "bin"] {
        std::fs::create_dir(t.path(directory)).unwrap();
    }
    let map = |name: &str, linker: &Path| {
        let path = t.path(&format!("maps/{name}.map"));
        assert!(std::fs::read_to_string(&path).unwrap().contains("_start"), "{}", linker.display());
        std::fs::remove_file(path).unwrap();
    };
    for directory in ["maps", "maps/"] {
        for linker in [gnu_ld(), t.bald("bald")] {
            t.run_ok(&linker, &["-o", "bin/result", "entry.o", &format!("-Map={directory}")]);
            map("result", &linker);
        }
    }
    t.write("map-script", "OUTPUT(bin/from_script)\nSECTIONS { . = 0x400000; .text : { *(.text) } }\n");
    for linker in [gnu_ld(), t.bald("bald")] {
        t.run_ok(&linker, &["entry.o", "-T", "map-script", "-Map=maps/"]);
        map("from_script", &linker);
    }
    for linker in t.lld_pair(Flavor::LdLld) {
        assert_eq!(t.link(&linker, &["entry.o", "-Map=maps/"]).status.code(), Some(1), "{}", linker.display());
    }
    let gnu = t.link(&gnu_ld(), &["entry.o", "-Map=missing/"]);
    assert!(String::from_utf8_lossy(&gnu.stderr).contains("cannot open map file"));
    assert!(!t.path("missing").exists());
    assert_eq!(t.link(&t.bald("bald"), &["entry.o", "-Map=missing/"]).status.code(), Some(1));
    assert!(!t.path("missing").exists());
}

#[test]
fn traces_and_why_extract_name_the_extracted_member_and_its_reason() {
    let Some(t) = AsmLinks::ready(&["clang", "ar"], true) else { return };
    let entry = t.obj(
        "archive_entry",
        ".text\n.globl special_entry\nspecial_entry: ret\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let unused = t.obj("unused", ".data\n.globl unused\nunused: .quad 5\n.section .note.GNU-stack,\"\",@progbits\n");
    t.tool("ar", &["rcs", "libentry.a", &entry]);
    t.tool("ar", &["rcs", "libunused.a", &unused]);
    let inputs = ["-e", "special_entry", "libentry.a", "libunused.a", "--trace"];
    for linker in t.lld_pair(Flavor::LdLld) {
        for (options, reason) in [(&[][..], "--entry"), (&["-u", "special_entry"], "<internal>")] {
            let output = t.run_ok(&linker, &[&["-o", "out", "--why-extract=why"], &inputs[..], options].concat());
            assert_eq!(stdout_lines(&output), ["libentry.a(archive_entry.o)"], "{}", linker.display());
            let why = std::fs::read_to_string(t.path("why")).unwrap();
            let expected = [
                "reference\textracted\tsymbol".to_owned(),
                format!("{reason}\tlibentry.a(archive_entry.o)\tspecial_entry"),
            ];
            assert_eq!(why.lines().collect::<Vec<_>>(), expected, "{}", linker.display());
        }
    }
    let gnu = stdout_lines(&t.run_ok(&gnu_ld(), &[&["-o", "out"], &inputs[..]].concat()));
    assert_eq!(stdout_lines(&t.run_ok(&t.bald("bald"), &[&["-o", "out"], &inputs[..]].concat())), gnu);
}

#[test]
fn y_traces_a_shared_library_definition() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let library = t.dso(
        &gnu_ld(),
        "lib",
        ".text\n.globl libfn\n.type libfn,@function\nlibfn: ret\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let user = t.obj("use", ".text\n.globl _start\n_start: call libfn\nret\n.section .note.GNU-stack,\"\",@progbits\n");
    for linker in [gnu_ld(), t.bald("bald")] {
        let output = t.run_ok(&linker, &["-o", "out", &user, &library, "-y", "libfn"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("use.o: reference to libfn"), "{}: {stderr}", linker.display());
        assert!(stderr.contains("lib.so: definition of libfn"), "{}: {stderr}", linker.display());
    }
}
