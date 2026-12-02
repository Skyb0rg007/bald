#![cfg(target_os = "linux")]
//! The `--verbose` default script, `--help` feature probes, driver-name
//! and LDEMULATION targets, compared with GNU ld 2.44, MinGW ld and LLD.

use crate::library_search_state::{compare, reference, start};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::reference_mingw_ld;

const PT_LOAD: u32 = 1;
const BLOB: [&str; 4] = ["-r", "-b", "binary", "blob.bin"];

fn stdout(t: &AsmLinks, args: &[&str]) -> String {
    String::from_utf8_lossy(&t.run_ok(&t.bald("ld.bfd"), args).stdout).into_owned()
}

/// `--verbose` prints the default script between `=` rules; linked back
/// with `-T`, it gives an executable, PIE, shared or i386 output of the
/// same type, class, `.text` size and `.data`. `--print-output-format`
/// follows `-m` and `--oformat` in either order.
#[test]
fn verbose_script_links_executables_pies_and_shared_objects() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let main = start(&t, false);
    let i386 = t.obj_for(
        "i386",
        "i386-linux-gnu",
        &[],
        ".text\n.globl _start\n_start: mov $1,%eax\nmov $42,%ebx\nint $0x80\n",
    );
    let cases: [&[&str]; 4] = [&[], &["-pie"], &["-shared"], &["-m", "elf_i386"]];
    for options in cases {
        let text = stdout(&t, &[options, &["--verbose"]].concat());
        let blocks: Vec<&str> = text.split("==================================================").collect();
        assert!(blocks.len() >= 3, "{options:?}:\n{text}");
        let script = format!("{}\n", blocks[1].trim());
        for keyword in ["OUTPUT_FORMAT", "SECTIONS", "SEARCH_DIR"] {
            assert!(script.contains(keyword), "{options:?} {keyword}:\n{script}");
        }
        t.write("default.ld", &script);
        let object = if options.first() == Some(&"-m") { &i386 } else { &main };
        let mut flags = [&[object.as_str()][..], options].concat();
        if options == ["-pie"] {
            flags.extend(["-dynamic-linker", "/lib64/ld-linux-x86-64.so.2"]);
        }
        compare(&t, "bald", &flags, true);
        let natural = Image::read(&t.path("out"));
        let natural_header = std::fs::read(t.path("out")).unwrap()[..18].to_vec();
        compare(&t, "bald", &[&flags[..], &["-T", "default.ld"]].concat(), true);
        let scripted = Image::read(&t.path("out"));
        let scripted_header = std::fs::read(t.path("out")).unwrap()[..18].to_vec();
        assert_eq!((scripted_header[4], &scripted_header[16..]), (natural_header[4], &natural_header[16..]));
        assert_eq!(scripted.expect(".text").size, natural.expect(".text").size, "{options:?}");
        if scripted.has(".data") {
            assert_eq!(scripted.contents(scripted.expect(".data")), natural.contents(natural.expect(".data")));
        }
        if options == ["-shared"] {
            let lowest = scripted.segments.iter().filter(|segment| segment.kind == PT_LOAD).map(|s| s.vaddr).min();
            assert_eq!(lowest, Some(0));
        } else if object == &main {
            assert_eq!(t.exit_code("out"), Some(42), "{options:?}");
        }
    }
    let probes: [&[&str]; 3] = [
        &["--print-output-format", "-m", "elf_i386"],
        &["-m", "elf_i386", "--print-output-format"],
        &["--oformat=elf32-i386", "--print-output-format"],
    ];
    for options in probes {
        assert_eq!(stdout(&t, options).trim(), "elf32-i386", "{options:?}");
    }
}

/// The options configure scripts probe for in `--help` are listed and
/// accepted, by bald under each personality and by its reference.
#[test]
fn help_feature_probes_match_accepted_options() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let listed = [
        "--build-id",
        "--sysroot",
        "--as-needed",
        "--eh-frame-hdr",
        "--hash-style",
        "--no-whole-archive",
        "plugin",
        "--compress-debug-sections",
        "--push-state",
        "--enable-new-dtags",
        "--dependency-file",
    ];
    let main = start(&t, false);
    let flags = [
        main.as_str(),
        "--build-id",
        "--sysroot=",
        "--as-needed",
        "--eh-frame-hdr",
        "--hash-style=gnu",
        "--no-whole-archive",
        "--compress-debug-sections=zlib",
        "--push-state",
        "--pop-state",
        "--enable-new-dtags",
    ];
    for mode in ["bald", "ld.lld"] {
        let help_flag = if mode == "bald" { "--help-all" } else { "--help" };
        let help = String::from_utf8_lossy(&t.run_ok(&t.bald(mode), &[help_flag]).stdout).into_owned();
        for option in listed {
            assert!(help.contains(option), "{mode} --help lacks {option}");
        }
        reference(&t, mode, &flags, true);
        compare(&t, mode, &flags, true);
        assert_eq!(t.exit_code("out"), Some(42), "{mode}");
    }
}

/// A target-prefixed driver name picks its default emulation. LDEMULATION
/// does too, and retained-link reuse keys on it even when only the output
/// OSABI changes; an explicit `-m` overrides a bogus one.
#[test]
fn driver_names_and_ldemulation_pick_the_elf_target() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    std::fs::write(t.path("blob.bin"), b"firmware\0\xff").unwrap();
    let lld = reference_lld_path(Flavor::LdLld);
    for (program, emulation, machine, class) in [
        ("aarch64-linux-gnu-ld", "aarch64linux", 183, 2),
        ("riscv64-linux-gnu-ld.lld", "elf64lriscv", 243, 2),
        ("i686-linux-gnu-ld", "elf_i386", 3, 1),
    ] {
        t.link_to_ok(&lld, "reference", &[&["-m", emulation][..], &BLOB].concat(), false);
        t.incremental_pair(&t.bald(program), &BLOB, true);
        let data = std::fs::read(t.path("out")).unwrap();
        assert_eq!((u16::from_le_bytes([data[18], data[19]]), data[4]), (machine, class), "{program}");
    }
    for (emulation, osabi) in [("elf_x86_64", 0), ("elf_x86_64_fbsd", 9), ("elf_x86_64", 0), ("elf_i386", 0)] {
        t.set_env("LDEMULATION", emulation);
        let lld_image = t.link_to_ok(&lld, "reference", &[&["-m", emulation][..], &BLOB].concat(), false);
        if !emulation.ends_with("_fbsd") {
            t.link_to_ok(&gnu_ld(), "gnu-reference", &BLOB, false);
        }
        t.incremental_pair(&t.bald("ld.bfd"), &BLOB, true);
        let data = std::fs::read(t.path("out")).unwrap();
        assert_eq!((data[7], data[4]), (osabi, lld_image[4]), "{emulation}");
    }
    let object = t.obj("shared", ".data\n.globl value\nvalue: .long 42\n");
    for (emulation, osabi) in [("elf_x86_64", 0), ("elf_x86_64_fbsd", 9), ("elf_x86_64", 0)] {
        t.set_env("LDEMULATION", emulation);
        t.link_to_ok(&lld, "reference", &["-m", emulation, "-shared", object.as_str()], false);
        t.incremental_pair(&t.bald("ld.bfd"), &[object.as_str(), "-shared"], true);
        assert_eq!(std::fs::read(t.path("out")).unwrap()[7], osabi, "{emulation}");
    }
    t.set_env("LDEMULATION", "bogus");
    t.incremental_pair(&t.bald("ld.bfd"), &[&["-m", "elf_x86_64"][..], &BLOB].concat(), true);
    assert_eq!(std::fs::read(t.path("out")).unwrap()[4], 2);
}

/// PE `-r` output stays unsupported, but the configured machine and the
/// informational target still follow the driver name.
#[test]
fn driver_names_pick_the_pe_output_format() {
    let Some(t) = AsmLinks::ready(&[], false) else { return };
    let Some(mingw) = reference_mingw_ld() else {
        eprintln!("skipping: MinGW GNU ld is not available");
        return;
    };
    for (program, emulation) in [("i686-w64-mingw32-ld", "i386pe"), ("x86_64-w64-mingw32-ld", "i386pep")] {
        let probes: [&[&str]; 2] = [&["--print-output-format"], &["-r", "--print-output-format"]];
        for args in probes {
            let expected = t.run_ok(&mingw, &[&["-m", emulation][..], args].concat()).stdout;
            assert_eq!(t.run_ok(&t.bald(program), args).stdout, expected, "{program} {args:?}");
        }
    }
}
