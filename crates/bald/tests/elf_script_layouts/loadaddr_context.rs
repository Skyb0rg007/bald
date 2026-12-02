#![cfg(target_os = "linux")]
use bald_elf64_view::Elf64View;
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

fn symbols(image: &Path) -> BTreeMap<String, u64> {
    let output = output_ok(Command::new("nm").arg(image), "nm");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() == 3).then(|| (fields[2].to_string(), u64::from_str_radix(fields[0], 16).unwrap()))
        })
        .collect()
}

/// AT expressions stay lazy for GNU LOADADDR. A standalone ALIGN retains
/// its section base; adding two relative operands produces a plain number.
/// Data directives evaluate in absolute scope. LLD reads the stored LMA.
#[test]
fn loadaddr_uses_the_query_scope_and_reuses_only_matching_results() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs x86-64 Linux assembler");
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", ".section .text.a,\"ax\"\n.byte 0xc3\n.section .data.y,\"aw\"\n.byte 7\n", &[]);
    let gnu = std::env::var_os("BALD_REFERENCE_GNU_LD").unwrap_or_else(|| "ld.bfd".into());
    let have_gnu = Command::new(&gnu).arg("--version").output().is_ok_and(|out| out.status.success());
    let lld = reference_lld_path(Flavor::LdLld);
    let cases = [
        ("0", [0, 0, 0], 0, 0),
        ("0x80000", [0x80000, 0x80000, 0x80000], 0x80000, 0x80000),
        (".", [0x10001, 0x1404, 0x1408], 0x1404, 0x10000),
        ("ALIGN(0x100)", [0x10100, 0x1500, 0x1500], 0x1500, 0x10000),
        ("(. + ALIGN(0x100))", [0x20101, 0xfc, 0x100], 0x2904, 0x20000),
    ];
    for (at, gnu_values, gnu_data, lld_value) in cases {
        std::fs::write(
            t.path("t.ld"),
            format!(
                "SECTIONS {{ . = 0x10000; .text : AT({at}) {{ *(.text.a) }}\n\
                 outside = LOADADDR(.text); .data 0x1404 : {{ inside = LOADADDR(.text);\n\
                 LONG(LOADADDR(.text)) after = LOADADDR(.text); *(.data.y) }} }}\n"
            ),
        )
        .unwrap();
        for (personality, reference, expected, data) in [
            ("gnu", have_gnu.then(|| Path::new(&gnu)), gnu_values, gnu_data),
            ("lld", Some(lld.as_path()), [lld_value; 3], lld_value),
        ] {
            let check = |linker: &Path, cache: &str, bald: bool| {
                let mut command = Command::new(linker);
                command.current_dir(t.dir.path()).env("BALD_CACHE", cache);
                if bald {
                    command.args(["-flavor", bald_test_support_drivers::elf_flavor(personality), "--no-fork"]);
                }
                command.args(["-T", "t.ld", "-e", "0", "-o", "out"]).args(&t.objects);
                output_ok(&mut command, &format!("{personality} AT({at})"));
                let values = symbols(&t.path("out"));
                for (name, want) in ["outside", "inside", "after"].into_iter().zip(expected) {
                    assert_eq!(values.get(name), Some(&want), "{personality} AT({at}) {name}");
                }
                let bytes = std::fs::read(t.path("out")).unwrap();
                let view = Elf64View::parse(&bytes).unwrap();
                let section = view.sections().find(|&section| view.section_name_eq(section, b".data")).unwrap();
                let contents = &bytes[section.file_range(bytes.len()).unwrap()];
                assert_eq!(u32::from_le_bytes(contents[..4].try_into().unwrap()), data as u32);
                bytes
            };
            if let Some(reference) = reference {
                check(reference, "0", false);
            }
            let uncached = check(&bald_bfd_executable(), "0", true);
            let cache = t.path(&format!("cache-{personality}"));
            for _ in 0..3 {
                assert_eq!(check(&bald_bfd_executable(), cache.to_str().unwrap(), true), uncached);
            }
        }
    }
}

/// A section address can query an earlier AT(ALIGN), without being reset to
/// the earlier section's actual LMA and falsely diagnosed as overlapping it.
#[test]
fn a_lazy_loadaddr_can_place_a_later_output_section() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs x86-64 Linux assembler");
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", ".section .text.a,\"ax\"\n.byte 0xc3\n.section .data.y,\"aw\"\n.byte 7\n", &[]);
    std::fs::write(
        t.path("t.ld"),
        "SECTIONS { . = 0x10000; .text : AT(ALIGN(2)) { *(.text.a) }\n\
         .data LOADADDR(.text) : { placed = .; *(.data.y) } }\n",
    )
    .unwrap();
    output_ok(
        Command::new(bald_bfd_executable())
            .current_dir(t.dir.path())
            .env("BALD_CACHE", "0")
            .args(["-flavor", "ld.bfd", "--no-fork", "-T", "t.ld", "-e", "0", "-o", "out"])
            .args(&t.objects),
        "GNU lazy LOADADDR section placement",
    );
    assert_eq!(symbols(&t.path("out")).get("placed"), Some(&0x10002));
}

#[test]
fn a_future_output_does_not_turn_the_leading_location_counter_into_its_old_end() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs x86-64 Linux assembler");
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", ".text\n.byte 0xc3\n", &[]);
    std::fs::write(
        t.path("t.ld"),
        "SECTIONS { . = 0x10000; . += 1;\n\
        .text ABSOLUTE(.) : { text_start = .; *(.text) }\n\
        .rodata ALIGN(16) : { ro_start = .; . += 9; } }\n",
    )
    .unwrap();
    output_ok(
        Command::new(bald_bfd_executable())
            .current_dir(t.dir.path())
            .env("BALD_CACHE", "0")
            .args(["-flavor", "ld.lld", "--no-fork", "-T", "t.ld", "-e", "0", "-o", "out"])
            .args(&t.objects),
        "future output placement",
    );
    let values = symbols(&t.path("out"));
    assert_eq!(values.get("text_start"), Some(&0x10001));
    assert_eq!(values.get("ro_start"), Some(&0x10010));
}
