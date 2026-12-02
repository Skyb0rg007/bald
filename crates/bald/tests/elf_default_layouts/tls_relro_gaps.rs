#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::TestDir;
use std::process::Command;

#[test]
fn gnu_tls_relro_gaps_match_mapped_and_unmapped_reference_cases() {
    for tool in ["gcc", "readelf"] {
        if !Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success()) {
            eprintln!("skipping: needs {tool}");
            return;
        }
    }
    for gap in [0, 0x40, 0x1000, 0x2000] {
        for initialized_tls in [false, true] {
            let directory = TestDir::new();
            let driver = directory.path("driver");
            std::fs::create_dir(&driver).unwrap();
            bald_test_support_base::stage_bfd_linker(bald_bfd_executable(), driver.join("ld")).unwrap();
            let initial = if initialized_tls { " = 4" } else { "" };
            std::fs::write(
                directory.path("main.c"),
                format!(
                    "#include <stdio.h>\n__thread int counter{initial};\n\
                     int value = 3; int *const pointer = &value;\n\
                     int main(void) {{ counter += *pointer; printf(\"%d\\n\", counter); return 0; }}\n"
                ),
            )
            .unwrap();
            std::fs::write(
                directory.path("image.ld"),
                format!(
                    "SECTIONS {{\n\
                     . = SEGMENT_START(\"text-segment\", 0) + SIZEOF_HEADERS;\n\
                     .text : {{ *(.text .text.*) }} .rodata : {{ *(.rodata .rodata.*) }}\n\
                     . = DATA_SEGMENT_ALIGN(CONSTANT(MAXPAGESIZE), CONSTANT(COMMONPAGESIZE));\n\
                     .tdata : {{ *(.tdata .tdata.*) }} .tbss : {{ *(.tbss .tbss.*) }}\n\
                     . = . + {gap};\n\
                     .data.rel.ro : {{ *(.data.rel.ro .data.rel.ro.*) }}\n\
                     .dynamic : {{ *(.dynamic) }} .got : {{ *(.got) *(.igot) }}\n\
                     . = DATA_SEGMENT_RELRO_END(SIZEOF(.got.plt) >= 24 ? 24 : 0, .);\n\
                     .got.plt : {{ *(.got.plt) *(.igot.plt) }}\n\
                     .data : {{ *(.data .data.*) }} .bss : {{ *(.bss .bss.*) }}\n\
                     . = DATA_SEGMENT_END(.); }}\n"
                ),
            )
            .unwrap();
            let build = Command::new("gcc")
                .current_dir(directory.path(""))
                .env("BALD_CACHE", "0")
                .arg(format!("-B{}/", driver.display()))
                .args(["-O2", "-fPIC", "-pie", "main.c", "-Wl,-T,image.ld", "-o", "image"])
                .output()
                .unwrap();
            assert!(
                build.status.success(),
                "gap {gap:#x}, initialized TLS {initialized_tls}: {}",
                String::from_utf8_lossy(&build.stderr)
            );
            let run = Command::new(directory.path("image")).output().unwrap();
            // GNU ld 2.44 also leaves a hole when real initialized TLS
            // precedes a two-page gap. Keep that reference failure as a
            // negative control: unlike TLS BSS, those bytes must stay put.
            if initialized_tls && gap == 0x2000 {
                assert!(!run.status.success());
                assert!(String::from_utf8_lossy(&run.stderr).contains("cannot apply additional memory protection"));
                continue;
            }
            let expected = if initialized_tls { b"7\n".as_slice() } else { b"3\n".as_slice() };
            assert!(
                run.status.success(),
                "gap {gap:#x}, initialized TLS {initialized_tls}: {}",
                String::from_utf8_lossy(&run.stderr)
            );
            assert_eq!(run.stdout, expected);
            let headers = Command::new("readelf").arg("-lW").arg(directory.path("image")).output().unwrap();
            assert!(headers.status.success());
            let text = String::from_utf8_lossy(&headers.stdout);
            let regions: Vec<_> = text
                .lines()
                .filter_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    if fields.len() < 7 || !matches!(fields[0], "LOAD" | "GNU_RELRO") {
                        return None;
                    }
                    let address = u64::from_str_radix(fields[2].trim_start_matches("0x"), 16).unwrap();
                    let size = u64::from_str_radix(fields[5].trim_start_matches("0x"), 16).unwrap();
                    Some((fields[0], address, size))
                })
                .collect();
            let protected: Vec<_> = regions.iter().filter(|region| region.0 == "GNU_RELRO").collect();
            assert_eq!(protected.len(), 1, "{text}");
            let (_, start, size) = *protected[0];
            assert!(
                regions.iter().any(|&(kind, address, length)| {
                    kind == "LOAD" && address <= start && start + size <= address + length
                }),
                "RELRO must lie within a mapped LOAD: {text}"
            );
        }
    }
}
