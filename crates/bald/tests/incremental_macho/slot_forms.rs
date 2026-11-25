//! A patch addresses what a changed object loads the way a full link does:
//! a definition here directly, a weak thread variable through the cell dyld
//! coalesces.
#![cfg(unix)]
use bald_test_support_macho::image::{macho_sections, read_at_vmaddr, symbol_table};
use bald_test_support_macho::macho::{Md, Sdk, assert_success, can_execute_macho, have_tools, run};
use std::path::{Path, PathBuf};

const MAIN: &str = "int printf(const char *, ...);\nint b(void);\nint *weak_counter(void);\n\
                    int main(void) { printf(\"%d %d\\n\", b(), *weak_counter()); return 0; }\n";
const A: &str = "__attribute__((weak)) __thread int counter = 5;\nint shared = 7;\n\
                 int *weak_counter(void) { return &counter; }\n";

fn link(t: &Md, sdk: &Sdk, inputs: &[&Path], platform: &str, cache: bool) -> (PathBuf, String) {
    let dir = t.path(if cache { "inc" } else { "scratch" });
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("app");
    let result = bald_test_support_macho::macho::link_command()
        .args([
            "--incremental",
            "--no-fork",
            "--stats",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            platform,
            platform,
        ])
        .arg("-syslibroot")
        .arg(&sdk.path)
        .args(["-lSystem", "-o"])
        .arg(&out)
        .args(inputs)
        .env("BALD_CACHE", if cache { t.path("cache").into_os_string() } else { "0".into() })
        .output()
        .unwrap();
    assert_success(&result, "bald --incremental");
    (out, String::from_utf8_lossy(&result.stderr).into_owned())
}

/// What `name`'s code loads pointers from, and the addresses it uses
/// otherwise, through ADRP pairs or the literal and ADR forms a linker's
/// optimization hints rewrite them to.
fn page_operands(image: &[u8], name: &str) -> (Vec<u64>, Vec<u64>) {
    let mut symbols: Vec<(u64, String)> = (symbol_table(image).into_iter())
        .filter(|s| s.n_type & 0xe0 == 0 && s.n_type & 0x0e == 0x0e)
        .map(|s| (s.n_value, s.name))
        .collect();
    symbols.sort();
    let at = symbols.iter().position(|(_, n)| n == name).unwrap();
    let start = symbols[at].0;
    let end = symbols.get(at + 1).map_or(start + 256, |s| s.0).min(start + 256);
    let code = read_at_vmaddr(image, start, (end - start) as usize).unwrap();
    let (mut pages, mut loads, mut adds) = ([None; 32], Vec::new(), Vec::new());
    for (index, word) in code.as_chunks::<4>().0.iter().map(|w| u32::from_le_bytes(*w)).enumerate() {
        let pc = start + 4 * index as u64;
        let (rd, rn, imm12) = ((word & 31) as usize, ((word >> 5) & 31) as usize, u64::from((word >> 10) & 0xfff));
        let literal = pc.wrapping_add_signed(((u64::from(word >> 5) & 0x7_ffff) << 45) as i64 >> 43);
        if word & 0xff00_0000 == 0x5800_0000 {
            loads.push(literal);
        } else if word & 0xff00_0000 == 0x1800_0000 {
            adds.push(literal);
        } else if word & 0x9f00_0000 == 0x1000_0000 {
            let imm = (u64::from(word >> 5) & 0x7_ffff) << 2 | u64::from(word >> 29) & 3;
            adds.push(pc.wrapping_add_signed((imm << 43) as i64 >> 43));
        } else if word & 0x9f00_0000 == 0x9000_0000 {
            let imm = (u64::from(word >> 5) & 0x7_ffff) << 2 | u64::from(word >> 29) & 3;
            let offset = ((imm << 43) as i64 >> 43) << 12;
            pages[rd] = Some((pc & !0xfff).wrapping_add_signed(offset));
        } else if word & 0xffc0_0000 == 0xf940_0000 {
            loads.extend(pages[rn].map(|page| page + imm12 * 8));
            pages[rd] = None;
        } else if word & 0xffc0_0000 == 0x9100_0000 {
            adds.extend(pages[rn].map(|page| page + imm12));
            pages[rd] = None;
        }
    }
    (loads, adds)
}

#[test]
fn patched_loads_relax_local_definitions_and_keep_weak_thread_cells() {
    if !have_tools() {
        return;
    }
    let Some(sdk) = Sdk::probe() else {
        eprintln!("skipping: thread variables need the SDK's libSystem");
        return;
    };
    for platform in ["11.0", "14.0"] {
        let t = Md::new();
        let main = t.cc_with("main.c", MAIN, &["-O1"]);
        let a = t.cc_with("a.c", A, &["-O1"]);
        let b = t.cc_with("b.c", "int b(void) { return 1; }\n", &["-O1"]);
        let (_, stats) = link(&t, &sdk, &[&main, &a, &b], platform, true);
        assert!(!stats.contains("patch-link"), "{stats}");
        std::thread::sleep(std::time::Duration::from_millis(20));
        let b = t.cc_with(
            "b.c",
            "extern __thread int counter;\nextern int shared;\nint b(void) { return counter + shared; }\n",
            &["-O1"],
        );
        let (out, stats) = link(&t, &sdk, &[&main, &a, &b], platform, true);
        assert!(stats.contains("patch-link"), "{platform}: {stats}");
        let image = std::fs::read(&out).unwrap();
        let address = |name: &str| symbol_table(&image).into_iter().find(|s| s.name == name).unwrap().n_value;
        let sections = macho_sections(&image).1;
        let within =
            |name: &str, at: u64| sections.iter().any(|s| s.name == name && s.address <= at && at < s.address + s.size);
        let (loads, adds) = page_operands(&image, "_b");
        // `shared` is defined here and not weak: addressed directly, as a full link.
        assert!(adds.contains(&address("_shared")), "{platform}: {adds:x?}");
        assert!(!loads.iter().any(|&at| within("__got", at)), "{platform}: {loads:x?}");
        // The weak thread variable goes through its coalesced cell.
        assert!(loads.iter().any(|&at| within("__thread_ptrs", at)), "{platform}: {loads:x?}");
        assert!(!adds.contains(&address("_counter")), "{platform}: {adds:x?}");
        let (scratch, _) = link(&t, &sdk, &[&main, &a, &b], platform, false);
        if can_execute_macho() {
            for program in [&out, &scratch] {
                assert_eq!(String::from_utf8_lossy(&run(program).stdout), "12 5\n", "{platform}");
            }
        }
    }
}
