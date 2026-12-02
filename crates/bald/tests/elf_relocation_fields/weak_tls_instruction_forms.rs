#![cfg(target_os = "linux")]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, clang_object, read_at_va, readelf_stdout, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

fn relocation_offset(object: &Path, kind: &str) -> u64 {
    // Older GNU readelf versions do not name LLVM 22's PCADD relocations.
    let records = output_ok(Command::new("llvm-readelf").arg("-rW").arg(object), "input relocations");
    let records = String::from_utf8(records.stdout).unwrap();
    let row = records
        .lines()
        .find(|line| line.split_whitespace().nth(2) == Some(kind))
        .unwrap_or_else(|| panic!("missing {kind}: {records}"));
    u64::from_str_radix(row.split_whitespace().next().unwrap(), 16).unwrap()
}

fn relocation_offset_by_type(object: &Path, kinds: &[u32]) -> (u64, u32) {
    // r_info is ABI-defined even when the external reader has an older
    // relocation-name table. ELF32 reserves its low byte for the type.
    let elf32 = std::fs::read(object).unwrap()[4] == 1;
    let records = output_ok(Command::new("llvm-readelf").arg("-rW").arg(object), "numeric input relocations");
    let records = String::from_utf8(records.stdout).unwrap();
    records
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let offset = u64::from_str_radix(fields.next()?, 16).ok()?;
            let info = u64::from_str_radix(fields.next()?, 16).ok()?;
            let kind = if elf32 { (info & 255) as u32 } else { info as u32 };
            kinds.contains(&kind).then_some((offset, kind))
        })
        .unwrap_or_else(|| panic!("missing relocation types {kinds:?}: {records}"))
}

fn instruction(image: &Path, address: u64, big: bool) -> u32 {
    let bytes = read_at_va(image, address, 4).try_into().unwrap();
    if big { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }
}

fn addressed_slot(image: &Path, target: &str, offsets: (u64, u64), pcadd: bool) -> u64 {
    let (high, low) = offsets;
    let get = sym_addr(image, "get");
    match target {
        "powerpc" => {
            let bytes = read_at_va(image, get + high, 2).try_into().unwrap();
            sym_addr(image, "_GLOBAL_OFFSET_TABLE_").wrapping_add_signed(i16::from_be_bytes(bytes) as i64)
        }
        "sparc64" => {
            let hi = instruction(image, get + high, true);
            let lo = instruction(image, get + low, true);
            sym_addr(image, "_GLOBAL_OFFSET_TABLE_") + u64::from(((hi & 0x3f_ffff) << 10) | (lo & 0x3ff))
        }
        _ => {
            let hi = instruction(image, get + high, false);
            let lo = instruction(image, get + low, false);
            let base = if pcadd { get + high } else { (get + high) & !0xfff };
            base.wrapping_add_signed(((hi << 7) as i32 >> 12) as i64 * 4096)
                .wrapping_add_signed(((lo << 10) as i32 >> 20) as i64)
        }
    }
}

fn loader_slot(records: &str, pair: bool) -> u64 {
    let slot_row = records
        .lines()
        .find(|line| {
            line.split_whitespace().nth(4) == Some("hook") && line.contains(if pair { "DTPMOD" } else { "TPREL" })
        })
        .or_else(|| {
            records.lines().find(|line| line.split_whitespace().nth(4) == Some("hook") && line.contains("TPOFF"))
        })
        .unwrap_or_else(|| panic!("missing loader-bound TLS slot: {records}"));
    u64::from_str_radix(slot_row.split_whitespace().next().unwrap(), 16).unwrap()
}

fn check(target: &str) {
    if !available("clang") {
        eprintln!("skipping: clang required for cross-target TLS instructions");
        return;
    }
    let t = TestDir::new();
    let triple = format!("--target={target}-linux-gnu");
    // Supply a runtime and a resolver, but leave hook for a runtime provider.
    let helper = clang_object(
        &t.path("helper.c"),
        "int unrelated = 17; void *__tls_get_addr(void *p) { return p; }",
        &[&triple, "-fPIC"],
    );
    let library = t.path("helper.so");
    output_ok(
        Command::new(reference_lld_path(Flavor::LdLld)).arg("-shared").arg(&helper).arg("-o").arg(&library),
        "link unrelated runtime provider",
    );
    for personality in ["gnu", "lld"] {
        for gd in [false, true] {
            let model = if gd { "global-dynamic" } else { "initial-exec" };
            let object = clang_object(
                &t.path("get.c"),
                "extern __thread int hook __attribute__((weak)); int *get(void) { return &hook; }",
                &[&triple, "-O1", "-fPIC", "-fno-asynchronous-unwind-tables", &format!("-ftls-model={model}")],
            );
            let (high_kind, low_kind) = match target {
                "powerpc" => {
                    let kind = if gd { "R_PPC_GOT_TLSGD16" } else { "R_PPC_GOT_TPREL16" };
                    (kind, kind)
                }
                "sparc64" if gd => ("R_SPARC_TLS_GD_HI22", "R_SPARC_TLS_GD_LO10"),
                "sparc64" => ("R_SPARC_TLS_IE_HI22", "R_SPARC_TLS_IE_LO10"),
                "loongarch32" if gd => ("R_LARCH_TLS_GD_PCADD_HI20", "R_LARCH_TLS_GD_PCADD_LO12"),
                "loongarch32" => ("R_LARCH_TLS_IE_PCADD_HI20", "R_LARCH_TLS_IE_PCADD_LO12"),
                "loongarch64" if gd => ("R_LARCH_TLS_GD_PC_HI20", "R_LARCH_GOT_PC_LO12"),
                "loongarch64" => ("R_LARCH_TLS_IE_PC_HI20", "R_LARCH_TLS_IE_PC_LO12"),
                _ => unreachable!(),
            };
            let mut pcadd = false;
            let (high, low) = if target == "loongarch32" {
                // LLVM18 emits PCALA (87/88 for IE, 97/76 for GD); newer
                // compilers may emit PCADD (132/133 and 136/137). Check the
                // numeric ABI pair, then decode the matching PC-base semantics.
                let (high, kind) = relocation_offset_by_type(&object, if gd { &[136, 97] } else { &[132, 87] });
                pcadd = matches!(kind, 132 | 136);
                let low_kind = if pcadd {
                    if gd { 137 } else { 133 }
                } else if gd {
                    76
                } else {
                    88
                };
                let (low, _) = relocation_offset_by_type(&object, &[low_kind]);
                (high, low)
            } else {
                (relocation_offset(&object, high_kind), relocation_offset(&object, low_kind))
            };
            for mode in ["-pie", "-no-pie", "-shared"] {
                for threads in ["--threads=1", "--threads=4"] {
                    let image = t.path("image");
                    output_ok(
                        Command::new(bald_bfd_executable())
                            .env("BALD_CACHE", "0")
                            .args(["-flavor", bald_test_support_drivers::elf_flavor(personality)])
                            .args([
                                "--no-fork",
                                "--no-relax",
                                "-e",
                                "get",
                                mode,
                                threads,
                                "--unresolved-symbols=report-all",
                                "--dynamic-linker=/runtime/loader",
                            ])
                            .arg(&object)
                            .arg(&library)
                            .arg("-o")
                            .arg(&image),
                        &format!("cold {target}/{model}/{mode}/{threads}"),
                    );
                    let records = readelf_stdout(&["-rW"], &image);
                    let pair = gd && (target != "sparc64" || mode == "-shared");
                    let slot = loader_slot(&records, pair);
                    let get = sym_addr(&image, "get");
                    if target == "sparc64" && gd && mode != "-shared" {
                        let call = relocation_offset(&object, "R_SPARC_TLS_GD_CALL");
                        assert_eq!(
                            instruction(&image, get + call + 4, true),
                            0x9001_c008,
                            "GD -> IE must replace the resolver call and add TP"
                        );
                    }
                    let actual = addressed_slot(&image, target, (high, low), pcadd);
                    assert_eq!(
                        actual, slot,
                        "{target}/{model}/{mode}/{threads}: instructions must reach hook's loader-filled slot"
                    );
                }
            }
            // Local IE/GD accesses must still reach their zero-valued GOT slots;
            // SPARC relaxes a local GD sequence to LE instead.
            for policy in ["-z", "--no-dynamic-linker"] {
                let image = t.path("local");
                let mut command = Command::new(bald_bfd_executable());
                command
                    .env("BALD_CACHE", "0")
                    .args(["-flavor", bald_test_support_drivers::elf_flavor(personality)])
                    .args(["--no-fork", "-pie", "--no-relax", "-e", "get"]);
                if policy == "-z" {
                    command.args(["-z", "nodynamic-undefined-weak"]);
                } else {
                    command.arg("--no-dynamic-linker");
                }
                // No DSOs for the static control; its resolver is a regular definition.
                command.arg(&object).arg(if policy == "-z" { &library } else { &helper });
                let linked = output_ok(command.arg("-o").arg(&image), "weak TLS binding policy");
                let records = readelf_stdout(&["-rW"], &image);
                if personality == "gnu" && policy == "-z" && target != "powerpc" {
                    // GNU implements this switch only for x86 and PowerPC.
                    assert!(String::from_utf8_lossy(&linked.stderr).contains("-z nodynamic-undefined-weak ignored"));
                    let slot = loader_slot(&records, gd && target != "sparc64");
                    assert_eq!(addressed_slot(&image, target, (high, low), pcadd), slot, "{records}");
                    if gd && target == "sparc64" {
                        let call = relocation_offset(&object, "R_SPARC_TLS_GD_CALL");
                        assert_eq!(instruction(&image, sym_addr(&image, "get") + call + 4, true), 0x9001_c008);
                    }
                    continue;
                }
                assert!(!records.lines().any(|line| line.split_whitespace().nth(4) == Some("hook")), "{records}");
                let get = sym_addr(&image, "get");
                if target == "sparc64" && (gd || personality == "gnu") {
                    // GNU IE -> LE and both GD -> LE forms materialize TP + 0.
                    let hi = instruction(&image, get + high, true);
                    let lo = instruction(&image, get + low, true);
                    assert_eq!(hi & 0xc1c0_0000, 0x0100_0000, "expected SETHI");
                    assert_eq!(lo & 0xc1f8_2000, 0x8018_2000, "expected XOR immediate");
                    let offset = ((hi & 0x3f_ffff) << 10) ^ (((lo << 19) as i32 >> 19) as u32);
                    assert_eq!(offset, 0);
                    if gd {
                        let call = relocation_offset(&object, "R_SPARC_TLS_GD_CALL");
                        assert_eq!(instruction(&image, get + call, true), 0x0100_0000);
                    } else {
                        assert_eq!(instruction(&image, get + low + 4, true) & 0xc1ff_e000, 0x8010_0000, "expected MOV");
                    }
                } else if target == "powerpc" && personality == "lld" {
                    // LLD relaxes local IE/GD to TP + 0 even with --no-relax.
                    // The input relocation points at the immediate, two bytes
                    // into the ADDIS that replaces the GOT load or address.
                    assert_eq!(instruction(&image, get + high - 2, true), 0x3c62_0000);
                    let low = relocation_offset(&object, if gd { "R_PPC_TLSGD" } else { "R_PPC_TLS" });
                    assert_eq!(instruction(&image, get + low, true), 0x3863_0000);
                    assert!(!records.contains("__tls_get_addr"), "{records}");
                } else if target.starts_with("loongarch")
                    && !gd
                    && instruction(&image, get + high, false) == 0x0340_0000
                {
                    // A relaxed IE sequence materializes exactly TP + 0.
                    // PCADD inputs can retain a GOT load even under LLD.
                    assert_eq!(instruction(&image, get + high, false), 0x0340_0000);
                    assert_eq!(instruction(&image, get + low, false), 0x0380_0004);
                    assert_eq!(
                        instruction(&image, get + low + 4, false),
                        if target == "loongarch32" { 0x0010_0884 } else { 0x0010_8884 }
                    );
                } else {
                    let slot = addressed_slot(&image, target, (high, low), pcadd);
                    let (_, start, size) = bald_test_support_elf::elf_script::section_table(&image)
                        .into_iter()
                        .find(|(name, _, _)| name == ".got")
                        .unwrap();
                    let width = if matches!(target, "powerpc" | "loongarch32") { 4 } else { 8 };
                    assert!(slot >= start && slot + width as u64 <= start + size);
                    let bytes = read_at_va(&image, slot, width);
                    if gd {
                        let module = if target == "powerpc" {
                            u32::from_be_bytes(bytes.try_into().unwrap()) as u64
                        } else if width == 4 {
                            u32::from_le_bytes(bytes.try_into().unwrap()) as u64
                        } else {
                            u64::from_le_bytes(bytes.try_into().unwrap())
                        };
                        // LLD uses the executable's static module ID for a
                        // locally bound GD pair, including explicit -z policy.
                        assert_eq!(module, u64::from(personality == "lld" || policy != "-z"));
                        if target.starts_with("loongarch") {
                            assert_eq!(read_at_va(&image, slot + width as u64, width), vec![0; width]);
                        }
                        if module == 0 {
                            assert!(
                                records.lines().any(|line| line.contains("DTPMOD")
                                    && line
                                        .split_whitespace()
                                        .next()
                                        .and_then(|offset| u64::from_str_radix(offset, 16).ok())
                                        == Some(slot)),
                                "{records}"
                            );
                        }
                    } else {
                        assert_eq!(bytes, vec![0; width]);
                    }
                }
            }
        }
    }
}

#[test]
fn powerpc_runtime_weak_tls_instructions_reach_their_got_slots() {
    check("powerpc");
}

#[test]
fn sparc64_runtime_weak_tls_instructions_follow_the_scanned_form() {
    check("sparc64");
}

#[test]
fn loongarch32_runtime_weak_tls_pairs_reach_their_got_slots() {
    check("loongarch32");
}

#[test]
fn loongarch64_runtime_weak_tls_pcala_pairs_reach_their_got_slots() {
    check("loongarch64");
}
