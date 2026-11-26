#![cfg(target_os = "linux")]
use crate::w4_support::W4;
use bald_test_support_wasm_objects::Linker;
use std::collections::BTreeMap;
use std::process::Command;

/// Each variable's `DW_OP_addr` in `out`'s `.debug_info`.
fn locations(out: &std::path::Path) -> BTreeMap<String, u64> {
    let dump = Command::new("llvm-dwarfdump").arg("--debug-info").arg(out).output().unwrap();
    let text = String::from_utf8_lossy(&dump.stdout).into_owned();
    let field = |record: &str, prefix: &str, end: char| {
        let rest = &record[record.find(prefix)? + prefix.len()..];
        Some(rest[..rest.find(end)?].to_owned())
    };
    text.split("DW_TAG_variable")
        .skip(1)
        .filter_map(|record| {
            let name = field(&record[record.find("DW_AT_name")?..], "(\"", '"')?;
            let address = field(record, "DW_OP_addr 0x", ')')?;
            let digits: String = address.chars().take_while(char::is_ascii_hexdigit).collect();
            Some((name, u64::from_str_radix(&digits, 16).unwrap()))
        })
        .collect()
}

/// Debug locations of referenced, unreferenced-but-grouped and collected
/// data, with and without GC and a partial link, through source edits that a
/// warm incremental bald link follows; collected data takes the tombstone.
#[test]
fn debug_locations_of_kept_and_collected_data_match_wasm_ld() {
    let Some(t) = W4::new(&["llvm-dwarfdump"]) else { return };
    let cache = t.path("cache");
    for wide in [false, true] {
        let target = if wide { "--target=wasm64-unknown-unknown" } else { "--target=wasm32-unknown-unknown" };
        let memory: &[&str] = if wide { &["-mwasm64"] } else { &[] };
        for value in [1, 7, 1] {
            let source = format!(
                "__attribute__((section(\"grp\"))) int used_data={value};\n\
                 __attribute__((section(\"grp\"))) int unref_data=42;\nint unused_data=7;\nint f(void){{return used_data;}}\n"
            );
            let object = t.compile("debug.c", &source, &[target, "-O1", "-g"]);
            for (no_gc, partial) in [(false, false), (false, true), (true, false), (true, true)] {
                let mut flags = vec!["--no-entry", "--export=f"];
                if no_gc {
                    flags.push("--no-gc-sections");
                }
                flags.extend(memory);
                let mut results = Vec::new();
                for linker in [Linker::Lld, Linker::Bald] {
                    let mut input = object.clone();
                    if partial {
                        let part = t.path("part");
                        let output = linker.command().arg("-r").args(memory).arg(&object).arg("-o").arg(&part).output();
                        assert!(output.unwrap().status.success());
                        input = part;
                    }
                    let out = t.path(if linker == Linker::Bald { "wasm-out" } else { "wasm-ref" });
                    let mut command = linker.command();
                    if linker == Linker::Bald {
                        command.env("BALD_CACHE", &cache).args(["--threads=1", "--stats", "--incremental"]);
                    }
                    let output = command.args(&flags).arg(&input).arg("-o").arg(&out).output().unwrap();
                    assert!(output.status.success(), "{linker:?}: {}", String::from_utf8_lossy(&output.stderr));
                    let found = locations(&out);
                    let names: Vec<&str> = found.keys().map(String::as_str).collect();
                    assert_eq!(names, ["unref_data", "unused_data", "used_data"], "{linker:?} {flags:?}");
                    assert_eq!(found["unref_data"], found["used_data"] + 4);
                    if no_gc {
                        assert!(found["unused_data"] < 0x20000);
                    } else {
                        assert_eq!(found["unused_data"], if wide { u64::MAX } else { u64::from(u32::MAX) });
                    }
                    let relative: BTreeMap<&String, i128> = found
                        .iter()
                        .map(|(name, &address)| {
                            let address = i128::from(address);
                            (name, if address < 0x20000 { address - i128::from(found["used_data"]) } else { address })
                        })
                        .collect();
                    results.push(format!("{relative:?}"));
                }
                assert_eq!(results[0], results[1], "{wide} {value} {no_gc} {partial}");
            }
        }
    }
}
