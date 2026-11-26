#![cfg(target_os = "linux")]
//! A table's limits from its defining object, and `linking` metadata newer
//! than bald knows, compared with wasm-ld and run under Node; each bald
//! link also matches its fresh incremental twin.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use bald_test_support_wasm_objects::{execute, is_custom, name, parts, read_u, section, u, write};
use std::process::Command;

type Transform = fn(&[u8]) -> Vec<u8>;

const FLAGS: [&str; 2] = ["--no-entry", "--export=size"];

/// Link `inputs` with wasm-ld into `reference` and with bald into `out`,
/// requiring `export()` of each to return `expected` when Node runs.
fn check(t: &AsmLinks, args: &[&str], call: &str, expected: i64) {
    let [lld, bald] = t.lld_pair(Flavor::WasmLd);
    t.link_to_ok(&lld, "reference", args, false);
    t.incremental_pair(&bald, args, true);
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipping: node missing, so the modules are not run");
        return;
    }
    for image in ["reference", "out"] {
        assert_eq!(execute(&t.path(image), call, "{}"), expected, "{image} {args:?}");
    }
}

/// Every table symbol takes the minimum its defining object declares,
/// whichever object comes first.
#[test]
fn table_limits_come_from_the_definition() {
    let Some(t) = AsmLinks::ready(&["llvm-mc"], false) else { return };
    let mc = ["-triple=wasm32", "-mattr=+reference-types", "-filetype=obj"];
    t.write(
        "user.s",
        ".tabletype tB, externref\n.functype size () -> (i32)\n.globl size\nsize:\n\
         .functype size () -> (i32)\ntable.size tB\nend_function\n",
    );
    t.tool("llvm-mc", &[&mc[..], &["user.s", "-o", "user.o"]].concat());
    for minimum in [7, 11, 4] {
        t.write("definition.s", &format!(".tabletype tB, externref, {minimum}, 20\n.globl tB\ntB:\n"));
        t.tool("llvm-mc", &[&mc[..], &["definition.s", "-o", "definition.o"]].concat());
        for inputs in [["definition.o", "user.o"], ["user.o", "definition.o"]] {
            check(&t, &[&inputs[..], &FLAGS].concat(), "e.size()", minimum);
        }
    }
}

/// The `linking` section with each segment's flags given bit 3.
fn segment_flags(payload: &[u8]) -> Vec<u8> {
    let (version, mut at) = read_u(payload, 0);
    let mut out = u(version);
    while at < payload.len() {
        let kind = payload[at];
        let (size, start) = read_u(payload, at + 1);
        at = start + size as usize;
        let mut body = payload[start..at].to_vec();
        if kind == 5 {
            let (count, mut pos) = read_u(&body, 0);
            let mut rebuilt = u(count);
            for _ in 0..count {
                let (length, start) = read_u(&body, pos);
                let end = start + length as usize;
                let (alignment, next) = read_u(&body, end);
                let (flags, next) = read_u(&body, next);
                pos = next;
                rebuilt.extend([&u(length)[..], &body[start..end], &u(alignment), &u(flags | 8)].concat());
            }
            body = rebuilt;
        }
        out.extend(section(kind, &body));
    }
    out
}

/// A `linking` subsection of an unknown kind and a segment flag bit newer
/// than the format bald knows are ignored, as wasm-ld ignores them.
#[test]
fn future_linking_metadata_is_ignored() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    t.write("input.c", "int p=51509; int read(void){return p;}\n");
    t.tool("clang", &["--target=wasm32", "-c", "input.c", "-o", "input.o"]);
    let original = parts(&t.path("input.o"));
    let transforms: [Transform; 3] = [
        |payload| [payload, &section(9, b"\x01\x02\x03")[..]].concat(),
        segment_flags,
        |payload| [segment_flags(payload), section(9, b"\xff")].concat(),
    ];
    for transform in transforms {
        let mut found = false;
        let edited: Vec<(u8, Vec<u8>)> = original
            .iter()
            .map(|(kind, payload)| {
                if !is_custom(*kind, payload, "linking") {
                    return (*kind, payload.clone());
                }
                found = true;
                let prefix = name("linking");
                (0, [&prefix[..], &transform(&payload[prefix.len()..])].concat())
            })
            .collect();
        assert!(found, "no linking section");
        write(&t.path("input.o"), &edited);
        check(&t, &["input.o", "--no-entry", "--export=read"], "e.read()", 51509);
    }
}
