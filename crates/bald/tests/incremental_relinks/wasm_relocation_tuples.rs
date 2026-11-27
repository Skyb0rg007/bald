use bald_test_support_incremental::{compile_asm, fixture, fresh_equal, link};

#[test]
fn paired_wasm64_addend_edits_are_not_transplanted() {
    let temp = fixture();
    let dir = temp.path();
    let args =
        ["--wasm", "-mwasm64", "--no-entry", "--threads=1", "--stats", "--incremental", "--export=run", "edit.o"];
    // These distinct pairs collided in the old multiply-xor fingerprint.
    for (a, b) in [(1i64, 2i64), (81985529216486895, -8579784930418972955), (1, 2)] {
        compile_asm(
            dir,
            "wasm64",
            "edit",
            &format!(
                ".text\n.globl run\n.functype run () -> (i64)\nrun:\n.functype run () -> (i64)\ni64.const datum{a:+}\ni64.const datum{b:+}\ni64.add\nend_function\n.section .data.datum,\"\",@\n.globl datum\ndatum:\n.int64 42\n.size datum,8\n"
            ),
        );
        link(dir, &args, false);
        fresh_equal(dir, &args);
        assert!(link(dir, &args, false).contains("null-link:"));
    }
}

/// Successive edits swap symbol indices, addends, positions and multiplicity
/// independently; each warm relink matches a fresh one and then null-links.
#[test]
fn successive_wasm_tuple_and_offset_edits_match_fresh_links() {
    for width in [32, 64] {
        let temp = fixture();
        let dir = temp.path();
        let mut args =
            vec!["--wasm", "--no-entry", "--threads=1", "--stats", "--incremental", "--export=run", "edit.o"];
        let mut pairs = vec![(1i64, 2i64), (2, 1), (3, 0), (1, 2)];
        if width == 64 {
            args.push("-mwasm64");
            pairs.extend([(81985529216486895, -8579784930418972955), (1, 2)]);
        }
        let mut logs = Vec::new();
        for (index, (a, b)) in pairs.into_iter().enumerate() {
            for nops in ["", "nop\nnop\n"] {
                let (first, second) = if index % 2 == 1 { ("datum", "other") } else { ("other", "datum") };
                let i = format!("i{width}");
                let mut source = format!(
                    ".text\n.globl run\n.functype run () -> ({i})\nrun:\n.functype run () -> ({i})\n{i}.const {first}{a:+}\n{nops}{i}.const {second}{b:+}\n{i}.add\n"
                );
                if index == 2 {
                    source += &format!("{i}.const {second}{b:+}\n{i}.add\n");
                }
                source += "end_function\n.section .data.datum,\"\",@\n.globl datum\ndatum:\n.int64 42\n.size datum,8\n.globl other\nother:\n.int64 43\n.size other,8\n";
                compile_asm(dir, &format!("wasm{width}"), "edit", &source);
                logs.push(link(dir, &args, false));
                fresh_equal(dir, &args);
                assert!(link(dir, &args, false).contains("null-link:"), "wasm{width} edit {index}");
            }
        }
        assert!(logs.iter().any(|log| log.contains("patch-link:")), "wasm{width}: {}", logs.join("\n"));
    }
}
