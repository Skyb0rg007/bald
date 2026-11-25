#![cfg(target_os = "linux")]
use crate::support::{Linker, Work};

impl Work {
    /// Defined function names in address order.
    fn function_order(&self, file: &str) -> Vec<String> {
        let out = self.ok("llvm-nm", &["-n", "--defined-only", file]);
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() == 3 && fields[1] == "T").then(|| fields[2].to_owned())
            })
            .collect()
    }
}

/// Five functions, each in its own section, with the call-graph profile clang
/// writes for a PGO build (`clang -O2 -ffunction-sections
/// -fprofile-instr-use=… -S` ends its output with these `.cg_profile` lines).
fn profiled_functions(profile: bool) -> String {
    let mut text = String::new();
    for name in ["_start", "f1", "f2", "f3", "f4"] {
        text.push_str(&format!(
            ".section .text.{name},\"ax\",@progbits\n.globl {name}\n.type {name},@function\n{name}:\n  nop\n  ret\n"
        ));
    }
    if profile {
        text.push_str(
            ".cg_profile f3, f1, 100000\n.cg_profile f4, f2, 100000\n\
             .cg_profile f4, f3, 100000\n.cg_profile _start, f4, 50001\n",
        );
    }
    text
}

/// LLD's `--print-archive-stats` writes one row per archive *occurrence* on the
/// command line (each is its own set of lazy members): `members` is the member
/// count of that archive and `extracted` how many of that occurrence's members
/// were pulled. A clang link names `libgcc.a` four times (`-lgcc --as-needed
/// -lgcc_s --no-as-needed -lc -lgcc …` around `-lc`), so LLD prints four `265 0
/// …/libgcc.a` rows. Build-size tooling that reads the report sees members that
/// do not exist and loses the per-occurrence extraction split.
#[test]
fn lld_print_archive_stats_reports_each_archive_occurrence() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-ar"]) else {
        return;
    };
    w.asm("m.o", ".text\n.globl _start\n_start:\n  call l1\n  call l3\n  ret\n");
    w.asm("l1.o", ".text\n.globl l1\nl1:\n  ret\n");
    w.asm("l3.o", ".text\n.globl l3\nl3:\n  ret\n");
    w.ok("llvm-ar", &["rcs", "a.a", "l1.o", "l3.o"]);
    for (linker, name) in [(Linker::Reference, "ref"), (Linker::Bald, "bald")] {
        let stats = format!("--print-archive-stats={name}.txt");
        w.ld_ok(linker, &["m.o", "a.a", "a.a", &stats, "-o", name]);
    }
    let expected = "members\textracted\tarchive\n2\t2\ta.a\n2\t0\ta.a\n";
    assert_eq!(w.read("ref.txt"), expected, "reference LLD changed its report");
    assert_eq!(w.read("bald.txt"), expected, "bald must report each occurrence of a.a with its own two members");
}

/// LLD 23 combines `--symbol-ordering-file` with the call-graph profile: the
/// sections that define listed symbols come first, and the remaining sections
/// keep the order the default `--call-graph-profile-sort=cdsort` gives them
/// from the objects' `.llvm.call-graph-profile` (Android/Chromium-style links
/// pass both a startup order file and PGO-built objects). The PGO layout of
/// everything not in the order file is lost.
#[test]
fn lld_symbol_ordering_file_keeps_call_graph_order_for_unlisted_sections() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-nm"]) else {
        return;
    };
    w.asm("cg.o", &profiled_functions(true));
    w.write("order.txt", "f1\n");
    for (linker, name) in [(Linker::Reference, "ref"), (Linker::Bald, "bald")] {
        w.ld_ok(linker, &["cg.o", "--symbol-ordering-file=order.txt", "-o", name]);
    }
    let reference = w.function_order("ref");
    assert_eq!(reference, ["f1", "f2", "_start", "f4", "f3"], "reference LLD changed its order");
    assert_eq!(w.function_order("bald"), reference, "unlisted functions must keep the call-graph-profile order");
}

/// With `--call-graph-ordering-file`, LLD reads its edges *instead of* the
/// objects' `.llvm.call-graph-profile` sections (`readCallGraph` vs
/// `readCallGraphsFromObjectFiles` in its driver): the file is how a project
/// overrides the profile clang embedded. Here the file gives `f3 f1 _start f4
/// f2` (LLD 23, and bald when the object carries no profile), while bald with
/// the profiled object lays out `_start f4 f2 f3 f1`.
#[test]
fn lld_call_graph_ordering_file_replaces_object_profiles() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-nm"]) else {
        return;
    };
    w.asm("cg.o", &profiled_functions(true));
    w.write("edges.txt", "f3 f1 100\nf4 f2 100\n_start f4 30\n");
    for (linker, name) in [(Linker::Reference, "ref"), (Linker::Bald, "bald")] {
        w.ld_ok(linker, &["cg.o", "--call-graph-ordering-file=edges.txt", "-o", name]);
    }
    let reference = w.function_order("ref");
    assert_eq!(reference, ["f3", "f1", "_start", "f4", "f2"], "reference LLD changed its order");
    assert_eq!(w.function_order("bald"), reference, "the ordering file's edges must replace the objects' profiles");
}

/// `ld.lld -Map` writes LLD's link map: a `VMA LMA Size Align Out In Symbol`
/// header, then one row per output section, input section (`file.o:(.text.f1)`)
/// and symbol. Tools that consume ld.lld maps detect the format from that
/// header (Chromium's `supersize` linker-map parser, for one, picks its lld
/// parser from the first line).
#[test]
fn lld_map_file_uses_lld_format() {
    let Some(w) = Work::new(&["llvm-mc"]) else {
        return;
    };
    w.asm("cg.o", &profiled_functions(false));
    for (linker, name) in [(Linker::Reference, "ref"), (Linker::Bald, "bald")] {
        let map = format!("-Map={name}.map");
        w.ld_ok(linker, &["cg.o", &map, "-o", name]);
    }
    let reference = w.read("ref.map");
    let header = reference.lines().next().unwrap_or_default();
    assert_eq!(header.split_whitespace().collect::<Vec<_>>(), ["VMA", "LMA", "Size", "Align", "Out", "In", "Symbol"]);
    assert!(reference.contains("cg.o:(.text.f1)"), "reference map:\n{reference}");
    let map = w.read("bald.map");
    assert_eq!(map.lines().next().unwrap_or_default(), header, "bald map:\n{map}");
    assert!(map.contains("cg.o:(.text.f1)"), "bald map:\n{map}");
}

#[test]
fn lld_map_symbol_sizes_follow_instruction_relaxation() {
    let Some(w) = Work::new(&["llvm-mc"]) else {
        return;
    };
    w.write(
        "relax.s",
        ".text\n.globl _start\n.type _start,@function\n_start: call func\nret\n\
         .size _start,.-_start\n.type func,@function\nfunc: ret\n.size func,.-func\n",
    );
    w.ok("llvm-mc", &["-triple=riscv64-linux-gnu", "-mattr=+relax", "-filetype=obj", "relax.s", "-o", "relax.o"]);
    let row = |text: &str, symbol: &str| -> (u64, u64) {
        let fields: Vec<_> = text
            .lines()
            .find(|line| line.split_whitespace().last() == Some(symbol))
            .unwrap_or_else(|| panic!("missing {symbol} in map:\n{text}"))
            .split_whitespace()
            .collect();
        assert!(fields.len() >= 5, "expected an LLD symbol row: {fields:?}");
        (u64::from_str_radix(fields[0], 16).unwrap(), u64::from_str_radix(fields[2], 16).unwrap())
    };
    for (linker, name) in [(Linker::Reference, "ref"), (Linker::Bald, "bald")] {
        let map_arg = format!("-Map={name}.map");
        w.ld_ok(linker, &["relax.o", "--relax", &map_arg, "-o", name]);
        let map = w.read(&format!("{name}.map"));
        let (start, size) = row(&map, "_start");
        let (next, _) = row(&map, "func");
        assert_eq!(size, 8, "{linker:?}: the map must show the relaxed size, not the original twelve bytes:\n{map}");
        assert_eq!(start + size, next, "{linker:?}: symbol rows must use the same relaxed coordinates");
    }
}
