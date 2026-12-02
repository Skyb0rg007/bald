//! Script output sections that claim an input's dynamic relocations
//! (`*(.rela.rt)`): their records, addends and dynamic tags, compared with
//! GNU ld 2.44 and LLD.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, Record, SHF_ALLOC};
use bald_test_support_host_tools::{gnu_ld, have};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;
use std::process::Command;

const RELA: u64 = 7;
const RELASZ: u64 = 8;
const RELACOUNT: u64 = 0x6fff_fff9;
const RELR: u64 = 35;

fn setup() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    }
    Some(AsmLinks::new())
}

fn gnu_pair(t: &AsmLinks) -> [PathBuf; 2] {
    [gnu_ld(), t.bald("ld.bfd")]
}

#[derive(Default)]
struct Fixture {
    i386: bool,
    symbolic: bool,
    unaligned: bool,
    addend: Option<u32>,
}

impl Fixture {
    /// `dynamic.o`: two `.rt` words and one `.data` word, each needing a
    /// dynamic relocation in a PIE.
    fn build(&self, t: &AsmLinks) -> String {
        let word = if self.i386 { ".long" } else { ".quad" };
        let first = match (self.symbolic, self.addend) {
            (true, _) => "external".to_owned(),
            (false, Some(addend)) => format!("_start+{addend}"),
            (false, None) => "_start".to_owned(),
        };
        let source = format!(
            ".text\n.globl _start\n_start: ret\n.section .rt,\"aw\",@progbits\n{}{}{word} {first}\n{word} tab+3\n.data\n.p2align 3\ntab: {word} _start+5\n",
            if self.unaligned { ".byte 7\n" } else { "" },
            if self.symbolic { ".hidden _start\n" } else { "" },
        );
        let target = if self.i386 { "i386-linux-gnu" } else { "x86_64-linux-gnu" };
        t.obj_for("dynamic", target, &[], &source)
    }
}

/// `dynamic.ld`: `.rt_rel` claims `claim`, bracketed by start and stop
/// symbols, after the default pools, or before (`before`) a `.rela.dyn`
/// that keeps only `.data`'s records.
fn script(t: &AsmLinks, claim: &str, before: bool) -> String {
    let owned = format!(".rt_rel : {{ __rt_rel_start = .; {claim} __rt_rel_stop = .; }} ");
    let pool =
        if before { ".rela.dyn : { *(.rela.data) } " } else { ".rela.dyn : { *(.rela*) } .rel.dyn : { *(.rel*) } " };
    let tables = if before { format!("{pool}{owned}") } else { format!("{owned}{pool}") };
    sections(t, "dynamic.ld", &tables)
}

fn sections(t: &AsmLinks, name: &str, tables: &str) -> String {
    t.write(
        name,
        &format!(
            "SECTIONS {{ . = 0x10000; .text : {{ *(.text*) }} .rt : {{ *(.rt) }} .data : {{ *(.data*) }} {tables} }}"
        ),
    );
    name.to_owned()
}

/// Each of `linkers`' PIE of `inputs` under `script`.
fn images(t: &AsmLinks, linkers: &[PathBuf], inputs: &[&str], script: &str, extra: &[&str]) -> Vec<Image> {
    let mut args = vec!["-pie", "--no-dynamic-linker", "-z", "notext", "-T", script];
    args.extend(extra);
    args.extend(inputs);
    linkers
        .iter()
        .map(|linker| {
            t.link_ok(linker, &args);
            Image::read(&t.path("out"))
        })
        .collect()
}

fn record(offset: u64, kind: u32, addend: u64) -> Record {
    Record { offset, kind, addend }
}

#[test]
fn claimed_rel_and_rela_records_tags_and_addends_match_gnu() {
    let Some(t) = setup() else { return };
    for i386 in [false, true] {
        let object = Fixture { i386, ..Fixture::default() }.build(&t);
        let script = script(&t, "*(.rel*.rt)", false);
        let (stride, word, pool, [table, size, count]) = if i386 {
            (8, 4, ".rel.dyn", [17, 18, 0x6fff_fffa])
        } else {
            (24, 8, ".rela.dyn", [RELA, RELASZ, RELACOUNT])
        };
        let extra: &[&str] = if i386 { &["-m", "elf_i386"] } else { &[] };
        for image in images(&t, &gnu_pair(&t), &[&object], &script, extra) {
            let symbol = |name| image.symbol(name);
            assert_eq!(symbol("__rt_rel_stop") - symbol("__rt_rel_start"), stride * 2, "i386 {i386}");
            let owned = image.expect(".rt_rel");
            assert_eq!(owned.kind, if i386 { 9 } else { 4 });
            assert_eq!(owned.entsize, stride);
            let rt = image.expect(".rt").addr;
            let expected = [record(rt, 8, symbol("_start")), record(rt + word, 8, symbol("tab") + 3)];
            assert_eq!(image.records(".rt_rel"), expected, "i386 {i386}");
            assert_eq!(image.records(pool), [record(symbol("tab"), 8, symbol("_start") + 5)], "i386 {i386}");
            let tags = image.dynamic();
            assert_eq!(tags[&table], owned.addr);
            assert_eq!(tags[&size], stride * 3);
            assert_eq!(tags.get(&count), Some(&1));
        }
        let mut args = vec!["-pie", "--no-dynamic-linker", "-z", "notext", "-T", &script, &object];
        args.extend(extra);
        for _ in 0..2 {
            t.incremental_pair(&t.bald("ld.bfd"), &args, true);
        }
    }
}

#[test]
fn file_qualified_claims_follow_the_first_objects_dynamic_inputs() {
    let Some(t) = setup() else { return };
    let first = Fixture::default().build(&t);
    let second = t.obj("second", ".section .rt,\"aw\",@progbits\n.quad _start+9\n");
    let script = script(&t, "*dynamic.o(.rel*.rt)", false);
    for (inputs, claimed) in [([first.as_str(), &second], 3), ([second.as_str(), &first], 0)] {
        // BFD's dynamic inputs belong to its first object's internal file.
        for image in images(&t, &gnu_pair(&t), &inputs, &script, &[]) {
            assert_eq!(image.records(".rt_rel").len(), claimed, "{inputs:?}");
            assert_eq!(image.records(".rela.dyn").len(), 4 - claimed, "{inputs:?}");
        }
    }
}

#[test]
fn claiming_or_discarding_every_record_matches_gnu() {
    let Some(t) = setup() else { return };
    let object = Fixture::default().build(&t);
    let script = script(&t, "*(.rel*.rt .rel*.data)", false);
    for image in images(&t, &gnu_pair(&t), &[&object], &script, &[]) {
        assert_eq!(image.records(".rt_rel").len(), 3);
        assert_eq!(image.dynamic()[&RELASZ], 72);
        assert_eq!(image.dynamic().get(&RELACOUNT).copied().unwrap_or(0), 0);
    }
    let script = sections(&t, "dynamic.ld", "/DISCARD/ : { *(.rela.rt) } .rela.dyn : { *(.rela*) }");
    for image in images(&t, &gnu_pair(&t), &[&object], &script, &[]) {
        let expected = record(image.symbol("tab"), 8, image.symbol("_start") + 5);
        assert_eq!(image.records(".rela.dyn"), [expected]);
        assert_eq!(image.dynamic()[&RELASZ], 24);
    }
}

#[test]
fn symbolic_claim_keeps_the_default_pools_relative_prefix() {
    let Some(t) = setup() else { return };
    let object = Fixture { symbolic: true, ..Fixture::default() }.build(&t);
    let script = script(&t, "*(.rel*.rt)", true);
    for image in images(&t, &gnu_pair(&t), &[&object], &script, &["-shared"]) {
        let mut kinds: Vec<u32> = image.records(".rt_rel").iter().map(|record| record.kind).collect();
        kinds.sort_unstable();
        assert_eq!(kinds, [1, 8]);
        assert_eq!(image.dynamic().get(&RELACOUNT), Some(&1));
        assert_eq!(image.dynamic()[&RELASZ], 72);
    }
}

#[test]
fn packed_relative_relocations_leave_unaligned_claimed_records() {
    let Some(t) = setup() else { return };
    let object = Fixture { unaligned: true, ..Fixture::default() }.build(&t);
    let script = script(&t, "*(.rel*.rt)", false);
    for image in images(&t, &gnu_pair(&t), &[&object], &script, &["-z", "pack-relative-relocs"]) {
        assert_eq!(image.records(".rt_rel").len(), 2);
        assert_eq!(image.dynamic()[&RELASZ], 48);
        assert!(image.dynamic().get(&RELR).is_some_and(|address| *address > 0));
    }
}

#[test]
fn claim_survives_a_discarded_pool_and_a_coalesced_output() {
    let Some(t) = setup() else { return };
    let object = Fixture::default().build(&t);
    for (tables, count) in
        [(".rt_rel : { *(.rela.rt) } /DISCARD/ : { *(.rela*) }", 2), (".rt_rel : { *(.rela.rt) *(.rela*) }", 3)]
    {
        let script = sections(&t, "other.ld", tables);
        for image in images(&t, &gnu_pair(&t), &[&object], &script, &[]) {
            assert_eq!(image.records(".rt_rel").len(), count, "{tables}");
            assert_eq!(image.dynamic()[&RELASZ], count as u64 * 24, "{tables}");
            assert_eq!(image.dynamic()[&RELA], image.expect(".rt_rel").addr, "{tables}");
        }
    }
}

#[test]
fn noload_claim_fails_as_gnu_does() {
    let Some(t) = setup() else { return };
    let object = Fixture::default().build(&t);
    let script = script(&t, "*(.rel*.rt)", false);
    let text = std::fs::read_to_string(t.path(&script)).unwrap();
    t.write(&script, &text.replace(".rt_rel :", ".rt_rel (NOLOAD) :"));
    for linker in gnu_pair(&t) {
        t.link_fails(&linker, &["-pie", "-T", &script, &object], "no contents");
    }
}

#[test]
fn claimed_records_on_other_architectures_and_byte_orders() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return;
    }
    let t = AsmLinks::new();
    for (target, word, instruction, relative, stride) in [
        ("aarch64-linux-gnu", ".quad", "ret", 1027, 24),
        ("aarch64_be-linux-gnu", ".quad", "ret", 1027, 24),
        ("riscv64-linux-gnu", ".quad", "ret", 3, 24),
        ("riscv32-linux-gnu", ".long", "ret", 3, 12),
        ("arm-linux-gnueabi", ".long", "bx lr", 23, 8),
    ] {
        let source = format!(
            ".text\n.globl _start\n_start: {instruction}\n.section .rt,\"aw\",%progbits\n{word} _start+4\n.data\n{word} _start\n"
        );
        let object = t.obj_for("cross", target, &[], &source);
        let script = script(&t, "*(.rel*.rt)", false);
        let args = ["-pie", "--no-dynamic-linker", "-T", &script, &object];
        t.link_ok(&t.bald("ld.bfd"), &args);
        let image = Image::read(&t.path("out"));
        let expected = record(image.expect(".rt").addr, relative, image.symbol("_start") + 4);
        assert_eq!(image.records(".rt_rel"), [expected], "{target}");
        let owned = image.expect(".rt_rel");
        assert_eq!(owned.entsize, stride, "{target}");
        assert_eq!(image.symbol("__rt_rel_stop") - image.symbol("__rt_rel_start"), stride, "{target}");
        let [table, size] = if owned.kind == 9 { [17, 18] } else { [RELA, RELASZ] };
        let tags = image.dynamic();
        assert_eq!(tags[&table], owned.addr, "{target}");
        assert_eq!(tags[&size], stride * 2, "{target}");
        for _ in 0..2 {
            t.incremental_pair(&t.bald("ld.bfd"), &args, true);
        }
    }
}

#[test]
fn changed_claimed_addends_match_fresh_and_gnu() {
    let Some(t) = setup() else { return };
    let object = Fixture::default().build(&t);
    let script = script(&t, "*(.rel*.rt)", false);
    let args = ["-pie", "--no-dynamic-linker", "-z", "notext", "-T", &script, &object];
    t.incremental_pair(&t.bald("ld.bfd"), &args, true);
    for addend in [11, 19, 3] {
        Fixture { addend: Some(addend), ..Fixture::default() }.build(&t);
        t.incremental_pair(&t.bald("ld.bfd"), &args, true);
        let warm = Image::read(&t.path("out"));
        let mut images = images(&t, &gnu_pair(&t), &[&object], &script, &[]);
        images.push(warm);
        for image in images {
            assert_eq!(image.records(".rt_rel")[0].addend, image.symbol("_start") + u64::from(addend));
        }
    }
}

#[test]
fn emit_relocs_keeps_static_and_dynamic_records_apart() {
    let Some(t) = setup() else { return };
    let object = Fixture::default().build(&t);
    let script = script(&t, "*(.rel*.rt)", false);
    for image in images(&t, &gnu_pair(&t), &[&object], &script, &["--emit-relocs"]) {
        assert_eq!(image.records(".rt_rel").len(), 2);
        assert_eq!(image.records(".rela.dyn").len(), 1);
        assert_eq!(image.expect(".rela.rt").flags & SHF_ALLOC, 0);
    }
}

#[test]
fn lld_keeps_claimed_records_in_its_pool() {
    let Some(t) = setup() else { return };
    let object = Fixture::default().build(&t);
    let script = script(&t, "*(.rel*.rt)", false);
    let linkers = [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")];
    for image in images(&t, &linkers, &[&object], &script, &[]) {
        assert_eq!(image.symbol("__rt_rel_stop") - image.symbol("__rt_rel_start"), 0);
        assert_eq!(image.records(".rela.dyn").len(), 3);
    }
}

#[test]
fn native_loader_applies_claimed_records() {
    let Some(t) = setup() else { return };
    let interpreter = "/lib64/ld-linux-x86-64.so.2";
    if !std::path::Path::new(interpreter).exists() {
        eprintln!("skipping: native x86-64 loader unavailable");
        return;
    }
    let object = t.obj(
        "runtime",
        ".text\n.globl _start\n_start:call *pointer(%rip);mov %eax,%edi;mov $60,%eax;syscall\nanswer:mov $42,%eax;ret\n.section .rt,\"aw\",@progbits\npointer:.quad answer\n",
    );
    t.write("insert.ld", "SECTIONS { .rt_rel : { *(.rela.rt) } } INSERT BEFORE .rela.dyn;");
    let dynamic_linker = format!("--dynamic-linker={interpreter}");
    for linker in gnu_pair(&t) {
        t.link_ok(&linker, &["-pie", &dynamic_linker, "-T", "insert.ld", &object]);
        let run = std::process::Command::new(t.path("out")).output().unwrap();
        assert_eq!(run.status.code(), Some(42), "{}", linker.display());
    }
}

fn offsets(image: &Image, name: &str) -> Vec<u64> {
    image.records(name).iter().map(|record| record.offset).collect()
}

#[test]
fn claim_inside_the_generic_pool_keeps_its_bounds_and_loader_range() {
    let Some(t) = setup() else { return };
    let script = sections(&t, "same.ld", ".rela.dyn : { begin = .; *(.rela.rt) end = .; *(.rela*) }");
    let source =
        ".text\n.globl _start\n_start: ret\n.section .rt,\"aw\",@progbits\n.quad _start\n.data\n.quad _start\n";
    for (target, extra) in [("x86_64-linux-gnu", &[][..]), ("aarch64_be-linux-gnu", &["-m", "aarch64linuxb"])] {
        let object = t.obj_for("same", target, &[], source);
        let linkers = if extra.is_empty() { gnu_pair(&t).to_vec() } else { vec![t.bald("ld.bfd")] };
        for image in images(&t, &linkers, &[&object], &script, extra) {
            let pool = image.expect(".rela.dyn").addr;
            assert_eq!(offsets(&image, ".rela.dyn"), [image.expect(".rt").addr, image.expect(".data").addr]);
            assert_eq!(image.symbol("begin"), pool, "{target}");
            assert_eq!(image.symbol("end") - image.symbol("begin"), 24, "{target}");
            let tags = image.dynamic();
            assert_eq!(tags[&RELA], pool, "{target}");
            assert_eq!(tags[&RELASZ], 48, "{target}");
        }
    }
}

#[test]
fn symbolic_claims_of_several_inputs_follow_edits_in_warm_links() {
    let Some(t) = setup() else { return };
    let input =
        |name: &str, addend: u64| t.obj(name, &format!(".section .rt,\"aw\",@progbits\n.quad external+{addend}\n"));
    let (first, second) = (input("first", 5), input("second", 7));
    let script = sections(&t, "dynamic.ld", ".rt_rel : { begin = .; *(.rela.rt) end = .; } .rela.dyn : { *(.rela*) }");
    let args = ["-shared", "-z", "notext", "-T", &script, "--spare-dynamic-tags=0", &first, &second];
    t.link_ok(&gnu_ld(), &args);
    for step in 0..3 {
        if step == 2 {
            input("second", 19);
        }
        t.incremental_pair(&t.bald("ld.bfd"), &args, true);
        let image = Image::read(&t.path("out"));
        let mut addends: Vec<u64> = image.records(".rt_rel").iter().map(|record| record.addend).collect();
        addends.sort_unstable();
        assert_eq!(addends, [5, if step == 2 { 19 } else { 7 }], "step {step}");
        let tags = image.dynamic();
        assert_eq!(tags[&RELA], image.expect(".rt_rel").addr, "step {step}");
        assert_eq!(tags[&RELASZ], 48, "step {step}");
    }
}

#[test]
fn packed_relative_relocations_take_aligned_claimed_records() {
    let Some(t) = setup() else { return };
    let object = t.obj(
        "relr",
        ".text\n.globl _start\n_start: ret\n.section .rt,\"aw\",@progbits\n.balign 8\n.quad _start\n.data\n.balign 8\n.quad _start\n",
    );
    let script = sections(&t, "relr.ld", ".rt_rel : { begin = .; *(.rela.rt) end = .; } .rela.dyn : { *(.rela*) }");
    for image in images(&t, &gnu_pair(&t), &[&object], &script, &["-z", "pack-relative-relocs"]) {
        assert_eq!(image.symbol("end") - image.symbol("begin"), 0);
        assert!(image.expect(".relr.dyn").size > 0);
        assert!(image.records(".rt_rel").is_empty());
    }
}

/// Whether a host program that `dlopen`s `out` gets 42 from its `run`.
fn loaded_run_returns_42(t: &AsmLinks) -> bool {
    if !t.path("load").exists() {
        t.write(
            "load.c",
            "#include <dlfcn.h>\nint main(int argc, char **argv) {\n  void *library = dlopen(argv[1], RTLD_NOW);\n  \
             int (*run)(void) = library ? (int (*)(void))dlsym(library, \"run\") : 0;\n  return !(run && run() == 42);\n}\n",
        );
        t.tool("cc", &["load.c", "-o", "load", "-ldl"]);
    }
    Command::new(t.path("load")).arg(t.path("out")).status().unwrap().success()
}

#[test]
fn native_loader_applies_a_shared_objects_scripted_table() {
    let Some(t) = setup() else { return };
    if !have(&["cc"]) {
        return;
    }
    let script = sections(&t, "dynamic.ld", ".rt_rel : { *(.rela.rt) } .rela.dyn : { *(.rela*) }");
    let run = ".text\n.globl run\nrun: mov hp(%rip),%rax\nmov (%rax),%eax\nret\n";
    let relative = t.obj(
        "relative",
        &format!(
            "{run}.section .rt,\"aw\",@progbits\n.hidden hp\nhp: .quad datum\n.data\n.hidden datum\ndatum: .quad 42\n"
        ),
    );
    let args = ["-shared", "-z", "notext", "--spare-dynamic-tags=0", "-z", "noexecstack", "-T", &script, &relative];
    for linker in gnu_pair(&t) {
        t.link_ok(&linker, &args);
        assert_eq!(Image::read(&t.path("out")).expect(".rt_rel").entsize, 24, "{}", linker.display());
        assert!(loaded_run_returns_42(&t), "{}", linker.display());
    }
}

#[test]
fn scripted_table_with_a_symbolic_first_record_advertises_no_relative_prefix() {
    let Some(t) = setup() else { return };
    if !have(&["cc"]) {
        return;
    }
    let script = sections(&t, "dynamic.ld", ".rt_rel : { *(.rela.rt) } .rela.dyn : { *(.rela*) }");
    let run = ".text\n.globl run\nrun: mov hp(%rip),%rax\nmov (%rax),%eax\nret\n";
    let symbolic = t.obj(
        "symbolic",
        &format!(
            "{run}local: ret\n.section .rt,\"aw\",@progbits\n.hidden hp\nhp: .quad datum\n.data\n.globl datum\ndatum: .quad 42\n.quad local\n"
        ),
    );
    t.link_ok(&t.bald("ld.bfd"), &["-shared", "-z", "noexecstack", "-T", &script, &symbolic]);
    assert_eq!(Image::read(&t.path("out")).dynamic().get(&RELACOUNT).copied().unwrap_or(0), 0);
    assert!(loaded_run_returns_42(&t));
}

#[test]
fn claim_among_thousands_of_inputs_keeps_its_one_record() {
    let Some(t) = setup() else { return };
    let parts: String = (0..4096).map(|i| format!(".section .data.part{i},\"aw\",@progbits\n.quad _start\n")).collect();
    let object = t.obj("large", &format!(".text\n.globl _start\n_start: ret\n{parts}"));
    let script =
        sections(&t, "large.ld", ".selected : { begin = .; *(.rela.data.part7) end = .; } .rela.dyn : { *(.rela*) }");
    let image = images(&t, &[t.bald("ld.bfd")], &[&object], &script, &[]).remove(0);
    assert_eq!(image.records(".selected").len(), 1);
    assert_eq!(image.expect(".rela.dyn").size, 4095 * 24);
    assert_eq!(image.symbol("end") - image.symbol("begin"), 24);
}

/// Rewrite every RELA record of the ELF64 little-endian object `path` to
/// type `kind`.
fn retype_relocations(path: &std::path::Path, kind: u64) {
    let mut data = std::fs::read(path).unwrap();
    let word = |data: &[u8], at: usize, size: usize| {
        data[at..at + size].iter().rev().fold(0u64, |value, byte| value << 8 | u64::from(*byte))
    };
    let shoff = word(&data, 40, 8) as usize;
    for index in 0..word(&data, 60, 2) as usize {
        let header = shoff + index * 64;
        if word(&data, header + 4, 4) != 4 {
            continue;
        }
        let (offset, size) = (word(&data, header + 24, 8) as usize, word(&data, header + 32, 8) as usize);
        for at in (offset..offset + size).step_by(24) {
            let info = word(&data, at + 8, 8) & !0xffff_ffff | kind;
            data[at + 8..at + 16].copy_from_slice(&info.to_le_bytes());
        }
    }
    std::fs::write(path, data).unwrap();
}

#[test]
fn claimed_authenticated_records_keep_their_input() {
    let Some(t) = setup() else { return };
    let object = t.obj_for(
        "auth",
        "aarch64-linux-gnu",
        &[],
        ".text\n.globl _start\n_start: ret\ntarget: ret\n.section .rt,\"aw\",@progbits\n.quad 0xf123456711223344\n\
         .reloc .-8,R_AARCH64_ABS64,target\n",
    );
    const R_AARCH64_AUTH_ABS64: u64 = 580;
    const R_AARCH64_AUTH_RELATIVE: u64 = 1041;
    retype_relocations(&t.path(&object), R_AARCH64_AUTH_ABS64);
    let script = sections(&t, "dynamic.ld", ".rt_rel : { *(.rela.rt) } .rela.dyn : { *(.rela*) }");
    for extra in [&["-m", "aarch64linux"][..], &["-m", "aarch64linux", "-z", "pack-relative-relocs"]] {
        let image = images(&t, &[t.bald("ld.bfd")], &[&object], &script, extra).remove(0);
        assert_eq!(offsets(&image, ".rt_rel"), [image.expect(".rt").addr], "{extra:?}");
        let record = &image.contents(image.expect(".rt_rel"))[8..16];
        assert_eq!(u64::from_le_bytes(record.try_into().unwrap()), R_AARCH64_AUTH_RELATIVE, "{extra:?}");
    }
}

#[test]
fn file_qualified_claim_of_crel_inputs() {
    let Some(t) = setup() else { return };
    if !have(&["clang-22"]) {
        return;
    }
    let crel = |name: &str, source: &str| {
        t.write(&format!("{name}.s"), source);
        let object = format!("{name}.o");
        let flags = ["--target=x86_64-linux-gnu", "-Wa,--allow-experimental-crel,--crel", "-c"];
        t.tool("clang-22", &[&flags[..], &[&format!("{name}.s"), "-o", &object]].concat());
        object
    };
    let rt = ".section .rt,\"aw\",@progbits\n.quad _start\n";
    let first = crel("first", &format!(".text\n.globl _start\n_start: ret\n{rt}"));
    let second = crel("second", rt);
    let script = sections(&t, "dynamic.ld", ".first_rel : { *first.o(.rela.rt) } .rela.dyn : { *(.rela*) }");
    let image = images(&t, &[t.bald("ld.bfd")], &[&first, &second], &script, &[]).remove(0);
    let rt = image.expect(".rt").addr;
    assert_eq!(offsets(&image, ".first_rel"), [rt, rt + 8]);
    assert!(image.records(".rela.dyn").is_empty());
}

#[test]
fn unapplied_claimed_relocations_leave_their_words_zero() {
    let Some(t) = setup() else { return };
    let object =
        t.obj("unapplied", ".text\n.globl _start\n_start: ret\n.section .rt,\"aw\",@progbits\n.quad _start+7\n");
    let script = sections(&t, "dynamic.ld", ".rt_rel : { *(.rela.rt) } .rela.dyn : { *(.rela*) }");
    let image = images(&t, &[t.bald("ld.bfd")], &[&object], &script, &["--no-apply-dynamic-relocs"]).remove(0);
    assert_eq!(image.contents(image.expect(".rt")), [0; 8]);
    assert_eq!(image.records(".rt_rel")[0].addend, image.expect(".text").addr + 7);
}

#[test]
fn scripted_generic_pool_counts_its_relative_prefix() {
    let Some(t) = setup() else { return };
    let object = t.obj("pool", ".text\n.globl _start\n_start: ret\n.data\n.quad _start\n");
    let script = sections(&t, "dynamic.ld", ".rela.dyn : { *(.rela*) }");
    for image in images(&t, &gnu_pair(&t), &[&object], &script, &[]) {
        assert_eq!(image.dynamic().get(&RELACOUNT), Some(&1));
    }
}

#[test]
fn embedded_binary_inputs_add_no_claimed_records() {
    let Some(t) = setup() else { return };
    let object = t.obj("binary", ".text\n.globl _start\n_start: ret\n.section .rt,\"aw\",@progbits\n.quad _start\n");
    t.write("payload.bin", "embedded payload");
    let script = sections(&t, "dynamic.ld", ".rt_rel : { *(.rela.rt) } .rela.dyn : { *(.rela*) }");
    let extra = ["-b", "binary", "payload.bin", "-b", "elf64-x86-64"];
    let image = images(&t, &[t.bald("ld.bfd")], &[&object], &script, &extra).remove(0);
    assert_eq!(offsets(&image, ".rt_rel"), [image.expect(".rt").addr]);
    let data = image.contents(image.expect(".data"));
    assert!(data.windows(16).any(|window| window == b"embedded payload"));
}
