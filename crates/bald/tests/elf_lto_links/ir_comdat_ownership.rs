//! COMDAT ownership decided before code generation when every IR member of
//! a group disappears: IR `linkonce_odr` `foo` against native COMDAT copies
//! of each binding, in archives, partial links and warm incremental links,
//! for bald against GNU ld 2.44 with LLVMgold and against LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use std::path::{Path, PathBuf};
use std::process::Output;

const LAYOUT: &str = "target datalayout = \"e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128\"\n\
                      target triple = \"x86_64-unknown-linux-gnu\"\n";
const MARKERS: [&str; 4] = ["-u", "irmarker", "-u", "nativemarker"];

/// `foo`'s payload (which must be the exit status), `st_other`, type and
/// binding.
type Foo = (u32, u8, u8, u8);

struct Groups {
    links: AsmLinks,
    plugin: String,
    entry: String,
    pairs: [[PathBuf; 2]; 2],
}

impl Groups {
    fn new() -> Option<Self> {
        let links = AsmLinks::ready(&["llvm-ar", "llvm-config", "llvm-as", "opt"], true)?;
        let plugin = format!("{}/LLVMgold.so", links.tool("llvm-config", &["--libdir"]).trim());
        if !Path::new(&plugin).is_file() {
            eprintln!("skipping: {plugin} missing");
            return None;
        }
        let entry = links.obj("entry", ".text\n.globl _start\n_start:mov foo(%rip),%edi;mov $60,%eax;syscall\n");
        let pairs = links.pairs();
        Some(Groups { links, plugin, entry, pairs })
    }

    /// `ir.o` defining `linkonce_odr foo` (31) in COMDAT `key` and
    /// `irmarker`; `native.o` defining `foo` (32, bound as `kind`) in a
    /// native COMDAT `key` and `nativemarker`; `tail.o`, a global `foo` (33).
    fn inputs(&self, key: &str, kind: &str, hidden: bool, thin: bool) {
        let visibility = if hidden { "hidden " } else { "" };
        self.links.write(
            "ir.ll",
            &format!(
                "{LAYOUT}${key} = comdat any\n@foo = linkonce_odr {visibility}global i32 31, comdat(${key}), align 4\n\
                 @irmarker = global i32 91\n"
            ),
        );
        if thin {
            self.links.tool("opt", &["-module-summary", "ir.ll", "-o", "ir.o"]);
        } else {
            self.links.tool("llvm-as", &["ir.ll", "-o", "ir.o"]);
        }
        self.native(key, kind);
        self.links.obj("tail", ".data\n.globl foo\n.type foo,@object\nfoo:.long 33\n.size foo,4\n");
    }

    fn native(&self, key: &str, kind: &str) {
        let kind_line = if kind == "u" { "gnu_unique_object" } else { "object" };
        let weak = if kind == "w" { ".weak foo" } else { "" };
        self.links.obj(
            "native",
            &format!(
                ".section .data.foo,\"awG\",@progbits,{key},comdat\n.globl foo\n.type foo,@{kind_line}\n{weak}\nfoo:.long 32\n\
                 .size foo,4\n.data\n.globl nativemarker\nnativemarker:.long 92\n"
            ),
        );
    }

    fn archive(&self, name: &str, member: &str) -> String {
        let _ = std::fs::remove_file(self.links.path(name));
        self.links.tool("llvm-ar", &["rcs", name, member]);
        name.to_owned()
    }

    fn linker(&self, lld: bool, reference: bool) -> PathBuf {
        self.pairs[usize::from(lld)][usize::from(!reference)].clone()
    }

    /// Link `entry` and `objects`; a GNU reference link loads LLVMgold.
    fn link(&self, lld: bool, objects: &[&str], flags: &[&str], output: &str, reference: bool) -> Output {
        let extra: &[&str] = match (reference, lld) {
            (true, false) => &["-plugin", &self.plugin],
            (true, true) => &[],
            (false, _) => &["--threads=1"],
        };
        self.links.link_to(&self.linker(lld, reference), output, &[extra, flags, objects].concat(), false)
    }

    fn observe(&self, image: &str) -> Foo {
        let elf = Image::read(&self.links.path(image));
        let symbols = elf.symbol_records(false);
        let symbol = symbols["foo"];
        assert_eq!(symbol.size, 4);
        let value = u32::from_le_bytes(elf.bytes_at(symbol.value, 4).try_into().unwrap());
        assert_eq!(self.links.exit_code(image), Some(value as i32 & 255), "{image}");
        assert!(symbols.contains_key("irmarker") && symbols.contains_key("nativemarker"), "{image}");
        assert_eq!(symbol.kind, 1, "{image}");
        (value, elf.symbol_others()["foo"], symbol.kind, symbol.bind)
    }

    fn exit(&self, result: &Output) -> (bool, Option<i32>) {
        let success = result.status.success();
        (success, if success { self.links.exit_code("out") } else { None })
    }
}

fn product(choices: usize) -> impl Iterator<Item = Vec<bool>> {
    (0..1usize << choices).map(move |bits| (0..choices).rev().map(|bit| bits >> bit & 1 != 0).collect())
}

#[test]
fn ir_comdat_ownership_across_orders_bindings_archives_and_removed_owners() {
    let Some(g) = Groups::new() else { return };
    for key in ["foo", "sig"] {
        for kind in ["u", "w", "g"] {
            for choice in product(6) {
                let [reverse, tail, archived, thin, hidden, lld] = choice[..] else { unreachable!() };
                g.inputs(key, kind, hidden, thin);
                let mut objects = if reverse { vec!["native.o", "ir.o"] } else { vec!["ir.o", "native.o"] };
                let archives: Vec<String> = if archived {
                    objects
                        .iter()
                        .enumerate()
                        .map(|(index, object)| g.archive(&format!("lib{index}.a"), object))
                        .collect()
                } else {
                    Vec::new()
                };
                if archived {
                    objects = archives.iter().map(String::as_str).collect();
                }
                if tail {
                    objects.push("tail.o");
                }
                let inputs = [&[g.entry.as_str()][..], &objects].concat();
                for muldefs in [false, true] {
                    let options: &[&str] = if muldefs { &["--allow-multiple-definition"] } else { &[] };
                    let options = [&MARKERS[..], options].concat();
                    let what = (key, kind, &choice, muldefs);
                    let mut gnu_reference = !lld;
                    let mut results = Vec::new();
                    for reference in [true, false] {
                        let mut result = g.link(lld, &inputs, &options, "out", reference);
                        if reference && lld && kind == "g" && !reverse && !result.status.success() {
                            // LLD preempts the winning IR before discarding the
                            // native GLOBAL group; GNU supports this contract.
                            let stderr = String::from_utf8_lossy(&result.stderr);
                            assert!(stderr.contains("foo"), "{stderr}");
                            assert!(
                                stderr.contains("discarded section") || stderr.contains("duplicate symbol"),
                                "{stderr}"
                            );
                            gnu_reference = true;
                            result = g.link(false, &inputs, &options, "out", true);
                        }
                        let stderr = String::from_utf8_lossy(&result.stderr);
                        assert!(!stderr.contains("panicked"), "{stderr}");
                        let success = result.status.success();
                        if success {
                            let symbols = Image::read(&g.links.path("out")).symbol_records(false);
                            assert!(!symbols.contains_key("sig") && !symbols.contains_key("other"), "{what:?}");
                        }
                        results.push((success, success.then(|| g.observe("out"))));
                    }
                    // Existing GNU-personality policy: Bald localizes final
                    // hidden definitions; GNU retains their input binding.
                    if let [(true, Some(reference)), (true, Some(found))] = &mut results[..]
                        && gnu_reference
                        && reference.1 == 2
                        && (found.1, found.2, found.3) == (2, 1, 0)
                    {
                        assert!([1, 2, 10].contains(&reference.3), "{what:?}");
                        found.3 = reference.3;
                    }
                    assert_eq!(results[0], results[1], "{what:?}");
                }
            }
        }
    }
}

#[test]
fn ir_group_members_and_ordinary_weak_definitions() {
    let Some(g) = Groups::new() else { return };
    let entry = g
        .links
        .obj("both", ".text\n.globl _start\n_start:mov foo(%rip),%edi;add bar(%rip),%edi;mov $60,%eax;syscall\n");
    for choice in product(4) {
        let [same, strong, reverse, lld] = choice[..] else { unreachable!() };
        let mut objects: Vec<String> = ["foo", "bar"]
            .iter()
            .enumerate()
            .map(|(index, name)| {
                let key = if same { "group" } else { name };
                let linkage = if strong { "" } else { "linkonce_odr " };
                let value = 31 + index;
                g.links.write(
                    &format!("{name}.ll"),
                    &format!(
                        "{LAYOUT}${key} = comdat any\n@{name} = {linkage}global i32 {value}, comdat(${key}), align 4\n"
                    ),
                );
                g.links.tool("llvm-as", &[&format!("{name}.ll"), "-o", &format!("{name}.o")]);
                format!("{name}.o")
            })
            .collect();
        if reverse {
            objects.reverse();
        }
        let inputs = [entry.as_str(), &objects[0], &objects[1]];
        let outcomes: Vec<_> =
            [true, false].map(|reference| g.exit(&g.link(lld, &inputs, &[], "out", reference))).into();
        assert_eq!(outcomes[0], outcomes[1], "{choice:?}");
        assert_eq!(outcomes[1], if same && !lld { (false, None) } else { (true, Some(63)) }, "{choice:?}");
    }
}

#[test]
fn an_unused_native_copy_keeps_the_prevailing_ir_definition() {
    let Some(g) = Groups::new() else { return };
    let entry = g.links.obj("unused", ".text\n.globl _start\n_start:mov $42,%edi;mov $60,%eax;syscall\n");
    for key in ["foo", "sig"] {
        for kind in ["u", "w"] {
            for choice in product(4) {
                let [reverse, archived, export, lld] = choice[..] else { unreachable!() };
                g.inputs(key, kind, false, false);
                let mut flags = if export { vec!["--export-dynamic"] } else { Vec::new() };
                let mut native = "native.o".to_owned();
                if archived {
                    native = g.archive("unused.a", "native.o");
                    flags.extend(["-u", "nativemarker"]);
                }
                let objects =
                    if reverse { [entry.as_str(), &native, "ir.o"] } else { [entry.as_str(), "ir.o", &native] };
                let outcomes: Vec<_> = [true, false]
                    .map(|reference| {
                        let result = g.link(lld, &objects, &flags, "out", reference);
                        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
                        assert_eq!(g.links.exit_code("out"), Some(42));
                        let elf = Image::read(&g.links.path("out"));
                        let symbol = elf.symbol_records(false)["foo"];
                        let payload = u32::from_le_bytes(elf.bytes_at(symbol.value, 4).try_into().unwrap());
                        assert_eq!(payload, if reverse { 32 } else { 31 }, "{key} {kind} {choice:?}");
                        (symbol.size, symbol.kind, symbol.bind, elf.symbol_others()["foo"], payload)
                    })
                    .into();
                assert_eq!(outcomes[0], outcomes[1], "{key} {kind} {choice:?}");
            }
        }
    }
}

#[test]
fn distinct_ir_keys_do_not_waive_strong_duplicates() {
    let Some(g) = Groups::new() else { return };
    for choice in product(4) {
        let [same, native, reverse, lld] = choice[..] else { unreachable!() };
        let text = format!("{LAYOUT}$sig0 = comdat any\n@foo = global i32 31, comdat($sig0), align 4\n");
        g.links.write("ir.ll", &text);
        g.links.tool("llvm-as", &["ir.ll", "-o", "ir.o"]);
        let key = if same { "sig0" } else { "sig1" };
        let other = if native {
            g.links.obj(
                "other",
                &format!(".section .data.foo,\"awG\",@progbits,{key},comdat\n.globl foo\n.type foo,@object\nfoo:.long 32\n.size foo,4\n"),
            )
        } else {
            g.links.write("other.ll", &text.replace("$sig0", &format!("${key}")).replace("i32 31", "i32 32"));
            g.links.tool("llvm-as", &["other.ll", "-o", "other.o"]);
            "other.o".to_owned()
        };
        let objects = if reverse { [g.entry.as_str(), &other, "ir.o"] } else { [g.entry.as_str(), "ir.o", &other] };
        for muldefs in [false, true] {
            let options: &[&str] = if muldefs { &["--allow-multiple-definition"] } else { &[] };
            let outcomes: Vec<_> = [true, false]
                .map(|reference| {
                    let result = g.link(lld, &objects, options, "out", reference);
                    if !result.status.success() {
                        assert!(String::from_utf8_lossy(&result.stderr).contains("foo"));
                    }
                    g.exit(&result)
                })
                .into();
            assert_eq!(outcomes[0], outcomes[1], "{choice:?} {muldefs}");
        }
    }
}

#[test]
fn partial_links_and_warm_links_keep_the_group_owner() {
    let Some(g) = Groups::new() else { return };
    for lld in [false, true] {
        for key in ["foo", "sig"] {
            for tail in [false, true] {
                g.inputs(key, "u", false, false);
                let objects =
                    [&[g.entry.as_str(), "ir.o", "native.o"][..], if tail { &["tail.o"] } else { &[] }].concat();
                let expected = if tail { 33 } else { 31 };
                for reference in [true, false] {
                    let flags = [&["-r"][..], &MARKERS].concat();
                    let result = g.link(lld, &objects, &flags, "first.o", reference);
                    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
                    let result = g.link(lld, &["first.o"], &["-r"], "second.o", false);
                    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
                    for consumer in [true, false] {
                        let result = g.link(lld, &["second.o"], &[], "out", consumer);
                        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
                        assert_eq!(g.observe("out").0, expected, "{lld} {key} {tail} {reference} {consumer}");
                    }
                }
                // Change only the IR key, alternating the winning group's eligibility.
                for changed in [key, "other", key] {
                    g.inputs(changed, "u", false, false);
                    g.native(key, "u");
                    let reference = g.link(lld, &objects, &MARKERS, "reference", true);
                    let success = reference.status.success();
                    let expected = success.then(|| g.observe("reference"));
                    g.links.incremental_pair(
                        &g.linker(lld, false),
                        &[&["--threads=1"][..], &MARKERS, &objects].concat(),
                        success,
                    );
                    if let Some(expected) = expected {
                        assert_eq!(g.observe("out"), expected, "{lld} {key} {tail} {changed}");
                    }
                }
            }
        }
    }
}
