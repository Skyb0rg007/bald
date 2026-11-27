//! Which of several providers of `foo` (absolute, weak, unique, global,
//! common, COMDAT, archived, partially linked or IR) a link selects, by its
//! symbol metadata, its payload and the exit status of running the image,
//! for bald against GNU ld 2.44 (with LLVMgold) and against LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, SHT_NOBITS};
use std::path::{Path, PathBuf};
use std::process::Output;

const SHN_ABS: u16 = 0xfff1;
const MIXED_GROUPS: &str = "Mixing groups with STB_WEAK and STB_GLOBAL";

/// `foo` in a linked image: size, type, binding, `st_other`, whether it is
/// absolute, and its payload (value if absolute, else its first word).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Foo {
    size: u64,
    kind: u8,
    bind: u8,
    other: u8,
    absolute: bool,
    payload: u64,
}

type Outcome = (bool, Option<Foo>);

struct Definitions {
    links: AsmLinks,
    plugin: String,
    entry: String,
    pairs: [[PathBuf; 2]; 2],
}

impl Definitions {
    fn new() -> Option<Self> {
        let links = AsmLinks::ready(&["llvm-ar", "llvm-config", "clang"], true)?;
        let plugin = format!("{}/LLVMgold.so", links.tool("llvm-config", &["--libdir"]).trim());
        if !Path::new(&plugin).is_file() {
            eprintln!("skipping: {plugin} missing");
            return None;
        }
        let entry = links.obj(
            "entry",
            ".text\n.globl _start\n_start:\nlea foo(%rip),%rdi; cmp $4096,%rdi; jb 1f\nmov (%rdi),%edi\n1: mov $60,%eax; syscall\n",
        );
        let pairs = links.pairs();
        Some(Definitions { links, plugin, entry, pairs })
    }

    /// `p<index>.o` providing `foo` as `kind`: `a<N>` absolute N, `c` common,
    /// `w` weak, `u` unique, `g` global data (in a COMDAT group when
    /// `group`), each with `marker<index>`.
    fn provider(&self, kind: &str, index: usize, hidden: bool, group: bool) -> String {
        let mut body = if let Some(value) = kind.strip_prefix('a') {
            format!(".globl foo\n.set foo,{value}\n.type foo,@object\n.size foo,4\n")
        } else if kind == "c" {
            format!(".comm foo,{},{}\n", 8 + index * 4, 8 << index)
        } else {
            let section = if group { ".section .data.foo,\"awG\",@progbits,group,comdat" } else { ".data" };
            let mut body =
                format!("{section}\n.globl foo\n.type foo,@object\nfoo: .long {}\n.size foo,4\n", 30 + index);
            body += match kind {
                "w" => ".weak foo\n",
                "u" => ".type foo,@gnu_unique_object\n",
                _ => "",
            };
            body
        };
        if hidden {
            body += ".hidden foo\n";
        }
        body += &format!(".data\n.globl marker{index}\nmarker{index}: .byte {index}\n");
        self.links.obj(&format!("p{index}"), &body)
    }

    fn archive(&self, name: &str, member: &str) -> String {
        let _ = std::fs::remove_file(self.links.path(name));
        self.links.tool("llvm-ar", &["rcs", name, member]);
        name.to_owned()
    }

    /// GNU ld 2.44 or bald, or LLD or bald as `ld.lld`.
    fn linker(&self, lld: bool, reference: bool) -> PathBuf {
        self.pairs[usize::from(lld)][usize::from(!reference)].clone()
    }

    fn link(&self, lld: bool, objects: &[&str], flags: &[&str], output: &str, reference: bool) -> Output {
        let bald: &[&str] = if reference { &[] } else { &["--threads=1"] };
        self.links.link_to(&self.linker(lld, reference), output, &[bald, flags, objects].concat(), false)
    }

    fn observe(&self, image: &str) -> Foo {
        let elf = Image::read(&self.links.path(image));
        let symbol = elf.symbol_record("foo");
        let absolute = symbol.shndx == SHN_ABS;
        let payload = if absolute {
            symbol.value
        } else if elf.sections[usize::from(symbol.shndx)].kind == SHT_NOBITS {
            0
        } else {
            u64::from(u32::from_le_bytes(elf.bytes_at(symbol.value, 4).try_into().unwrap()))
        };
        assert_eq!(self.links.exit_code(image), Some((payload & 255) as i32), "{image}");
        let other = elf.symbol_others()["foo"];
        Foo { size: symbol.size, kind: symbol.kind, bind: symbol.bind, other, absolute, payload }
    }

    /// Link with the reference (with LLVMgold when `plugin`) and with bald,
    /// and require the same outcome. LLD refuses mixed-binding COMDAT
    /// groups, and with `gnu_extension` the reference must fail naming
    /// `foo`; bald supports this GNU extension, so its selection is then
    /// checked against GNU ld with LLVMgold, binding aside.
    fn differential(&self, lld: bool, objects: &[&str], flags: &[&str], plugin: bool, gnu_extension: bool) -> Outcome {
        let mut results = Vec::new();
        let mut unsupported = false;
        for reference in [true, false] {
            let plugins: &[&str] = if reference && plugin { &["-plugin", &self.plugin] } else { &[] };
            let result = self.link(lld, objects, &[flags, plugins].concat(), "out", reference);
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert!(!stderr.contains("panicked"), "{stderr}");
            unsupported |= reference && stderr.contains(MIXED_GROUPS);
            if reference && gnu_extension {
                assert!(!result.status.success() && stderr.contains("foo"), "{stderr}");
                unsupported = true;
            }
            let success = result.status.success();
            results.push((success, success.then(|| self.observe("out"))));
        }
        if unsupported {
            let (success, Some(found)) = results[1] else { panic!("{objects:?} {flags:?}: bald failed") };
            let result = self.link(false, objects, &[flags, &["-plugin", &self.plugin]].concat(), "out", true);
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            let expected = self.observe("out");
            assert_eq!(Foo { bind: expected.bind, ..found }, expected, "{objects:?} {flags:?}");
            return (success, Some(found));
        }
        // GNU final executables retain hidden binding; Bald localizes it.
        if let [(true, Some(reference)), (true, Some(found))] = &mut results[..]
            && !lld
            && reference.other == 2
            && (found.bind, found.other) == (0, 2)
        {
            found.bind = reference.bind;
        }
        assert_eq!(results[0], results[1], "{lld} {objects:?} {flags:?}");
        results[1]
    }

    /// The link fails naming `foo` and each of `names`.
    fn fails_naming(&self, lld: bool, objects: &[&str], flags: &[&str], reference: bool, names: &[&str]) {
        let result = self.link(lld, objects, flags, "out", reference);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success(), "{objects:?} {flags:?}");
        for name in ["foo"].iter().chain(names) {
            assert!(stderr.contains(name), "{name}: {stderr}");
        }
    }
}

const MULTIPLE: &[&str] = &["--allow-multiple-definition"];

fn multiple(muldefs: bool) -> &'static [&'static str] {
    if muldefs { MULTIPLE } else { &[] }
}

/// Every ordered pair (or permutation) drawn from `items`, repeated.
fn product<T: Copy>(items: &[T], length: usize) -> Vec<Vec<T>> {
    (0..length).fold(vec![Vec::new()], |rows, _| {
        rows.iter().flat_map(|row| items.iter().map(move |&item| [&row[..], &[item]].concat())).collect()
    })
}

fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    (0..items.len())
        .flat_map(|index| {
            let mut rest = items.to_vec();
            let first = rest.remove(index);
            permutations(&rest).into_iter().map(move |tail| [vec![first.clone()], tail].concat())
        })
        .collect()
}

/// Equal zero and nonzero absolutes, unequal absolutes, and absolutes
/// against weak, global, unique and common representations in every order.
#[test]
fn absolute_definition_histories_select_like_the_references() {
    let Some(d) = Definitions::new() else { return };
    let mut histories = product(&["a0", "a17", "a19"], 3);
    for absolute in ["a0", "a17"] {
        for pair in product(&["w", "g", "u", "c"], 2) {
            let mut seen = Vec::new();
            for order in permutations(&[absolute, pair[0], pair[1]]) {
                if !seen.contains(&order) {
                    seen.push(order);
                }
            }
            histories.extend(seen);
        }
    }
    for history in histories {
        let providers: Vec<String> =
            history.iter().enumerate().map(|(index, kind)| d.provider(kind, index, false, false)).collect();
        let objects: Vec<&str> = [d.entry.as_str()].into_iter().chain(providers.iter().map(String::as_str)).collect();
        for (lld, muldefs) in [(false, false), (false, true), (true, false), (true, true)] {
            d.differential(lld, &objects, multiple(muldefs), false, false);
        }
    }
}

#[test]
fn archived_grouped_and_partially_linked_histories_select_like_the_references() {
    let Some(d) = Definitions::new() else { return };
    let histories =
        [["w", "c", "u"], ["w", "u", "g"], ["u", "w", "c"], ["g", "u", "w"], ["a17", "a17", "w"], ["c", "w", "g"]];
    for group in [false, true] {
        for history in histories {
            for lld in [false, true] {
                let providers: Vec<String> = history
                    .iter()
                    .enumerate()
                    .map(|(index, kind)| d.provider(kind, index, index == 1, group))
                    .collect();
                let archives: Vec<String> = providers
                    .iter()
                    .enumerate()
                    .map(|(index, provider)| d.archive(&format!("lib{index}.a"), provider))
                    .collect();
                let roots = ["--undefined=marker0", "--undefined=marker1", "--undefined=marker2"];
                for (archived, muldefs) in [(false, false), (false, true), (true, false), (true, true)] {
                    let inputs = if archived { &archives } else { &providers };
                    let objects: Vec<&str> =
                        [d.entry.as_str()].into_iter().chain(inputs.iter().map(String::as_str)).collect();
                    let flags = [&roots[..], multiple(muldefs)].concat();
                    let what = (group, history, lld, archived, muldefs);
                    d.differential(lld, &objects, &flags, false, false);
                    let partial_flags = [&["-r"][..], &flags].concat();
                    for producer in [true, false] {
                        let first = d.link(lld, &objects, &partial_flags, "partial.o", producer);
                        if !first.status.success() {
                            // A rejected partial history must also be rejected by the other producer.
                            let other = d.link(lld, &objects, &partial_flags, "other.o", !producer);
                            if !String::from_utf8_lossy(&first.stderr).contains(MIXED_GROUPS) {
                                assert!(!other.status.success(), "{what:?}");
                            }
                            continue;
                        }
                        let mut second = d.link(lld, &["partial.o"], &["-r"], "partial2.o", !producer);
                        if String::from_utf8_lossy(&second.stderr).contains(MIXED_GROUPS) {
                            second = d.link(lld, &["partial.o"], &["-r"], "partial2.o", false);
                        }
                        assert!(second.status.success(), "{what:?}: {}", String::from_utf8_lossy(&second.stderr));
                        d.differential(lld, &["partial2.o"], &flags, false, false);
                    }
                }
            }
        }
    }
}

#[test]
fn group_extraction_order_keeps_a_displaced_unique_definition() {
    let Some(d) = Definitions::new() else { return };
    let unique = d.provider("u", 0, false, false);
    let weak = d.links.obj(
        "p1",
        ".data\n.weak foo\n.type foo,@object\nfoo: .long 31\n.size foo,4\n.globl marker1\nmarker1: .quad marker0\n",
    );
    let tail = d.provider("g", 2, false, false);
    d.archive("archive0.a", &unique);
    d.archive("archive1.a", &weak);
    for lld in [false, true] {
        let objects = [d.entry.as_str(), "--start-group", "archive0.a", "archive1.a", "--end-group"];
        let with_tail = [&objects[..], &[tail.as_str()]].concat();
        let root = ["--undefined=marker1"];
        d.differential(lld, &objects, &root, false, false);
        d.differential(lld, &with_tail, &root, false, false);
        d.differential(lld, &with_tail, &[root[0], MULTIPLE[0]], false, false);
        for reference in [true, false] {
            d.fails_naming(lld, &with_tail, &root, reference, &["p0.o", "p2.o"]);
        }
    }
}

#[test]
fn warm_links_follow_binding_order_and_visibility_edits() {
    let Some(d) = Definitions::new() else { return };
    for lld in [false, true] {
        let bald = d.linker(lld, false);
        for (history, hidden, muldefs, workers) in [
            (["w", "c", "u"], false, false, 1),
            (["w", "u", "g"], true, true, 4),
            (["w", "u", "g"], true, false, 4),
            (["u", "c", "w"], false, false, 4),
            (["w", "c", "u"], false, false, 1),
        ] {
            let providers: Vec<String> = history
                .iter()
                .enumerate()
                .map(|(index, kind)| d.provider(kind, index, hidden && index == 1, false))
                .collect();
            let threads = format!("--threads={workers}");
            let args: Vec<&str> = [threads.as_str()]
                .into_iter()
                .chain(multiple(muldefs).iter().copied())
                .chain([d.entry.as_str()])
                .chain(providers.iter().map(String::as_str))
                .collect();
            let accepted = history != ["w", "u", "g"] || muldefs;
            d.links.incremental_pair(&bald, &args, accepted);
            if accepted {
                d.observe("out");
            }
            d.links.incremental_pair(&bald, &args, accepted);
        }
    }
}

#[test]
fn duplicate_diagnostics_name_the_losing_unique_definition() {
    let Some(d) = Definitions::new() else { return };
    let providers: Vec<String> =
        ["w", "u", "g"].iter().enumerate().map(|(index, kind)| d.provider(kind, index, false, false)).collect();
    let padding = d.links.obj("padding", ".text\n");
    let extras: Vec<String> = (0..257)
        .map(|index| {
            let name = format!("padding{index}.o");
            std::fs::copy(d.links.path(&padding), d.links.path(&name)).unwrap();
            name
        })
        .collect();
    let roots = ["--undefined=marker0", "--undefined=marker1", "--undefined=marker2"];
    for (archived, overflow) in [(false, false), (false, true), (true, false), (true, true)] {
        let members: Vec<String> = if archived {
            providers
                .iter()
                .enumerate()
                .map(|(index, provider)| d.archive(&format!("provider{index}.a"), provider))
                .collect()
        } else {
            providers.clone()
        };
        let mut inputs: Vec<&str> = if overflow { extras.iter().map(String::as_str).collect() } else { Vec::new() };
        inputs.push(&d.entry);
        inputs.extend(members.iter().map(String::as_str));
        for reference in [true, false] {
            d.fails_naming(true, &inputs, &roots, reference, &["p1.o", "p2.o"]);
        }
    }
}

/// Pinned LLD still counts discarded strong native definitions before its
/// LTO handshake, or removes the IR copy and later reports this ODR group
/// unsupported. GNU's complete filtering is the explicit Bald extension for
/// this exact case.
#[test]
fn a_discarded_native_comdat_member_cannot_preempt_ir() {
    let Some(d) = Definitions::new() else { return };
    let winner =
        d.links.obj("winning", ".section .text.winning,\"axG\",@progbits,sig,comdat\n.globl winning\nwinning: ret\n");
    d.links.write("ir.c", "int foo=31;");
    d.links.tool("clang", &["-flto", "-O0", "-c", "ir.c", "-o", "ir.o"]);
    for kind in ["u", "w", "g"] {
        for archived in [false, true] {
            for reverse in [false, true] {
                for lld in [false, true] {
                    for muldefs in [false, true] {
                        let binding = match kind {
                            "w" => ".weak foo\n",
                            "u" => ".type foo,@gnu_unique_object\n",
                            _ => "",
                        };
                        let loser = d.links.obj(
                            "losing",
                            &format!(
                                ".section .data.losing,\"awG\",@progbits,sig,comdat\n.globl foo\n.type foo,@object\nfoo:.long 32\n\
                                 .size foo,4\n{binding}.data\n.globl losing_marker\nlosing_marker:.byte 1\n"
                            ),
                        );
                        let mut native =
                            if reverse { vec![loser, winner.clone()] } else { vec![winner.clone(), loser] };
                        if archived {
                            native = native
                                .iter()
                                .enumerate()
                                .map(|(index, obj)| d.archive(&format!("group{index}.a"), obj))
                                .collect();
                        }
                        let flags =
                            [&["--undefined=winning", "--undefined=losing_marker"][..], multiple(muldefs)].concat();
                        let objects = [d.entry.as_str(), &native[0], &native[1], "ir.o"];
                        let extension = kind == "g" && !reverse && lld;
                        let outcome = d.differential(lld, &objects, &flags, !lld, extension);
                        if !reverse {
                            assert_eq!(outcome.1.map(|foo| foo.payload), Some(31), "{kind} {archived} {lld} {muldefs}");
                        }
                    }
                }
            }
        }
    }
}

/// Equal input offsets must never substitute for provider identity. Each
/// prefix order is followed by the same strong definition, whose hidden
/// metadata and payload are distinct from all provisional providers.
#[test]
fn unique_weak_and_ir_prefixes_at_equal_offsets_before_a_strong_definition() {
    let Some(d) = Definitions::new() else { return };
    for (thin, hidden) in [(false, false), (false, true), (true, false), (true, true)] {
        let visibility = if hidden { "__attribute__((visibility(\"hidden\"))) " } else { "" };
        d.links.write("permutation-ir.c", &format!("__attribute__((weak)) {visibility}int foo=42;"));
        let lto = if thin { "-flto=thin" } else { "-flto=full" };
        d.links.tool("clang", &[lto, "-O0", "-c", "permutation-ir.c", "-o", "permutation-ir.o"]);
        let weak = d.provider("w", 0, !hidden, false);
        let unique = d.provider("u", 1, hidden, false);
        let strong = d.provider("g", 3, !hidden, false);
        for object in [&weak, &unique, &strong] {
            assert_eq!(Image::read(&d.links.path(object)).symbol_record("foo").value, 0);
        }
        for prefix in permutations(&[weak.as_str(), &unique, "permutation-ir.o"]) {
            for (lld, muldefs) in [(false, false), (false, true), (true, false), (true, true)] {
                let objects = [&[d.entry.as_str()][..], &prefix[..], &[strong.as_str()]].concat();
                let flags = multiple(muldefs);
                let (success, found) = d.differential(lld, &objects, flags, !lld, false);
                if success {
                    // Muldefs and personality select independently; the
                    // reference above checked metadata and payload.
                    assert!([30, 31, 33, 42].contains(&found.unwrap().payload));
                } else if !muldefs {
                    for reference in [true, false] {
                        let plugins: &[&str] = if reference && !lld { &["-plugin", &d.plugin] } else { &[] };
                        d.fails_naming(lld, &objects, plugins, reference, &["p3.o"]);
                    }
                }
            }
        }
    }
}

/// All competing ELF definitions have input offset zero; distinct payloads
/// keep the winner's identity observable after IR is reintegrated, and the
/// IR selects as its native compilation does.
#[test]
fn ir_selects_like_its_native_compilation_across_visibility_and_archives() {
    let Some(d) = Definitions::new() else { return };
    for bits in 0..8 {
        let (thin, weak, hidden) = (bits & 4 != 0, bits & 2 != 0, bits & 1 != 0);
        let source = format!(
            "{}{}int foo=31; int marker1;",
            if weak { "__attribute__((weak)) " } else { "" },
            if hidden { "__attribute__((visibility(\"hidden\"))) " } else { "" }
        );
        d.links.write("ir.c", &source);
        d.links.tool("clang", &[if thin { "-flto=thin" } else { "-flto=full" }, "-O0", "-c", "ir.c", "-o", "ir.o"]);
        d.links.tool("clang", &["-O0", "-c", "ir.c", "-o", "ir-native.o"]);
        assert_eq!(Image::read(&d.links.path("ir-native.o")).symbol_record("foo").value, 0);
        d.archive("ir-native.a", "ir-native.o");
        let native = d.provider("w", 0, false, false);
        let unique = d.provider("u", 2, false, false);
        let strong = d.provider("g", 3, false, false);
        d.archive("ir.a", "ir.o");
        for (archived, reverse, muldefs, lld) in (0..16).map(|n| (n & 8 != 0, n & 4 != 0, n & 2 != 0, n & 1 != 0)) {
            let mut middle = [native.as_str(), if archived { "ir.a" } else { "ir.o" }, &unique];
            if reverse {
                middle.reverse();
            }
            let objects = [&[d.entry.as_str()][..], &middle[..], &[strong.as_str()]].concat();
            let flags = [&["--undefined=marker1"][..], multiple(muldefs)].concat();
            let ir = d.differential(lld, &objects, &flags, !lld, false);
            let equivalent: Vec<&str> = objects
                .iter()
                .map(|&object| match object {
                    "ir.a" => "ir-native.a",
                    "ir.o" => "ir-native.o",
                    other => other,
                })
                .collect();
            assert_eq!(
                ir,
                d.differential(lld, &equivalent, &flags, false, false),
                "{bits} {archived} {reverse} {muldefs} {lld}"
            );
        }
    }
}
