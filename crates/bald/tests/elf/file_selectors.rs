#![cfg(not(windows))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_elf::elf_harness::{assert_success, x86_64_host};
use bald_test_support_elf::elf_script::system_ld;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

struct Fixture {
    objects: Vec<PathBuf>,
    archives: Vec<PathBuf>,
    member: String,
    archive: String,
}

impl Fixture {
    fn new(t: &mut TestDir, elf32: bool, shape: usize, thin: bool) -> Self {
        let member = [
            "plain.o(fake.o)",
            "tail.o)",
            "part(paren).o",
            "δ.o))",
            "dir(paren)/leaf.o",
        ][shape];
        let archive = [
            "lib(left).a",
            "libplain.a",
            "dir(paren)/libnested.a",
            "libδ.a",
            "libnormal.a",
        ][shape];
        let mut objects = Vec::new();
        let mut archives = Vec::new();
        for (index, side) in ["left", "right"].iter().enumerate() {
            let seed = t.obj(&format!("seed-{elf32}-{shape}-{thin}-{side}.s"), &format!(
                ".text\n.globl root_{side}\nroot_{side}: ret\n.section .payload,\"aw\"\n.globl payload_{side}\npayload_{side}: .byte {}\n.comm common_{side},{},{}\n",
                17 + index * 17, 3 + index * 4, 4 + index * 4,
            ), if elf32 { &["-m32"] } else { &[] });
            let base = format!("case-{elf32}-{shape}-{thin}");
            let object = t.path(&format!(
                "{base}/objects/{}",
                if index == 0 { member } else { "right.o" }
            ));
            std::fs::create_dir_all(object.parent().unwrap()).unwrap();
            std::fs::copy(seed, &object).unwrap();
            let lib = t.path(&format!(
                "{base}/archives/{}",
                if index == 0 { archive } else { "other.a" }
            ));
            std::fs::create_dir_all(lib.parent().unwrap()).unwrap();
            assert_success(
                &Command::new("ar")
                    .arg(if thin { "rcsT" } else { "rcs" })
                    .arg(&lib)
                    .arg(&object)
                    .output()
                    .unwrap(),
            );
            objects.push(object);
            archives.push(lib);
        }
        Self {
            objects,
            archives,
            member: Path::new(member)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .into(),
            archive: Path::new(archive)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .into(),
        }
    }

    fn command(&self, tool: &Path, mode: &str, elf32: bool) -> Command {
        let mut c = Command::new(tool);
        if elf32 {
            c.args(["-m", "elf_i386"]);
        }
        c.args(["-e", "root_left", "-u", "root_left", "-u", "root_right"]);
        match mode {
            "objects" => {
                c.args(&self.objects);
            }
            "start-lib" if tool == bald_executable() => {
                c.arg("--start-lib").args(&self.objects).arg("--end-lib");
            }
            "start-lib" => {
                c.args(&self.objects);
            }
            "whole" | "thin-whole" => {
                c.arg("--whole-archive").args(&self.archives);
            }
            _ => {
                c.args(&self.archives);
            }
        }
        c
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Header {
    name: String,
    kind: u64,
    flags: u64,
    address: u64,
    size: u64,
    align: u64,
    payload: Vec<u8>,
}

struct Elf {
    bytes: Vec<u8>,
    elf32: bool,
    sections: usize,
    stride: usize,
    count: usize,
    strings: usize,
}

impl Elf {
    fn read(path: &Path) -> Self {
        let bytes = std::fs::read(path).unwrap();
        let elf32 = bytes[4] == 1;
        let word = |offset, width| Self::word_at(&bytes, offset, width) as usize;
        let sections = word(if elf32 { 32 } else { 40 }, if elf32 { 4 } else { 8 });
        let stride = word(if elf32 { 46 } else { 58 }, 2);
        let count = word(if elf32 { 48 } else { 60 }, 2);
        let names = word(if elf32 { 50 } else { 62 }, 2);
        let strings = word(
            sections + stride * names + if elf32 { 16 } else { 24 },
            if elf32 { 4 } else { 8 },
        );
        Self {
            bytes,
            elf32,
            sections,
            stride,
            count,
            strings,
        }
    }

    fn word_at(bytes: &[u8], offset: usize, width: usize) -> u64 {
        bytes[offset..offset + width]
            .iter()
            .enumerate()
            .fold(0, |n, (i, byte)| n | (u64::from(*byte) << (i * 8)))
    }

    fn field(&self, index: usize, offset32: usize, offset64: usize) -> u64 {
        Self::word_at(
            &self.bytes,
            self.sections + index * self.stride + if self.elf32 { offset32 } else { offset64 },
            if self.elf32 { 4 } else { 8 },
        )
    }

    fn string(&self, offset: usize) -> String {
        let bytes = &self.bytes[offset..];
        String::from_utf8(bytes[..bytes.iter().position(|&b| b == 0).unwrap()].to_vec()).unwrap()
    }

    fn name(&self, index: usize) -> String {
        self.string(
            self.strings
                + Self::word_at(&self.bytes, self.sections + index * self.stride, 4) as usize,
        )
    }

    fn selected(&self) -> Vec<Header> {
        (0..self.count)
            .filter_map(|index| {
                let name = self.name(index);
                if !matches!(name.as_str(), ".pick" | ".rest") {
                    return None;
                }
                let kind = Self::word_at(&self.bytes, self.sections + index * self.stride + 4, 4);
                let size = self.field(index, 20, 32);
                let offset = self.field(index, 16, 24) as usize;
                Some(Header {
                    name,
                    kind,
                    flags: self.field(index, 8, 8),
                    address: self.field(index, 12, 16),
                    size,
                    align: self.field(index, 32, 48),
                    payload: if kind == 8 {
                        vec![]
                    } else {
                        self.bytes[offset..offset + size as usize].to_vec()
                    },
                })
            })
            .collect()
    }

    fn symbols(&self, dynamic: bool) -> BTreeMap<String, (u64, String)> {
        let index = (0..self.count)
            .find(|&index| self.name(index) == if dynamic { ".dynsym" } else { ".symtab" });
        let Some(index) = index else {
            return BTreeMap::new();
        };
        let strings = Self::word_at(
            &self.bytes,
            self.sections + index * self.stride + if self.elf32 { 24 } else { 40 },
            4,
        ) as usize;
        let strings = self.field(strings, 16, 24) as usize;
        let begin = self.field(index, 16, 24) as usize;
        let size = self.field(index, 20, 32) as usize;
        let stride = if self.elf32 { 16 } else { 24 };
        (begin..begin + size)
            .step_by(stride)
            .filter_map(|offset| {
                let name = self.string(strings + Self::word_at(&self.bytes, offset, 4) as usize);
                if !name.starts_with("common_")
                    && !name.starts_with("payload_")
                    && !name.starts_with("root_")
                {
                    return None;
                }
                let shndx = Self::word_at(&self.bytes, offset + if self.elf32 { 14 } else { 6 }, 2)
                    as usize;
                let section = if shndx < self.count {
                    self.name(shndx)
                } else {
                    format!("reserved-{shndx}")
                };
                Some((
                    name,
                    (
                        Self::word_at(
                            &self.bytes,
                            offset + if self.elf32 { 4 } else { 8 },
                            if self.elf32 { 4 } else { 8 },
                        ),
                        section,
                    ),
                ))
            })
            .collect()
    }
}

#[test]
fn file_exclusions_use_source_identity_for_sections_commons_and_generated_notes() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let mut cases = 0;
    for (elf32, mode, shape) in input_cases() {
        let f = Fixture::new(&mut t, elf32, shape, mode.starts_with("thin"));
        let selectors = [
            "fake.o".into(),
            f.member.clone(),
            f.archive.clone(),
            format!("{}:{}", f.archive, f.member),
            format!("*:{}", f.member),
            format!("{}:*", f.archive),
            format!("{}({})", f.archive, f.member),
            format!("{}:*{}", f.archives[0].display(), f.member),
            f.objects[0].display().to_string(),
        ];
        for selector in selectors {
            for partial in [false, true] {
                for build_id in [false, true] {
                    let script = t.path("selector.ld");
                    std::fs::write(&script, format!("SECTIONS {{ .text 0x8000 : {{ *(.text) }} .pick 0x9000 : {{ BYTE(0x5a); *(EXCLUDE_FILE (\"{selector}\") .payload .note.gnu.build-id COMMON) }} .rest : {{ BYTE(0x6b); *(.payload .note.gnu.build-id COMMON) }} /DISCARD/ : {{ *(.data .bss) }} }}")).unwrap();
                    let mut images = Vec::new();
                    for (tool, label) in [(Path::new(ld), "gnu"), (&bald_executable(), "bald")] {
                        let output = t.path(&format!("result-{label}"));
                        let mut c = f.command(tool, mode, elf32);
                        c.arg("-T").arg(&script).arg("-o").arg(&output);
                        if partial {
                            c.args(["-r", "-d"]);
                        }
                        if build_id {
                            c.arg("--build-id=0x01020304");
                        }
                        assert_success(&c.output().unwrap());
                        images.push(Elf::read(&output));
                    }
                    let context = format!(
                        "{elf32} {mode} {shape} {selector} partial={partial} build-id={build_id}"
                    );
                    assert_eq!(images[1].selected(), images[0].selected(), "{context}");
                    assert_eq!(
                        images[1].symbols(false),
                        images[0].symbols(false),
                        "{context}"
                    );
                    cases += 1;
                }
            }
        }
    }

    assert_eq!(cases, 2160);
}

#[test]
fn archive_qualified_selectors_apply_to_keep_discard_noload_and_constraints() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let mut cases = 0;
    for (elf32, mode, shape) in input_cases() {
        let f = Fixture::new(&mut t, elf32, shape, mode.starts_with("thin"));
        for selector in [
            format!("*{}:*{}", f.archive, f.member),
            format!("*:*{}", f.member),
            format!("*{}:*", f.archive),
            format!("*{}({})", f.archive, f.member),
        ] {
            for action in ["keep", "discard", "noload", "constraint"] {
                let (prefix, kind, body) = match action {
                    "keep" => (
                        String::new(),
                        "",
                        format!("KEEP(\"{selector}\"(.payload COMMON))"),
                    ),
                    "discard" => (
                        format!("/DISCARD/ : {{ \"{selector}\"(.payload COMMON) }}"),
                        "",
                        String::new(),
                    ),
                    "noload" => (
                        String::new(),
                        "(NOLOAD)",
                        format!("\"{selector}\"(.payload COMMON)"),
                    ),
                    _ => (
                        String::new(),
                        "",
                        format!("\"{selector}\"(.payload COMMON)"),
                    ),
                };
                let constraint = if action == "constraint" {
                    "ONLY_IF_RW"
                } else {
                    ""
                };
                let script = t.path("qualified.ld");
                std::fs::write(&script, format!("SECTIONS {{ .text 0x8000 : {{ *(.text) }} {prefix} .pick 0x9000 {kind} : {constraint} {{ BYTE(0x5a); {body} }} .rest : {{ BYTE(0x6b); *(.payload COMMON) }} /DISCARD/ : {{ *(.data .bss) }} }}")).unwrap();
                let mut images = Vec::new();
                for (tool, label) in [(Path::new(ld), "gnu"), (&bald_executable(), "bald")] {
                    let output = t.path(&format!("result-{label}"));
                    let mut c = f.command(tool, mode, elf32);
                    c.arg("-T").arg(&script).arg("-o").arg(&output);
                    if action == "keep" {
                        c.arg("--gc-sections");
                    }
                    assert_success(&c.output().unwrap());
                    images.push(Elf::read(&output));
                }
                let context = format!("{elf32} {mode} {shape} {selector} {action}");
                assert_eq!(images[1].selected(), images[0].selected(), "{context}");
                assert_eq!(
                    images[1].symbols(false),
                    images[0].symbols(false),
                    "{context}"
                );
                cases += 1;
            }
        }
    }

    assert_eq!(cases, 960);
}

#[test]
fn exclude_libs_matches_real_archive_basenames_without_search_aliases() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let mut cases = 0;
    for (elf32, mode, shape) in input_cases() {
        let f = Fixture::new(&mut t, elf32, shape, mode.starts_with("thin"));
        for exclusion in [
            "ALL".into(),
            f.archive.clone(),
            "normal".into(),
            "normal.a".into(),
            f.archives[0].to_str().unwrap().into(),
            "other.a".into(),
        ] {
            for shared in [false, true] {
                let mut exports = Vec::new();
                for (tool, label) in [(Path::new(ld), "gnu"), (&bald_executable(), "bald")] {
                    let output = t.path(&format!("result-{label}"));
                    let mut c = f.command(tool, mode, elf32);
                    c.arg("-o")
                        .arg(&output)
                        .arg(format!("--exclude-libs={exclusion}"));
                    if shared {
                        c.arg("-shared");
                    } else {
                        c.args(["-pie", "--export-dynamic"]);
                    }
                    assert_success(&c.output().unwrap());
                    exports.push(
                        Elf::read(&output)
                            .symbols(true)
                            .into_keys()
                            .collect::<BTreeSet<_>>(),
                    );
                }
                assert_eq!(
                    exports[1], exports[0],
                    "{elf32} {mode} {shape} {exclusion} shared={shared}"
                );
                cases += 1;
            }
        }
    }

    assert_eq!(cases, 720);
}

#[test]
fn common_gc_marks_input_blocks_from_live_references_and_named_roots() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let mut cases = 0;
    for elf32 in [false, true] {
        let pointer = if elf32 { ".long" } else { ".quad" };
        let left = t.obj(&format!("gc-left-{elf32}.s"), &format!(
            ".section .text.root,\"ax\"\n.globl root_left\nroot_left: {pointer} common_live\n.section .text.dead,\"ax\"\n.globl root_dead\nroot_dead: {pointer} common_dead\n.comm common_live,3,4\n.comm common_dead,7,8\n.comm common_script,2,2\n"
        ), if elf32 { &["-m32"] } else { &[] });
        let right = t.obj(
            &format!("gc-right-{elf32}.s"),
            ".comm common_other,9,16\n.comm common_named,5,4\n",
            if elf32 { &["-m32"] } else { &[] },
        );
        for mode in [
            "objects",
            "start-lib",
            "archive",
            "whole",
            "thin",
            "thin-whole",
        ] {
            let inputs: Vec<_> = if matches!(mode, "objects" | "start-lib") {
                vec![left.clone(), right.clone()]
            } else {
                [&left, &right]
                    .iter()
                    .enumerate()
                    .map(|(i, object)| {
                        let archive = t.path(&format!("gc-{elf32}-{mode}-{i}.a"));
                        assert_success(
                            &Command::new("ar")
                                .arg(if mode.starts_with("thin") {
                                    "rcsT"
                                } else {
                                    "rcs"
                                })
                                .arg(&archive)
                                .arg(object)
                                .output()
                                .unwrap(),
                        );
                        archive
                    })
                    .collect()
            };
            for named in [false, true] {
                for script_root in [false, true] {
                    for keep in [false, true] {
                        let script = t.path("common-gc.ld");
                        let common = if keep { "KEEP(*(COMMON))" } else { "*(COMMON)" };
                        let assignment = if script_root {
                            "read_common = common_script;"
                        } else {
                            ""
                        };
                        std::fs::write(&script, format!("SECTIONS {{ .text 0x8000 : {{ *(.text*) }} .bss 0x9000 : {{ {common} }} {assignment} }}")).unwrap();
                        let mut symbols = Vec::new();
                        for (tool, label) in [(Path::new(ld), "gnu"), (&bald_executable(), "bald")]
                        {
                            let output = t.path(&format!("gc-result-{label}"));
                            let mut c = Command::new(tool);
                            if elf32 {
                                c.args(["-m", "elf_i386"]);
                            }
                            c.args(["--gc-sections", "-e", "root_left", "-u", "root_left"])
                                .arg("-T")
                                .arg(&script)
                                .arg("-o")
                                .arg(&output);
                            if named {
                                c.args(["-u", "common_named"]);
                            }
                            if mode == "start-lib" && label == "bald" {
                                c.arg("--start-lib");
                            }
                            if matches!(mode, "whole" | "thin-whole") {
                                c.arg("--whole-archive");
                            }
                            if mode == "start-lib" && label == "gnu" && !named {
                                c.arg(&inputs[0]);
                            } else {
                                c.args(&inputs);
                            }
                            if mode == "start-lib" && label == "bald" {
                                c.arg("--end-lib");
                            }
                            assert_success(&c.output().unwrap());
                            symbols.push(
                                Elf::read(&output)
                                    .symbols(false)
                                    .into_iter()
                                    .map(|(name, (_, section))| (name, section))
                                    .collect::<BTreeMap<_, _>>(),
                            );
                        }
                        assert_eq!(
                            symbols[1], symbols[0],
                            "{elf32} {mode} named={named} script={script_root} keep={keep}"
                        );
                        cases += 1;
                    }
                }
            }
        }
    }
    assert_eq!(cases, 96);
}

#[test]
fn partial_script_header_order_preserves_section_symbol_relocations_when_relinked() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    for elf32 in [false, true] {
        let pointer = if elf32 { ".long" } else { ".quad" };
        let object = t.obj(&format!("header-order-{elf32}.s"), &format!(
            ".section .second,\"aw\"\n.globl root_left\nroot_left: {pointer} .first\n.section .first,\"aw\"\n{pointer} .second\n"
        ), if elf32 { &["-m32"] } else { &[] });
        let script = t.path("header-order.ld");
        std::fs::write(
            &script,
            "SECTIONS { .pick 0x9000 : { *(.first) } .rest 0x8000 : { *(.second) } }",
        )
        .unwrap();
        let mut final_images = Vec::new();
        let mut partial_headers = Vec::new();
        for (tool, label) in [(Path::new(ld), "gnu"), (&bald_executable(), "bald")] {
            let partial = t.path(&format!("header-order-{label}.o"));
            let mut c = Command::new(tool);
            if elf32 {
                c.args(["-m", "elf_i386"]);
            }
            assert_success(
                &c.arg("-r")
                    .arg("-T")
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(&partial)
                    .output()
                    .unwrap(),
            );
            partial_headers.push(Elf::read(&partial).selected());
            let image = t.path(&format!("header-order-{label}.out"));
            let mut c = Command::new(ld);
            if elf32 {
                c.args(["-m", "elf_i386"]);
            }
            let relink_script = t.path("relink.ld");
            std::fs::write(
                &relink_script,
                "SECTIONS { .pick 0x9000 : { *(.pick) } .rest 0x8000 : { *(.rest) } }",
            )
            .unwrap();
            assert_success(
                &c.arg("-e")
                    .arg("root_left")
                    .arg("-T")
                    .arg(&relink_script)
                    .arg(&partial)
                    .arg("-o")
                    .arg(&image)
                    .output()
                    .unwrap(),
            );
            final_images.push(Elf::read(&image));
        }
        assert_eq!(
            final_images[1].selected(),
            final_images[0].selected(),
            "ELF32={elf32}"
        );
        assert_eq!(partial_headers[1], partial_headers[0], "ELF32={elf32}");
        assert_eq!(
            final_images[1].symbols(false),
            final_images[0].symbols(false),
            "ELF32={elf32}"
        );
    }
}

#[test]
fn unquoted_archive_qualifications_parse_in_file_sort_and_exclusion_positions() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let mut cases = 0;
    for elf32 in [false, true] {
        for mode in [
            "objects",
            "start-lib",
            "archive",
            "whole",
            "thin",
            "thin-whole",
        ] {
            let f = Fixture::new(&mut t, elf32, 4, mode.starts_with("thin"));
            for body in [
                "*libnormal.a:*leaf.o(.payload)",
                "SORT(*libnormal.a:*leaf.o)(.payload)",
                "*(EXCLUDE_FILE(*libnormal.a:*leaf.o) .payload)",
            ] {
                let script = t.path("unquoted.ld");
                std::fs::write(&script, format!("SECTIONS {{ .text 0x8000 : {{ *(.text) }} .pick 0x9000 : {{ BYTE(0x5a); {body} }} .rest : {{ BYTE(0x6b); *(.payload COMMON) }} }}")).unwrap();
                let mut images = Vec::new();
                for (tool, label) in [(Path::new(ld), "gnu"), (&bald_executable(), "bald")] {
                    let output = t.path(&format!("unquoted-{label}"));
                    assert_success(
                        &f.command(tool, mode, elf32)
                            .arg("-T")
                            .arg(&script)
                            .arg("-o")
                            .arg(&output)
                            .output()
                            .unwrap(),
                    );
                    images.push(Elf::read(&output));
                }
                assert_eq!(
                    images[1].selected(),
                    images[0].selected(),
                    "{elf32} {mode} {body}"
                );
                assert_eq!(
                    images[1].symbols(false),
                    images[0].symbols(false),
                    "{elf32} {mode} {body}"
                );
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 36);
}

#[test]
fn excluded_archive_visibility_survives_strong_weak_and_common_merges() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let mut cases = 0;
    for elf32 in [false, true] {
        for outside in ["strong", "weak", "common"] {
            for inside in ["strong", "weak", "common"] {
                for referenced in [false, true] {
                    let definition = |kind: &str, size: usize| match kind {
                        "common" => format!(".comm payload_merged,{size},8\n"),
                        kind => format!(
                            ".data\n.{} payload_merged\npayload_merged: .long {size}\n",
                            if kind == "weak" { "weak" } else { "globl" }
                        ),
                    };
                    let pointer = if elf32 { ".long" } else { ".quad" };
                    let reference = if referenced {
                        format!(
                            ".section .data.ref,\"aw\"\n.globl root_pointer\nroot_pointer: {pointer} payload_merged\n"
                        )
                    } else {
                        String::new()
                    };
                    let object = t.obj(
                        &format!("merge-outside-{elf32}-{outside}-{inside}-{referenced}.s"),
                        &format!(
                            ".text\n.globl root_left\nroot_left: ret\n{}{reference}",
                            definition(outside, 3)
                        ),
                        if elf32 { &["-m32"] } else { &[] },
                    );
                    let member = t.obj(
                        &format!("merge-inside-{elf32}-{outside}-{inside}-{referenced}.s"),
                        &definition(inside, 7),
                        if elf32 { &["-m32"] } else { &[] },
                    );
                    let archive = t.path("libmerge.a");
                    // Recreate it: ar replaces only members with the same basename.
                    if archive.exists() {
                        std::fs::remove_file(&archive).unwrap();
                    }
                    assert_success(
                        &Command::new("ar")
                            .arg("rcs")
                            .arg(&archive)
                            .arg(&member)
                            .output()
                            .unwrap(),
                    );
                    for archive_first in [false, true] {
                        for gc in [false, true] {
                            let mut snapshots = Vec::new();
                            for (tool, label) in
                                [(Path::new(ld), "gnu"), (&bald_executable(), "bald")]
                            {
                                let output = t.path(&format!("merged-{label}"));
                                let mut c = Command::new(tool);
                                if elf32 {
                                    c.args(["-m", "elf_i386"]);
                                }
                                c.args([
                                    "-shared",
                                    "--allow-multiple-definition",
                                    "--exclude-libs=libmerge.a",
                                    "-e",
                                    "root_left",
                                    "-u",
                                    "root_left",
                                ])
                                .arg("-o")
                                .arg(&output);
                                if gc {
                                    c.arg("--gc-sections");
                                }
                                if archive_first {
                                    c.arg("--whole-archive")
                                        .arg(&archive)
                                        .arg("--no-whole-archive")
                                        .arg(&object);
                                } else {
                                    c.arg(&object).arg("--whole-archive").arg(&archive);
                                }
                                assert_success(&c.output().unwrap());
                                let image = Elf::read(&output);
                                snapshots.push((
                                    image.symbols(true).into_keys().collect::<BTreeSet<_>>(),
                                    image.symbols(false).contains_key("payload_merged"),
                                    bald_test_support_elf::elf_harness::readelf_ok(
                                        &["-rW"],
                                        &output,
                                    )
                                    .contains("payload_merged"),
                                ));
                            }
                            assert_eq!(
                                snapshots[1], snapshots[0],
                                "{elf32} {outside} {inside} ref={referenced} archive-first={archive_first} gc={gc}"
                            );
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 144);
}

#[test]
fn literal_file_selectors_load_missing_inputs_and_reuse_existing_input_modes() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        return;
    };
    let mut t = TestDir::new();
    let mut cases = 0;
    for elf32 in [false, true] {
        let f = Fixture::new(&mut t, elf32, 4, false);
        std::fs::copy(&f.objects[0], t.path("named.o")).unwrap();
        let library = t.path("named.a");
        if library.exists() {
            std::fs::remove_file(&library).unwrap();
        }
        assert_success(
            &Command::new("ar")
                .arg("rcs")
                .arg(&library)
                .args(&f.objects)
                .output()
                .unwrap(),
        );
        for archive in [false, true] {
            let filename = if archive { "named.a" } else { "named.o" };
            let script = t.path("literal.ld");
            std::fs::write(&script, format!("ENTRY(root_left) SECTIONS {{ .text 0x8000 : {{ {filename}(.text) }} .pick 0x9000 : {{ {filename}(.payload COMMON) }} }}")).unwrap();
            for whole in [false, true] {
                for supplied in ["none", "before", "after", "absolute"] {
                    for final_whole in [false, true] {
                        for deferred in [false, true] {
                            let mut results = Vec::new();
                            for (tool, label) in
                                [(Path::new(ld), "gnu"), (&bald_executable(), "bald")]
                            {
                                let output = t.path(&format!("literal-{label}"));
                                let mut c = Command::new(tool);
                                c.current_dir(t.path("."));
                                if elf32 {
                                    c.args(["-m", "elf_i386"]);
                                }
                                c.arg(if whole {
                                    "--whole-archive"
                                } else {
                                    "--no-whole-archive"
                                });
                                if supplied == "before" {
                                    c.arg(filename);
                                }
                                c.arg(if deferred { "-dT" } else { "-T" }).arg(&script).arg(
                                    if final_whole {
                                        "--whole-archive"
                                    } else {
                                        "--no-whole-archive"
                                    },
                                );
                                if supplied == "after" {
                                    c.arg(filename);
                                }
                                if supplied == "absolute" {
                                    c.arg(t.path(filename));
                                }
                                let result = c.arg("-o").arg(&output).output().unwrap();
                                if result.status.success() {
                                    let image = Elf::read(&output);
                                    results.push(Some((image.selected(), image.symbols(false))));
                                } else {
                                    assert!(
                                        String::from_utf8_lossy(&result.stderr)
                                            .contains("multiple definition")
                                            || String::from_utf8_lossy(&result.stderr)
                                                .contains("duplicate symbol"),
                                        "{label}: {}",
                                        String::from_utf8_lossy(&result.stderr)
                                    );
                                    results.push(None);
                                }
                            }
                            assert_eq!(
                                results[1], results[0],
                                "{elf32} archive={archive} whole={whole} {supplied} deferred={deferred}"
                            );
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 128);
}

#[test]
fn file_literals_and_archive_delimiters_follow_gnu_spelling() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else { return };
    let mut t = TestDir::new();
    let mut cases = 0;
    for elf32 in [false, true] {
        let f = Fixture::new(&mut t, elf32, 4, false);
        for (archive, member, selector) in [
            (None, r"weird\name.o", r"weird\name.o"),
            (None, "file?.o", r"file\?.o"),
            (None, "file[name.o", r"file\[name.o"),
            (None, "foo:bar.o", r"foo\:bar.o"),
            (Some(r"lib\name.a"), "member.o", r"lib\name.a:member.o"),
            (
                Some("libname.a"),
                r"weird\member.o",
                r"libname.a:weird\member.o",
            ),
            (Some("lib:foo.a"), "member.o", "lib:foo.a:member.o"),
            (
                Some("libname.a"),
                "part:member.o",
                "libname.a:part:member.o",
            ),
            (Some(r"lib\name.a"), "member.o", r"lib\name.a"),
        ] {
            let object = t.path(member);
            std::fs::copy(&f.objects[0], &object).unwrap();
            for thin in [false, true] {
                // GNU BFD cannot reopen thin members with literal backslashes.
                // Regular archives cover their selector spelling; retain Bald's
                // ability to read these otherwise valid thin members.
                if thin && (archive.is_none() || member.contains('\\')) {
                    continue;
                }
                let filename = archive.unwrap_or(member);
                if let Some(archive) = archive {
                    let path = t.path(archive);
                    if path.exists() {
                        std::fs::remove_file(&path).unwrap();
                    }
                    assert_success(
                        &Command::new("ar")
                            .current_dir(t.path("."))
                            .arg(if thin { "rcsT" } else { "rcs" })
                            .args([archive, member])
                            .output()
                            .unwrap(),
                    );
                }
                for quoted in [false, true] {
                    let pattern = if quoted {
                        format!("\"{selector}\"")
                    } else {
                        selector.into()
                    };
                    let script = t.path("spelling.ld");
                    std::fs::write(&script, format!("ENTRY(root_right) SECTIONS {{ .text 0x8000 : {{ *(.text) }} .pick 0x9000 : {{ {pattern}(.payload COMMON) }} .rest 0xa000 : {{ *(.payload COMMON) }} }}")).unwrap();
                    for supplied in [false, true] {
                        let mut results = Vec::new();
                        for (tool, label) in [(Path::new(ld), "gnu"), (&bald_executable(), "bald")]
                        {
                            let output = t.path(&format!("spelling-{label}"));
                            let mut c = Command::new(tool);
                            c.current_dir(t.path("."));
                            if elf32 {
                                c.args(["-m", "elf_i386"]);
                            }
                            c.arg(&f.objects[1])
                                .arg("-T")
                                .arg(&script)
                                .arg("--whole-archive");
                            if supplied {
                                c.arg(filename);
                            }
                            assert_success(&c.arg("-o").arg(&output).output().unwrap());
                            let image = Elf::read(&output);
                            results.push((image.selected(), image.symbols(false)));
                        }
                        assert_eq!(
                            results[1], results[0],
                            "{elf32} {filename:?} {pattern:?} thin={thin} supplied={supplied}"
                        );
                        cases += 1;
                    }
                }
            }
            std::fs::remove_file(object).unwrap();
        }
    }
    assert_eq!(cases, 104);
}

fn input_cases() -> impl Iterator<Item = (bool, &'static str, usize)> {
    [false, true].into_iter().flat_map(|elf32| {
        [
            "objects",
            "start-lib",
            "archive",
            "whole",
            "thin",
            "thin-whole",
        ]
        .into_iter()
        .flat_map(move |mode| (0..5).map(move |shape| (elf32, mode, shape)))
    })
}

/// `ar rcsT` over regular archives writes members named `/N:ORIGIN`: the
/// nested archive's path and its member's header offset there. They are
/// that member, as GNU ld reads them, not the whole nested archive.
#[test]
fn thin_archive_members_of_nested_archives_are_their_members() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let start = t.obj(
        "start.s",
        ".globl _start\n_start: call a\n mov %eax,%edi\n mov $60,%eax\n syscall\n",
        &[],
    );
    let a = t.obj("a.s", ".globl a\na: call b\n inc %eax\n ret\n", &[]);
    let b = t.obj("b.s", ".globl b\nb: mov $6,%eax\n ret\n", &[]);
    for (name, member) in [("liba.a", &a), ("libb.a", &b)] {
        let status = Command::new("ar")
            .arg("rcs")
            .arg(t.path(name))
            .arg(member)
            .status()
            .unwrap();
        assert!(status.success());
    }
    let nest = t.path("libnest.a");
    let status = Command::new("ar")
        .arg("rcsT")
        .arg(&nest)
        .arg(t.path("liba.a"))
        .arg(t.path("libb.a"))
        .status()
        .unwrap();
    assert!(status.success());
    let exe = t.path("out");
    let out = Command::new(bald_executable())
        .arg("-o")
        .arg(&exe)
        .arg(&start)
        .arg(&nest)
        .output()
        .unwrap();
    assert_success(&out);
    let ran = Command::new(&exe).status().unwrap();
    assert_eq!(ran.code(), Some(7));
}
