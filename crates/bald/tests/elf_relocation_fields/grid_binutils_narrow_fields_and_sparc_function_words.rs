#![cfg(target_os = "linux")]
//! Narrow s390x, SPARC and m68k fields and SPARC function words beside the
//! relocation grid's GNU binutils 2.44 (objects from its assemblers) and LLD.

use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_host_tools::reloc_grid_binutils;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::cell::Cell;
use std::path::PathBuf;
use std::process::{Command, Output};

const TARGETS: [(&str, &str, &str); 3] =
    [("s390x", "elf64_s390", "br %r14"), ("sparc64", "elf64_sparc", "retl\nnop"), ("m68k", "m68kelf", "rts")];

#[derive(Clone, Copy, Debug)]
enum Mode {
    Gnu,
    Lld,
    BaldGnu,
    BaldLld,
}

struct Grid {
    t: TestDir,
    tools: PathBuf,
    serial: Cell<u32>,
}

impl Grid {
    fn ready() -> Option<Self> {
        let tools = reloc_grid_binutils();
        for (arch, _, _) in TARGETS {
            for tool in ["as", "ld", "readelf", "objcopy"] {
                let path = tools.join(format!("usr/bin/{arch}-linux-gnu-{tool}"));
                if !path.exists() {
                    eprintln!("skipping: {} missing (scripts/reloc-grid/fetch-binutils.sh)", path.display());
                    return None;
                }
            }
        }
        Some(Self { t: TestDir::new(), tools, serial: Cell::new(0) })
    }

    fn next(&self, name: &str) -> String {
        self.serial.set(self.serial.get() + 1);
        self.t.path(&format!("{name}{}", self.serial.get())).to_str().unwrap().to_owned()
    }

    fn cross(&self, arch: &str, tool: &str) -> String {
        self.tools.join(format!("usr/bin/{arch}-linux-gnu-{tool}")).to_str().unwrap().to_owned()
    }

    fn run(&self, program: &str, args: &[&str]) -> Output {
        Command::new(program)
            .args(args)
            .current_dir(self.t.dir.path())
            .env("BALD_CACHE", "0")
            .env("LD_LIBRARY_PATH", self.tools.join("usr/lib/x86_64-linux-gnu"))
            .output()
            .unwrap_or_else(|error| panic!("{program}: {error}"))
    }

    fn ok(&self, program: &str, args: &[&str]) -> Output {
        let out = self.run(program, args);
        assert!(out.status.success(), "{program} {args:?}:\n{}", String::from_utf8_lossy(&out.stderr));
        out
    }

    fn obj(&self, arch: &str, source: &str) -> String {
        let input = self.next("input") + ".s";
        std::fs::write(&input, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
        let output = format!("{}.o", input.strip_suffix(".s").unwrap());
        let m68020: &[&str] = if arch == "m68k" { &["-m68020"] } else { &[] };
        self.ok(&self.cross(arch, "as"), &[m68020, &[&input, "-o", &output]].concat());
        output
    }

    /// Link `args` with `mode`'s linker, returning the output's path and the result.
    fn try_link(&self, arch: &str, mode: Mode, args: &[&str]) -> (String, Output) {
        let emulation = TARGETS.iter().find(|target| target.0 == arch).unwrap().1;
        let out = self.next("out");
        let (program, personality): (String, &[&str]) = match mode {
            Mode::Gnu => (self.cross(arch, "ld"), &[]),
            Mode::Lld => (reference_lld_path(Flavor::LdLld).to_str().unwrap().to_owned(), &[]),
            Mode::BaldGnu => (bald_as(self.t.dir.path(), "ld").to_str().unwrap().to_owned(), &["--personality=gnu"]),
            Mode::BaldLld => {
                (bald_as(self.t.dir.path(), "ld.lld").to_str().unwrap().to_owned(), &["--personality=lld"])
            }
        };
        let result = self.run(&program, &[personality, &["-m", emulation], args, &["-o", &out]].concat());
        (out, result)
    }

    fn link(&self, arch: &str, mode: Mode, args: &[&str]) -> String {
        let (out, result) = self.try_link(arch, mode, args);
        assert!(result.status.success(), "{mode:?} {args:?}:\n{}", String::from_utf8_lossy(&result.stderr));
        out
    }

    fn read(&self, arch: &str, out: &str, flag: &str) -> String {
        String::from_utf8(self.ok(&self.cross(arch, "readelf"), &["-W", flag, out]).stdout).unwrap()
    }

    fn symbol_value(&self, arch: &str, out: &str, name: &str) -> u64 {
        self.read(arch, out, "-s")
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .find(|fields| fields.len() >= 8 && fields.last() == Some(&name))
            .map(|fields| u64::from_str_radix(fields[1], 16).unwrap())
            .unwrap_or_else(|| panic!("{name} missing from {out}"))
    }

    fn section(&self, arch: &str, out: &str, name: &str) -> Vec<u8> {
        let dump = self.next("bytes");
        self.ok(&self.cross(arch, "objcopy"), &["--dump-section", &format!("{name}={dump}"), out]);
        std::fs::read(dump).unwrap()
    }

    /// A GNU-linked shared library defining `v`, a function when `function`.
    fn dso(&self, arch: &str, protected: bool, function: bool) -> String {
        let start = TARGETS.iter().find(|target| target.0 == arch).unwrap().2;
        let (section, kind, body) =
            if function { (".text", "function", start) } else { (".data", "object", ".long 7,0") };
        let protected = if protected { ".protected v\n" } else { "" };
        let object =
            self.obj(arch, &format!("{section}\n.globl v\n{protected}.type v,@{kind}\n.size v,8\nv: {body}\n"));
        self.link(arch, Mode::Gnu, &["-shared", &object])
    }
}

fn start(arch: &str) -> String {
    let body = TARGETS.iter().find(|target| target.0 == arch).unwrap().2;
    format!(".text\n.globl _start\n_start: {body}\n")
}

/// s390x `R_390_8`/`16`/`32` fields at and past each end of GNU ld's
/// bitfield range link or fail as GNU ld 2.44 does in GNU mode, and as LLD
/// does in ld.lld mode.
#[test]
fn s390x_narrow_field_ranges_follow_each_reference() {
    let Some(g) = Grid::ready() else { return };
    let arch = "s390x";
    let zero = g.obj(arch, ".globl zero\nzero=0\n");
    for (reloc, width) in [("R_390_8", 8u32), ("R_390_16", 16), ("R_390_32", 32)] {
        for value in [-(1i64 << width), -(1 << (width - 1)) - 1, (1 << width) - 1, -(1 << width) - 1, 1 << width] {
            let source = format!("{}.data\n.reloc ., {reloc}, zero{value:+}\n.space {}\n", start(arch), width / 8);
            let object = g.obj(arch, &source);
            for (reference, bald) in [(Mode::Gnu, Mode::BaldGnu), (Mode::Lld, Mode::BaldLld)] {
                let expected = g.try_link(arch, reference, &["-static", &object, &zero]).1;
                let actual = g.try_link(arch, bald, &["-static", &object, &zero]).1;
                assert_eq!(
                    expected.status.success(),
                    actual.status.success(),
                    "{reloc} {value} {bald:?}:\n{}{}",
                    String::from_utf8_lossy(&expected.stderr),
                    String::from_utf8_lossy(&actual.stderr)
                );
            }
        }
    }
}

/// A narrow field's bytes, and the section after it, come out the same from
/// GNU ld 2.44 and bald's GNU mode, linked directly or through `-r`.
#[test]
fn narrow_fields_keep_sentinels_through_partial_links() {
    let Some(g) = Grid::ready() else { return };
    for (arch, reloc, width) in [
        ("s390x", "R_390_8", 8u32),
        ("s390x", "R_390_16", 16),
        ("sparc64", "R_SPARC_8", 8),
        ("sparc64", "R_SPARC_UA16", 16),
        ("m68k", "R_68K_8", 8),
        ("m68k", "R_68K_16", 16),
    ] {
        let zero = g.obj(arch, ".globl zero\nzero=0\n");
        for value in [-(1i64 << width), -1, (1 << width) - 1] {
            let object = g.obj(
                arch,
                &format!(
                    "{}.section .field,\"aw\",@progbits\n.reloc ., {reloc}, zero{value:+}\n.space {}\n\
                     .section .sentinel,\"aw\",@progbits\n.byte 0x12,0x34,0x56,0x78\n",
                    start(arch),
                    width / 8
                ),
            );
            let mut payloads = Vec::new();
            for mode in [Mode::Gnu, Mode::BaldGnu] {
                let partial = g.link(arch, mode, &["-r", &object]);
                for source in [&object, &partial] {
                    let out = g.link(arch, mode, &["-static", source, &zero]);
                    let field = g.section(arch, &out, ".field");
                    assert_eq!(field.len(), width as usize / 8, "{arch} {reloc} {value} {mode:?}");
                    assert_eq!(g.section(arch, &out, ".sentinel"), [0x12, 0x34, 0x56, 0x78], "{arch} {reloc} {value}");
                    payloads.push(field);
                }
            }
            assert!(payloads.iter().all(|field| *field == payloads[0]), "{arch} {reloc} {value}: {payloads:?}");
        }
    }
}

/// An `R_SPARC_64`/`UA64` word naming a shared library's function, under
/// `-z nocopyreloc -z notext`.
fn function_word(g: &Grid, unaligned: bool) -> (String, &'static str) {
    let record = if unaligned { "R_SPARC_UA64" } else { "R_SPARC_64" };
    let pad = if unaligned { ".byte 0\n" } else { "" };
    let source = format!(
        "{}.section .rodata,\"a\"\n.balign 8\n{pad}.globl w\nw:\n.reloc ., {record}, v+7\n.xword 0\n",
        start("sparc64")
    );
    (g.obj("sparc64", &source), record)
}

/// A word naming a protected library function is left to the loader as a
/// symbolic text relocation, with no PLT slot or copy, and `-z text`
/// refuses it. An instruction taking the protected address still needs a
/// canonical PLT address; allowing loader-filled words must not waive that
/// refusal. Ordinary functions retain GNU's canonical address, even though
/// an otherwise identical protected word is left for the loader.
#[test]
fn sparc64_nocopyreloc_function_words() {
    let Some(g) = Grid::ready() else { return };
    let arch = "sparc64";
    let dso = g.dso(arch, true, true);
    for pic in [false, true] {
        for unaligned in [false, true] {
            let what = format!("pic={pic} unaligned={unaligned}");
            let (object, record) = function_word(&g, unaligned);
            let output = if pic { "-pie" } else { "-no-pie" };
            let out = g.link(arch, Mode::BaldGnu, &[output, "-z", "nocopyreloc", "-z", "notext", &object, &dso]);
            let records = g.read(arch, &out, "-r");
            let place = format!("{:016x} ", g.symbol_value(arch, &out, "w"));
            assert!(
                records.lines().any(|line| line.starts_with(&place)
                    && line.split_whitespace().any(|field| field == record)
                    && line.ends_with(" v + 7")),
                "{what}:\n{records}"
            );
            assert!(!records.contains("JMP_SLOT") && !records.contains("COPY"), "{what}:\n{records}");
            assert_eq!(g.symbol_value(arch, &out, "v"), 0, "{what}");
            assert!(g.read(arch, &out, "-d").contains("(TEXTREL)"), "{what}");
            let text = g.try_link(arch, Mode::BaldGnu, &[output, "-z", "nocopyreloc", "-z", "text", &object, &dso]);
            assert!(!text.1.status.success(), "{what}");
        }
    }
    let direct = g.obj(arch, &format!("{}sethi %hi(v), %g1\n.section .rodata,\"a\"\n.xword v\n", start(arch)));
    let refused = g.try_link(arch, Mode::BaldGnu, &["-no-pie", "-z", "nocopyreloc", "-z", "notext", &direct, &dso]).1;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("cannot preempt symbol `v"));

    let plain_dso = g.dso(arch, false, true);
    for unaligned in [false, true] {
        for mode in [Mode::Gnu, Mode::BaldGnu] {
            let what = format!("unaligned={unaligned} {mode:?}");
            let (object, _) = function_word(&g, unaligned);
            let out = g.link(arch, mode, &["-no-pie", "-z", "nocopyreloc", "-z", "notext", &object, &plain_dso]);
            let records = g.read(arch, &out, "-r");
            let after = |line: &str, record: &str| {
                line.split_once(record).map(|(_, rest)| rest.split_whitespace().any(|field| field == "v"))
            };
            assert!(
                records
                    .lines()
                    .any(|line| line.split_once("R_SPARC_JMP_SLOT").is_some_and(|(_, rest)| rest.contains(" v + 0"))),
                "{what}:\n{records}"
            );
            assert!(
                !records
                    .lines()
                    .any(|line| after(line, "R_SPARC_64") == Some(true) || after(line, "R_SPARC_UA64") == Some(true)),
                "{what}:\n{records}"
            );
            let canonical = g.symbol_value(arch, &out, "v");
            assert_ne!(canonical, 0, "{what}");
            assert!(!g.read(arch, &out, "-d").contains("(TEXTREL)"), "{what}");
            let field = g.section(arch, &out, ".rodata")[usize::from(unaligned)..].to_vec();
            assert_eq!(field.len(), 8, "{what}");
            assert_eq!(u64::from_be_bytes(field.try_into().unwrap()), canonical + 7, "{what}");
        }
    }
}
