// D3: symbol metadata must survive script/--defsym substitution. These
// fixtures run through the Linux x86-64 dynamic loader.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::fs::make_file_link;
use bald_test_support_elf::elf_script::{symbol_value, system_ld};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";

struct Fixture {
    t: TestDir,
    main: PathBuf,
    library: PathBuf,
    call: PathBuf,
    canonical: PathBuf,
    bald_lld: PathBuf,
}

/// `valias`/`falias` read a library's data and function. The executable's
/// direct data reference gives `dvar` a COPY slot; `call` gives `dfunc` an
/// ordinary PLT entry and `canonical` a canonical (address-taken) one.
fn fixture() -> Option<Fixture> {
    if !elf_x86_64_host() || !Path::new(LOADER).exists() {
        eprintln!("skipping: x86-64 ELF host with {LOADER} required");
        return None;
    }
    let mut t = TestDir::new();
    let library_object = t.obj(
        "lib.s",
        ".text\n.globl dfunc\n.type dfunc,@function\ndfunc: mov $7, %eax\nret\n\
         .data\n.globl dvar\n.type dvar,@object\n.size dvar,4\ndvar: .long 7\n",
        &[],
    );
    let library = t.path("libd.so");
    output_ok(
        Command::new(bald_executable())
            .args(["-shared", "-soname", "libd.so", "-o"])
            .arg(&library)
            .arg(&library_object),
        "library",
    );
    let main = t.obj(
        "main.s",
        ".globl _start\n.text\n_start:\nmov valias(%rip), %edi\ncall falias\n\
         add %eax, %edi\nsub $7, %edi\nmov $60, %eax\nsyscall\n",
        &[],
    );
    let call = t.obj(
        "call.s",
        ".text\n.globl touch\ntouch: call dfunc\nmov dvar(%rip), %eax\nret\n",
        &[],
    );
    let canonical = t.obj(
        "canonical.s",
        ".text\n.globl touch\ntouch: movq $dfunc, %rax\nmov dvar(%rip), %eax\nret\n",
        &[],
    );
    let bald_lld = t.path("ld.lld");
    make_file_link(bald_executable(), &bald_lld).unwrap();
    Some(Fixture {
        t,
        main,
        library,
        call,
        canonical,
        bald_lld,
    })
}

impl Fixture {
    /// `script` is a positional script, or `--defsym` operands after `-`.
    fn link(&self, linker: &Path, name: &str, script: &str, extra: &Path) -> (PathBuf, Output) {
        let script_path = self.t.path(&format!("{name}.ld"));
        let mut flags = Vec::new();
        match script.strip_prefix('-') {
            Some(defsyms) => {
                for defsym in defsyms.split_whitespace() {
                    flags.extend(["--defsym".into(), defsym.into()]);
                }
            }
            None => {
                std::fs::write(&script_path, script).unwrap();
                flags.push(script_path.into_os_string());
            }
        }
        let out = self.t.path(name);
        let _ = std::fs::remove_file(&out);
        let output = Command::new(linker)
            .env("BALD_CACHE", "off")
            .args(["-dynamic-linker", LOADER, "-rpath"])
            .arg(self.t.dir.path())
            .arg("-o")
            .arg(&out)
            .args(flags)
            .args([&self.main, &self.library, extra])
            .output()
            .unwrap();
        (out, output)
    }

    /// The alias runs and has the substituted symbol's link-time address.
    fn assert_runs(&self, linker: &Path, name: &str, script: &str, extra: &Path) {
        let (out, output) = self.link(linker, name, script, extra);
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let status = Command::new(&out).status().unwrap();
        assert_eq!(status.code(), Some(7), "{name}");
        for (alias, target) in [("valias", "dvar"), ("falias", "dfunc")] {
            let value = symbol_value(&out, alias).filter(|&value| value != 0);
            assert!(value.is_some(), "{name}: {alias} has no address");
            // An ordinary PLT call target keeps a zero undefined value.
            if let Some(expected) = symbol_value(&out, target).filter(|&value| value != 0) {
                assert_eq!(value, Some(expected), "{name}: {alias}");
            }
        }
    }

    fn assert_rejects(&self, linker: &Path, name: &str, script: &str, extra: &Path, needle: &str) {
        let (out, output) = self.link(linker, name, script, extra);
        assert!(!output.status.success(), "{name} must be rejected");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(needle),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!out.exists(), "{name} published an image");
    }
}

/// GNU ld evaluates a script after dynamic sections are sized: a borrowed
/// definition is worth its COPY slot or PLT entry, through aliases and
/// PROVIDE/HIDDEN. LLD reads only definitions the link turned into its own
/// (COPY, canonical PLT) and rejects a function reached only by calls.
#[test]
fn script_aliases_read_borrowed_dso_definitions_link_time_storage() {
    let Some(f) = fixture() else {
        return;
    };
    let scripts = [
        ("plain", "valias = dvar; falias = dfunc;"),
        (
            "provide",
            "PROVIDE(valias = dvar); PROVIDE(falias = dfunc);",
        ),
        ("hidden", "HIDDEN(valias = dvar); HIDDEN(falias = dfunc);"),
        ("chain", "b = dvar; valias = b; c = dfunc; falias = c;"),
        ("offset", "valias = dvar + 0; falias = dfunc;"),
        ("defsym", "-valias=dvar falias=dfunc"),
        ("defsym-chain", "-b=dvar valias=b c=dfunc falias=c"),
    ];
    let mut gnu = vec![bald_executable()];
    gnu.extend(system_ld().map(PathBuf::from));
    for linker in &gnu {
        for (name, script) in scripts {
            for (kind, extra) in [("call", &f.call), ("canonical", &f.canonical)] {
                f.assert_runs(linker, &format!("gnu-{name}-{kind}"), script, extra);
            }
        }
    }
    for linker in [f.bald_lld.clone(), reference_lld_path(Flavor::LdLld)] {
        for (name, script) in scripts {
            f.assert_runs(&linker, &format!("lld-{name}"), script, &f.canonical);
            f.assert_rejects(
                &linker,
                &format!("lld-{name}-call"),
                script,
                &f.call,
                "dfunc",
            );
        }
    }
}

/// An import's COPY slot or PLT entry is its definition in this image, so
/// NOCROSSREFS owns it by that output section: GNU ld 2.44 and LLD both
/// prohibit a restricted reference to copied data in `.bss`; GNU also to
/// any PLT entry, LLD only to a canonical one. Unrestricted controls link.
#[test]
fn cross_references_own_imports_by_their_link_time_storage() {
    let Some(f) = fixture() else {
        return;
    };
    // Prohibited links name only the import; controls read it through an alias.
    let script = |restricted: &str, data: &str| {
        format!("NOCROSSREFS(.text {restricted})\nvalias = {data}; falias = touch;\n")
    };
    let mut linkers = vec![(bald_executable(), false)];
    linkers.extend(system_ld().map(|ld| (PathBuf::from(ld), false)));
    linkers.push((f.bald_lld.clone(), true));
    linkers.push((reference_lld_path(Flavor::LdLld), true));
    for (linker, lld) in &linkers {
        for (kind, extra) in [("call", &f.call), ("canonical", &f.canonical)] {
            let prohibited_plt = !lld || kind == "canonical";
            for (restricted, prohibited, symbol) in [
                (".bss", true, "dvar"),
                (".plt", prohibited_plt, "dfunc"),
                (".data", false, ""),
            ] {
                let name = format!("xref-{lld}-{kind}{restricted}");
                let script = script(restricted, if prohibited { "touch" } else { "dvar" });
                if prohibited {
                    f.assert_rejects(linker, &name, &script, extra, symbol);
                    continue;
                }
                let (out, output) = f.link(linker, &name, &script, extra);
                assert!(
                    output.status.success(),
                    "{name}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert_eq!(
                    Command::new(&out).status().unwrap().code(),
                    Some(7),
                    "{name}"
                );
            }
        }
    }
}

/// ICF substitutes one section's definitions for another's. LLD folds only
/// sections in one output section: a script that places identical code in
/// two output sections keeps both, with their addresses, symbols and
/// NOCROSSREFS ownership. Folding within one output section remains.
#[test]
fn icf_keeps_script_output_section_ownership() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF host required");
        return;
    }
    let mut t = TestDir::new();
    let source = ".globl _start\n.section .text._start,\"ax\"\n_start:\nlea f1(%rip), %rax\n\
         lea f2(%rip), %rcx\nsub %rcx, %rax\njz same\ncall f2\nmov %eax, %edi\n\
         mov $60, %eax\nsyscall\nsame:\nmov $99, %edi\nmov $60, %eax\nsyscall\n\
         .section .text.f1,\"ax\"\n.globl f1\n.type f1,@function\nf1: mov $7, %eax\nret\n\
         .section .text.f2,\"ax\"\n.globl f2\n.type f2,@function\nf2: mov $7, %eax\nret\n";
    // A mergeable string section makes ICF run the pre-layout classification,
    // whose matched output names separation reads; the plain object asks the
    // script directly.
    let objects = [
        ("direct", t.obj("icf.s", source, &[])),
        (
            "prescan",
            t.obj(
                "icf_merge.s",
                &format!("{source}.section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"x\"\n"),
                &[],
            ),
        ),
    ];
    let bald_lld = t.path("ld.lld");
    make_file_link(bald_executable(), &bald_lld).unwrap();
    let split = "SECTIONS {\n . = 0x400000 + SIZEOF_HEADERS;\n\
                 .text : { *(.text._start) *(.text.f1) }\n\
                 .other ALIGN(0x1000) : { *(.text.f2) }\n}\n";
    let same = "SECTIONS {\n . = 0x400000 + SIZEOF_HEADERS;\n\
                .text : { *(.text._start) *(.text.f1) *(.text.f2) }\n}\n";
    let cases = [
        ("split", split.to_string(), Some(7)),
        ("same", same.to_string(), Some(99)),
        ("xref", format!("NOCROSSREFS(.text .other)\n{split}"), None),
    ];
    for linker in [
        bald_executable(),
        bald_lld,
        reference_lld_path(Flavor::LdLld),
    ] {
        for ((name, script, expected), (route, object)) in cases
            .iter()
            .flat_map(|case| objects.iter().map(move |object| (case, object)))
        {
            let name = format!("{name}-{route}");
            let script_path = t.path(&format!("{name}.ld"));
            std::fs::write(&script_path, script).unwrap();
            let out = t.path(&format!("{name}.out"));
            let _ = std::fs::remove_file(&out);
            let output = Command::new(&linker)
                .env("BALD_CACHE", "off")
                .args(["--icf=all", "-e", "_start", "-T"])
                .arg(&script_path)
                .arg(object)
                .arg("-o")
                .arg(&out)
                .output()
                .unwrap();
            let context = format!("{} {name}", linker.display());
            match expected {
                Some(code) => {
                    assert!(
                        output.status.success(),
                        "{context}: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    let status = Command::new(&out).status().unwrap();
                    assert_eq!(status.code(), Some(*code), "{context}");
                }
                None => {
                    assert!(!output.status.success(), "{context} must be rejected");
                    assert!(!out.exists(), "{context} published an image");
                }
            }
        }
    }
}
