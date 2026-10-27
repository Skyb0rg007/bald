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

    fn assert_rejects(&self, linker: &Path, name: &str, script: &str, extra: &Path) {
        let (out, output) = self.link(linker, name, script, extra);
        assert!(!output.status.success(), "{name} must be rejected");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("dfunc"),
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
            f.assert_rejects(&linker, &format!("lld-{name}-call"), script, &f.call);
        }
    }
}
