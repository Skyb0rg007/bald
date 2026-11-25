//! PC-relative addresses of DSO functions must have process-wide identity.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Fixture {
    dir: tempfile::TempDir,
    target: &'static str,
}

impl Fixture {
    fn new(target: &'static str) -> Option<Self> {
        let fixture = Self { dir: tempfile::tempdir().unwrap(), target };
        let probe = fixture.compile("probe", ".text\n.long 0\n");
        if probe.is_ok_and(|out| out.status.success()) {
            Some(fixture)
        } else {
            eprintln!("skip: assembler unavailable for {target}");
            None
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn tool(&self, name: &str) -> Command {
        if let Some(root) = std::env::var_os("BALD_TEST_PC_REL_TOOLS") {
            let root = PathBuf::from(root);
            let path = root.join("usr/bin").join(name);
            if path.exists() {
                let mut command = Command::new(path);
                command.env("LD_LIBRARY_PATH", root.join("usr/lib/x86_64-linux-gnu"));
                return command;
            }
        }
        Command::new(name)
    }

    fn compile(&self, name: &str, source: &str) -> std::io::Result<Output> {
        let file = self.path(&format!("{name}.s"));
        std::fs::write(&file, source).unwrap();
        let mut compiler = if self.target.starts_with("sh4") {
            let mut command = self.tool("sh4-linux-gnu-as");
            command.arg("--isa=sh4");
            if self.target == "sh4eb" {
                command.arg("-big");
            }
            command
        } else if self.target == "m68k" {
            self.tool("m68k-linux-gnu-as")
        } else {
            let mut command = Command::new("clang");
            command.args([self.clang_target(), "-c".into()]);
            command
        };
        compiler.arg(file).arg("-o").arg(self.path(&format!("{name}.o"))).output()
    }

    fn clang_target(&self) -> String {
        if self.target == "armv7" {
            "--target=armv7-linux-gnueabihf".into()
        } else {
            format!("--target={}-linux-gnu", self.target)
        }
    }

    fn object(&self, name: &str, source: &str) -> PathBuf {
        let out = self.compile(name, source).unwrap();
        assert!(out.status.success(), "{out:?}");
        self.path(&format!("{name}.o"))
    }

    fn library(&self, object: &Path) -> PathBuf {
        let library = self.path("libprovider.so");
        let mut linker = if self.target.starts_with("sh4") {
            self.tool("sh4-linux-gnu-ld")
        } else if self.target == "m68k" {
            self.tool("m68k-linux-gnu-ld")
        } else {
            reference_lld(Flavor::LdLld)
        };
        if self.target == "sh4eb" {
            linker.arg("-EB");
        }
        let out =
            linker.args(["-shared", "-soname", "libprovider.so"]).arg(object).arg("-o").arg(&library).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        library
    }

    fn link(&self, output: &str, object: &Path, library: &Path, flags: &[&str]) -> Output {
        Command::new(bald_executable())
            .args(["--no-fork", "--threads=1"])
            .args(flags)
            .arg(object)
            .arg(library)
            .arg("-o")
            .arg(self.path(output))
            .output()
            .unwrap()
    }

    fn published_address(&self, output: &str) -> u64 {
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &self.path(output));
        let row = symbols
            .lines()
            .find(|row| row.split_whitespace().last() == Some("func"))
            .unwrap_or_else(|| panic!("missing func in {symbols}"));
        assert!(row.contains("UND"), "{row}");
        u64::from_str_radix(row.split_whitespace().nth(1).unwrap(), 16).unwrap()
    }
}

const TARGETS: &[&str] =
    &["i386", "armv7", "loongarch32", "loongarch64", "s390x", "powerpc", "sparc64", "m68k", "sh4", "sh4eb"];

fn provider(target: &str, protected: bool) -> String {
    let kind = if target == "armv7" { "%function" } else { "@function" };
    format!(".text\n.globl func\n.type func,{kind}\n{}func:.long 0\n", if protected { ".protected func\n" } else { "" })
}

fn field(target: &str) -> &'static str {
    if target.starts_with("loongarch") { ".reloc .,R_LARCH_32_PCREL,func\n.long 0\n" } else { ".long func-.\n" }
}

#[test]
fn imported_relative_words_publish_a_canonical_address() {
    for &target in TARGETS {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        let library = t.library(&t.object("provider", &provider(target, false)));
        let object = t.object("client", &format!(".text\n.globl _start\n_start:\n{}", field(target)));
        for mode in ["--no-pie", "-pie"] {
            let out = t.link("exe", &object, &library, &[mode, "--no-dynamic-linker"]);
            if target == "armv7" && mode == "-pie" {
                assert!(!out.status.success(), "{out:?}");
                assert!(String::from_utf8_lossy(&out.stderr).contains("R_ARM_REL32"));
                continue;
            }
            if target == "i386" && mode == "-pie" {
                // A PIE's PLT entry jumps through %ebx: the loader fills
                // the word instead, a text relocation. GNU ld writes it
                // (DT_TEXTREL) unless `-z text` asks for the refusal.
                assert!(out.status.success(), "{out:?}");
                let text = ["-pie", "--no-dynamic-linker", "-z", "text"];
                let refused = t.link("exe", &object, &library, &text);
                assert!(!refused.status.success());
                assert!(String::from_utf8_lossy(&refused.stderr).contains("-z notext"));
                continue;
            }
            assert!(out.status.success(), "{target} {mode}: {out:?}");
            if matches!(target, "i386" | "armv7") || target.starts_with("sh4") && mode == "-pie" {
                // GNU ARM/i386 use an ordinary PLT. SH PIE leaves REL32
                // to the loader because its PIC PLT requires the caller's
                // r12, so none publishes a canonical address here.
                assert_eq!(t.published_address("exe"), 0, "{target} {mode}");
            } else {
                assert_ne!(t.published_address("exe"), 0, "{target} {mode}");
            }
            // The shared image cannot resolve an interposable relative word.
            // i386 has a dynamic R_386_PC32 for it: GNU ld writes that text
            // relocation (DT_TEXTREL) and refuses only under `-z text`.
            if target == "i386" {
                let shared = t.link("shared", &object, &library, &["-shared"]);
                assert!(shared.status.success(), "{shared:?}");
                let text = ["-shared", "-z", "text"];
                let refused = t.link("shared", &object, &library, &text);
                assert!(!refused.status.success(), "{refused:?}");
                continue;
            }
            let refused = t.link("shared", &object, &library, &["-shared"]);
            assert!(!refused.status.success(), "{target}: {refused:?}");
        }
    }
}

#[test]
fn sh4_pie_relative_function_words_keep_loader_addends() {
    for target in ["sh4", "sh4eb"] {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        let library = t.library(&t.object("provider", &provider(target, false)));
        let object = t.object("client", ".text\n.globl _start\n_start:.long func-.+7\n");
        let flags = ["-pie", "--no-dynamic-linker"];
        let out = t.link("exe", &object, &library, &flags);
        assert!(out.status.success(), "{target}: {out:?}");
        assert_eq!(t.published_address("exe"), 0);
        let relocations = readelf_stdout(&["-r", "-W"], &t.path("exe"));
        assert!(relocations.lines().any(|row| row.contains("R_SH_REL32") && row.contains("func + 7")), "{relocations}");
        let dynamic = readelf_stdout(&["-d", "-W"], &t.path("exe"));
        assert!(dynamic.contains("TEXTREL"), "{dynamic}");
        let refused = t.link("refused", &object, &library, &["-pie", "--no-dynamic-linker", "-z", "text"]);
        assert!(!refused.status.success(), "{target}: {refused:?}");
        assert!(String::from_utf8_lossy(&refused.stderr).contains("R_SH_REL32"), "{refused:?}");
    }
}

#[test]
fn protected_relative_addresses_preserve_library_identity() {
    for &target in TARGETS {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        let library = t.library(&t.object("provider", &provider(target, true)));
        let object = t.object("client", &format!(".text\n.globl _start\n_start:\n{}", field(target)));
        for mode in ["--no-pie", "-pie"] {
            // GNU mode lets an i386 PIE's text relocation through by default.
            let flags: &[&str] = if target == "i386" && mode == "-pie" {
                &[mode, "--no-dynamic-linker", "-z", "text"]
            } else {
                &[mode, "--no-dynamic-linker"]
            };
            let out = t.link("exe", &object, &library, flags);
            if matches!(target, "i386" | "armv7") && mode == "--no-pie" {
                // These GNU relocations use an ordinary PLT entry, so they do
                // not publish a competing address for the protected function.
                assert!(out.status.success(), "{target} {mode}: {out:?}");
                assert!(out.stderr.is_empty(), "{target} {mode}: {out:?}");
                assert_eq!(t.published_address("exe"), 0, "{target} {mode}");
                let relocation = if target == "i386" { "R_386_JUMP_SLOT" } else { "R_ARM_JUMP_SLOT" };
                let relocations = readelf_stdout(&["-rW"], &t.path("exe"));
                assert!(
                    relocations.lines().any(|row| {
                        let fields: Vec<_> = row.split_whitespace().collect();
                        fields.get(2) == Some(&relocation) && fields.get(4) == Some(&"func")
                    }),
                    "{target} {mode}: {relocations}"
                );
                continue;
            }
            if target == "armv7" && mode == "-pie" {
                assert!(!out.status.success(), "{out:?}");
                assert!(String::from_utf8_lossy(&out.stderr).contains("R_ARM_REL32"));
                continue;
            }
            if target.starts_with("sh4") && mode == "-pie" {
                // The loader fills this relative word with the library's own
                // address. The PIC PLT cannot serve as a canonical address.
                assert!(out.status.success(), "{target} {mode}: {out:?}");
                assert!(out.stderr.is_empty(), "{target} {mode}: {out:?}");
                assert_eq!(t.published_address("exe"), 0);
                let relocations = readelf_stdout(&["-rW"], &t.path("exe"));
                assert!(
                    relocations.lines().any(|row| {
                        let fields: Vec<_> = row.split_whitespace().collect();
                        fields.get(2) == Some(&"R_SH_REL32") && fields.get(4) == Some(&"func")
                    }),
                    "{target} {mode}: {relocations}"
                );
                let dynamic = readelf_stdout(&["-dW"], &t.path("exe"));
                assert!(dynamic.contains("TEXTREL"), "{target} {mode}: {dynamic}");
                let refused = t.link("refused", &object, &library, &[mode, "--no-dynamic-linker", "-z", "text"]);
                assert!(!refused.status.success(), "{target} {mode}: {refused:?}");
                assert!(String::from_utf8_lossy(&refused.stderr).contains("R_SH_REL32"), "{refused:?}");
                continue;
            }
            // GNU ld accepts or warns on some of these backends. Bald's
            // protected-function contract deliberately refuses an implicit
            // canonical PLT address, which would differ from the DSO's.
            assert!(!out.status.success(), "{target} {mode}: {out:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("cannot preempt")
                    || stderr.contains("cannot be preempted")
                    || target == "i386" && mode == "-pie" && stderr.contains("-z notext"),
                "{out:?}"
            );
        }
    }
}

#[test]
fn conditional_branches_keep_ordinary_plt_entries() {
    for (target, relocations) in [
        ("powerpc", &["R_PPC_REL14", "R_PPC_REL14_BRTAKEN", "R_PPC_REL14_BRNTAKEN"][..]),
        ("sparc64", &["R_SPARC_WDISP16", "R_SPARC_WDISP19", "R_SPARC_WDISP22"][..]),
    ] {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        for protected in [false, true] {
            let library = t.library(&t.object("provider", &provider(target, protected)));
            for relocation in relocations {
                let instruction = if target == "powerpc" { "0x41820000" } else { "0" };
                let object = t.object(
                    "client",
                    &format!(".text\n.globl _start\n_start:\n.reloc .,{relocation},func\n.long {instruction}\n"),
                );
                for mode in ["--no-pie", "-pie"] {
                    let out = t.link("exe", &object, &library, &[mode, "--no-dynamic-linker"]);
                    assert!(out.status.success(), "{target} {relocation} {mode}: {out:?}");
                    assert_eq!(t.published_address("exe"), 0, "{target} {relocation} {mode}");
                }
            }
        }
    }
}

fn runtime(target: &'static str, client: &str, qemu: &str, loader: &str, default_root: &str, root_var: &str) {
    let Some(t) = Fixture::new(target) else {
        return;
    };
    let object = t.object("client", client);
    let library = if target == "sh4" {
        t.library(&t.object("provider", include_str!("../pcrel_canonical/provider-sh4.s")))
    } else {
        let source = t.path("provider.c");
        std::fs::write(&source, "int func(void) { return 42; }\nvoid *address(void) { return func; }\n").unwrap();
        let out = Command::new("clang")
            .args([t.clang_target(), "-fPIC".into(), "-c".into()])
            .arg(source)
            .arg("-o")
            .arg(t.path("provider.o"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        t.library(&t.path("provider.o"))
    };
    let root = std::env::var_os(root_var).map_or_else(|| PathBuf::from(default_root), PathBuf::from);
    for mode in ["--no-pie", "-pie"] {
        if target == "i386" && mode == "-pie" {
            continue; // Its PIC PLT requires the caller's EBX; canonical addresses are refused.
        }
        let flags = [mode, &format!("--dynamic-linker={loader}"), "-rpath", t.dir.path().to_str().unwrap()];
        let out = if target == "armv7" {
            // LLD supplies canonical addresses for REL32; GNU ARM uses an
            // ordinary fixed PLT and refuses this relocation in a PIE.
            Command::new(bald_executable())
                .args(["-flavor", "gnu", "--no-fork"])
                .args(flags)
                .arg(&object)
                .arg(&library)
                .arg("-o")
                .arg(t.path("exe"))
                .output()
                .unwrap()
        } else {
            t.link("exe", &object, &library, &flags)
        };
        assert!(out.status.success(), "{target} {mode}: {out:?}");
        if target == "sh4" && mode == "-pie" {
            assert_eq!(t.published_address("exe"), 0);
            assert!(readelf_stdout(&["-r", "-W"], &t.path("exe")).contains("R_SH_REL32"));
        } else {
            assert_ne!(t.published_address("exe"), 0);
        }
        if !root.join(loader.trim_start_matches('/')).exists() || !available(qemu) {
            eprintln!("skip runtime: {qemu} or {root:?}{loader} unavailable");
            continue;
        }
        for eager in [false, true] {
            let mut command = Command::new(qemu);
            command.env_remove("LD_BIND_NOW");
            if eager {
                command.args(["-E", "LD_BIND_NOW=1"]);
            }
            let out = command.arg("-L").arg(&root).arg(t.path("exe")).output().unwrap();
            assert_eq!(out.status.code(), Some(42), "{target} {mode} eager={eager}: {out:?}");
        }
    }
}

#[test]
fn i386_function_pointer_identity() {
    runtime(
        "i386",
        include_str!("../pcrel_canonical/i386.s"),
        "qemu-i386-static",
        "/lib/ld-linux.so.2",
        "/",
        "BALD_TEST_I386_SYSROOT",
    );
}

#[test]
fn arm_function_pointer_identity() {
    runtime(
        "armv7",
        include_str!("../pcrel_canonical/arm.s"),
        "qemu-arm-static",
        "/lib/ld-linux-armhf.so.3",
        "/usr/arm-linux-gnueabihf",
        "BALD_TEST_ARM_SYSROOT",
    );
}

#[test]
fn m68k_function_pointer_identity() {
    runtime(
        "m68k",
        include_str!("../pcrel_canonical/m68k.s"),
        "qemu-m68k-static",
        "/lib/ld.so.1",
        "/usr/m68k-linux-gnu",
        "BALD_TEST_M68K_SYSROOT",
    );
}

#[test]
fn sh4_callback_uses_the_canonical_plt_with_the_library_got_register() {
    runtime(
        "sh4",
        include_str!("../pcrel_canonical/sh4.s"),
        "qemu-sh4-static",
        "/lib/ld-linux.so.2",
        "/usr/sh4-linux-gnu",
        "BALD_TEST_SH4_SYSROOT",
    );
}
