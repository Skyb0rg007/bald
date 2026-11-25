#![cfg(target_os = "linux")]
//! Round-6 audit of bald's GNU-ld personality on x86-64 ELF (dynamic
//! linking options, symbol versioning, -z options, TLS, IFUNC), driven the
//! way gcc drives it (`gcc -B<dir with an ld symlink>`). Expected behaviour
//! is GNU ld 2.44's.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const GNU_LD_244: &str = "/opt/bald-test/binutils-2.44/bin/ld";

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn x86_64_tools() -> bool {
    let ok = cfg!(target_arch = "x86_64") && ["gcc", "readelf"].iter().all(|t| have(t));
    if !ok {
        eprintln!("skipping: needs an x86-64 host with gcc and readelf");
    }
    ok
}

/// A directory holding `linker` as `ld`, for `gcc -B`.
fn driver_dir(t: &TestDir, name: &str, linker: &Path) -> PathBuf {
    let dir = t.path(name);
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(linker, dir.join("ld")).expect("symlink linker");
    }
    dir
}

fn gcc_with(t: &TestDir, dir: &Path, args: &[&str]) -> Output {
    Command::new("gcc")
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .arg(format!("-B{}/", dir.display()))
        .args(args)
        .output()
        .expect("run gcc")
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("readelf").args(args).arg(image).output().expect("run readelf");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

/// `(address, size)` of the named section, if the image has one.
fn section(image: &Path, name: &str) -> Option<(u64, u64)> {
    readelf(&["-SW"], image).lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix('[')?.split_once(']')?.1;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        (fields.first() == Some(&name)).then(|| (hex(fields[2]), hex(fields[4])))
    })
}

/// The value of a dynamic tag, e.g. `JMPREL` or `PLTRELSZ`.
fn dynamic_tag(image: &Path, tag: &str) -> u64 {
    let out = readelf(&["-dW"], image);
    let line = out
        .lines()
        .find(|l| l.contains(&format!("({tag})")))
        .unwrap_or_else(|| panic!("no DT_{tag} in {}:\n{out}", image.display()));
    let value = line.split(')').nth(1).unwrap().split_whitespace().next().unwrap();
    if value.starts_with("0x") { hex(value) } else { value.parse().unwrap() }
}

/// Fedora's package-notes linker script (redhat-rpm-config, passed to every
/// package link as `-Wl,-dT,<script>` before binutils had
/// `--package-metadata`): one INSERT fragment adding `.note.package`.
const PACKAGE_NOTES: &str = r#"SECTIONS
{
    .note.package (READONLY) : ALIGN(4) {
        BYTE(0x04) BYTE(0x00) BYTE(0x00) BYTE(0x00) /* Length of Owner including NUL */
        BYTE(0x10) BYTE(0x00) BYTE(0x00) BYTE(0x00) /* Length of Value including NUL */
        BYTE(0x7e) BYTE(0x1a) BYTE(0xfe) BYTE(0xca) /* Note ID */
        BYTE(0x46) BYTE(0x44) BYTE(0x4f) BYTE(0x00) /* Owner: 'FDO\x00' */
        BYTE(0x7b) BYTE(0x22) BYTE(0x74) BYTE(0x79) /* Value: '{"ty' */
        BYTE(0x70) BYTE(0x65) BYTE(0x22) BYTE(0x3a) /* 'pe":' */
        BYTE(0x22) BYTE(0x72) BYTE(0x70) BYTE(0x6d) /* '"rpm' */
        BYTE(0x22) BYTE(0x7d) BYTE(0x00) BYTE(0x00) /* '"}\x00\x00' */
    }
}
INSERT AFTER .note.gnu.build-id;
"#;

/// Severity: wrong-output. Input: real-script:Fedora redhat-rpm-config
/// package-notes (`-Wl,-dT,…`; any `INSERT` fragment, e.g. `INSERT AFTER
/// .text`, does the same) with compiler-generated objects.
///
/// GNU ld 2.44 keeps the default script's separate `.rela.plt` output
/// section when an INSERT script is added: the JUMP_SLOT relocations sit in
/// a `.rela.plt` section (SHF_INFO_LINK to `.got.plt`) that starts at
/// DT_JMPREL and spans DT_PLTRELSZ, and `.rela.dyn` spans DT_RELASZ. Bald
/// does this without a script, but with any INSERT script it drops the
/// `.rela.plt` section header and widens `.rela.dyn` over the JUMP_SLOTs
/// (dynamic tags stay right, so ld.so is unaffected). Tools that find the
/// PLT relocations by section then misname every PLT stub: llvm-objdump
/// (LLVM 18 and 23) prints `call <.plt+0x10>` and no `<printf@plt>`
/// labels, perf's PLT symbol synthesis (which looks up `.rela.plt` by
/// name) finds nothing, and LLDB places every PLT trampoline symbol
/// (`printf`, `__cxa_finalize`) at the same wrong address, so stepping into
/// or breaking on PLT stubs fails. This looks like an over-reach of the
/// F1737/F2139 rule (a *full* script that does not describe `.rela.plt`
/// gets GNU's combreloc merge into `.rela.dyn`): an INSERT script augments
/// the default script, which does describe `.rela.plt`, so GNU keeps it
/// separate. Likely: the GNU default-script/INSERT
/// path that assigns the synthesized `.rela.plt` payload to an output
/// section (crates/bald-layout-script* / bald-output-dyn-tables).
#[test]
fn gnu_insert_script_keeps_a_separate_rela_plt_section() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("notes.ld"), PACKAGE_NOTES).unwrap();
    std::fs::write(t.path("main.c"), "#include <stdio.h>\nint main(void) { printf(\"%d\\n\", 4); return 0; }\n")
        .unwrap();
    std::fs::write(t.path("lib.c"), "int printf(const char *, ...);\nint lf(void) { return printf(\"x\"); }\n")
        .unwrap();
    let bald = driver_dir(&t, "bald-bin", &bald_executable());
    let gnu = Path::new(GNU_LD_244).exists().then(|| driver_dir(&t, "gnu-bin", Path::new(GNU_LD_244)));

    let mut bad = Vec::new();
    for (kind, args) in [
        ("pie", &["-fcf-protection=none", "main.c"][..]),
        ("no-pie", &["-fcf-protection=none", "-no-pie", "main.c"][..]),
        ("shared", &["-fcf-protection=none", "-shared", "-fPIC", "lib.c"][..]),
    ] {
        let mut linkers = vec![("bald", &bald)];
        if let Some(gnu) = &gnu {
            linkers.push(("gnu", gnu));
        }
        for (linker, dir) in linkers {
            let out_name = format!("{kind}.{linker}");
            let mut full: Vec<&str> = args.to_vec();
            full.extend(["-Wl,-dT,notes.ld", "-o", &out_name]);
            let out = gcc_with(&t, dir, &full);
            assert!(out.status.success(), "{linker} {kind}: {}", String::from_utf8_lossy(&out.stderr));
            let image = t.path(&out_name);
            if kind != "shared" {
                let run = Command::new(&image).output().expect("run program");
                assert_eq!(String::from_utf8_lossy(&run.stdout), "4\n", "{linker} {kind}");
            }
            let jmprel = dynamic_tag(&image, "JMPREL");
            let pltrelsz = dynamic_tag(&image, "PLTRELSZ");
            let relasz = dynamic_tag(&image, "RELASZ");
            let rela_plt = section(&image, ".rela.plt");
            let rela_dyn = section(&image, ".rela.dyn");
            if rela_plt != Some((jmprel, pltrelsz)) || rela_dyn.map(|(_, size)| size) != Some(relasz) {
                bad.push(format!(
                    "{linker} {kind}: DT_JMPREL {jmprel:#x}/DT_PLTRELSZ {pltrelsz:#x}, DT_RELASZ {relasz:#x}; \
                     .rela.plt {rela_plt:x?}, .rela.dyn {rela_dyn:x?}"
                ));
            }
            if kind == "pie" && have("llvm-objdump") {
                let dis = Command::new("llvm-objdump").arg("-d").arg(&image).output().expect("run llvm-objdump");
                if !String::from_utf8_lossy(&dis.stdout).contains("<printf@plt>:") {
                    bad.push(format!("{linker} {kind}: llvm-objdump names no <printf@plt> stub"));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "GNU ld 2.44 keeps .rela.plt (= DT_JMPREL/DT_PLTRELSZ) separate from .rela.dyn under an INSERT script:\n{}",
        bad.join("\n")
    );
}

/// Severity: rejection (internal error). Input: compiler-generated (the
/// `-ffunction-sections` output of a large program; found linking any
/// static-libstdc++ C++ program — `g++ -static` or `-static-libstdc++`, e.g.
/// `std::ostringstream o; o << 42;` — with Fedora's package-notes
/// `-Wl,-dT` script, since libstdc++.a's COMDAT `.text.*` sections push the
/// link past the threshold).
///
/// GNU ld 2.44 links any number of input sections with an INSERT script
/// added to the default script, as it does without one. Bald switches to
/// its parallel section-binning route once a link has more than 8192 input
/// sections (F186), and on that route an INSERT script (Fedora's
/// package-notes fragment, `INSERT AFTER .text`, …) leaves the output
/// sections sized short of the inputs placed in them: the link aborts
/// "internal error: copy job extends outside its output section" (or
/// "fresh copy job …"). Without the script, or with a full `-T` copy of the
/// default script, the same inputs link. Likely: the INSERT merge of the
/// default script in the parallel binning/sizing route
/// (crates/bald-layout-bin-script, bald-layout-insert-contract).
#[test]
fn gnu_insert_script_links_more_than_8192_input_sections() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("notes.ld"), PACKAGE_NOTES).unwrap();
    // What gcc -O1 -ffunction-sections emits for `int fN(int x) { return x + N; }`.
    let mut asm = String::new();
    for i in 0..8300 {
        asm.push_str(&format!(
            ".section .text.f{i},\"ax\",@progbits\n.globl f{i}\n.type f{i}, @function\n\
             f{i}:\n\tleal {i}(%rdi), %eax\n\tret\n.size f{i}, .-f{i}\n"
        ));
    }
    asm.push_str(".section .note.GNU-stack,\"\",@progbits\n");
    std::fs::write(t.path("many.s"), asm).unwrap();
    std::fs::write(t.path("main.c"), "int f8299(int);\nint main(void) { return f8299(1) - 8300; }\n").unwrap();
    let bald = driver_dir(&t, "bald-bin", &bald_executable());

    let mut bad = Vec::new();
    for (name, script) in [("notes", "-Wl,-dT,notes.ld"), ("plain", "")] {
        let out_name = format!("many-{name}");
        let mut args = vec!["-O1", "main.c", "many.s", "-o", &out_name];
        if !script.is_empty() {
            args.push(script);
        }
        let out = gcc_with(&t, &bald, &args);
        if !out.status.success() {
            bad.push(format!("{name}: {}", String::from_utf8_lossy(&out.stderr).trim()));
            continue;
        }
        let run = Command::new(t.path(&out_name)).status().expect("run program");
        if run.code() != Some(0) {
            bad.push(format!("{name}: program exited {run:?}"));
        }
    }
    if let Some(gnu) = Path::new(GNU_LD_244).exists().then(|| driver_dir(&t, "gnu-bin", Path::new(GNU_LD_244))) {
        let out = gcc_with(&t, &gnu, &["-O1", "main.c", "many.s", "-Wl,-dT,notes.ld", "-o", "many-gnu"]);
        assert!(out.status.success(), "GNU ld 2.44: {}", String::from_utf8_lossy(&out.stderr));
    }
    assert!(bad.is_empty(), "GNU ld 2.44 links 8300 .text.* inputs with an INSERT script:\n{}", bad.join("\n"));
}
