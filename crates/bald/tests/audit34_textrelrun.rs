#![cfg(target_os = "linux")]
//! Round-34 TEXTRELRUN (round 17, strict criteria): text relocations in
//! PIE and shared-library code and read-only data built from non-PIC
//! objects under `-z notext`, linked by bald in both personalities and by
//! GNU ld 2.44 / LLD 23 and run, each absolute reference checked at run time
//! against the address its target has in the loaded image.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-textrelrun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding `name` (`ld` or `ld.lld`) naming bald, so bald runs
/// in that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let bin = dir.join(format!("bin-{name}"));
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn run(cmd: &mut Command, what: &str) -> Output {
    let out = cmd.env("BALD_CACHE", "0").output().unwrap();
    assert!(
        out.status.success(),
        "{what} failed (status {:?}):\n{}{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr).lines().take(8).collect::<Vec<_>>().join("\n")
    );
    out
}

fn llvm_mc(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    run(
        Command::new("llvm-mc").arg(format!("--triple={triple}")).arg("--filetype=obj").arg(&src).arg("-o").arg(&obj),
        "llvm-mc",
    );
    obj
}

const I386_IE_LIB: &str = r#"
 .text
 .globl get_hidden
 .type get_hidden, @function
get_hidden:
 movl tvh@indntpoff, %eax
 addl %gs:0, %eax
 movl (%eax), %eax
 ret
 .globl get_local
 .type get_local, @function
get_local:
 movl tvl@indntpoff, %eax
 addl %gs:0, %eax
 movl (%eax), %eax
 ret
 .section .tdata,"awT",@progbits
 .p2align 2
 .globl tvh
 .hidden tvh
 .type tvh, @object
 .size tvh, 4
tvh:
 .long 0x1234
 .type tvl, @object
 .size tvl, 4
tvl:
 .long 0x5678
 .section .note.GNU-stack,"",@progbits
"#;

/// `_start` calls both getters through the PLT and exits 0 only when each
/// returns its variable's initial value.
const I386_IE_MAIN: &str = r#"
 .text
 .globl _start
_start:
 movl $1, %ebx
 call get_hidden
 cmpl $0x1234, %eax
 jne 1f
 movl $2, %ebx
 call get_local
 cmpl $0x5678, %eax
 jne 1f
 xorl %ebx, %ebx
1: movl $1, %eax
 int $0x80
 .section .note.GNU-stack,"",@progbits
"#;

/// Severity: wrong-output (category A, the library crashes when called).
/// Reference: LLD 23.1.1 (`ld.lld -m elf_i386 -shared -z notext`) links
/// non-PIC initial-exec code `movl x@indntpoff, %eax` (`R_386_TLS_IE`,
/// the absolute address of `x`'s GOT slot) naming the library's own hidden
/// or local thread-local with a symbol-less `R_386_TLS_TPOFF` slot and an
/// `R_386_RELATIVE` text relocation on the instruction's address field
/// (`DT_TEXTREL`), so the code loads the slot at its run-time address; GNU
/// ld 2.44 and bald's GNU personality do the same, and the program below
/// exits 0 with each of them.
/// Repro: as below. bald as `ld.lld` writes the slot and its TPOFF record
/// but no `R_386_RELATIVE` for the `movl`'s field, which keeps the slot's
/// link-time address: the load faults (SIGSEGV) as soon as the library's
/// getter runs. A preemptible thread-local gets its RELATIVE record; only
/// non-interposable ones lose it.
/// Offending code: `crates/bald-reloc-recovery/src/tls.rs::retain`, called
/// from `crates/bald-layout-dyn-inputs/src/inputs.rs` in ld.lld mode when
/// the output has TLS: it drops every absolute site whose target is a
/// non-interposable TLS symbol, assuming the word holds a TLS offset, but
/// an `R_386_TLS_IE` site (pushed by `bald-reloc-scan-i386` as an absolute
/// site in PIC output) holds the GOT slot's address and needs its RELATIVE
/// record.
#[test]
fn lld_i386_shared_notext_indntpoff_of_own_thread_local_gets_relative_text_relocation() {
    let loader = std::env::var_os("BALD_A34_I386_LOADER")
        .or_else(|| std::env::var_os("BALD_TEST_I386_LOADER"))
        .map_or_else(|| PathBuf::from("/lib/ld-linux.so.2"), PathBuf::from);
    if !have("llvm-mc") || !have("readelf") || !loader.exists() {
        println!("skipping: llvm-mc, readelf or the i386 glibc loader is not available");
        return;
    }
    let dir = scratch("i386-indntpoff");
    let lib = llvm_mc(&dir, "i386-linux-gnu", "lib", I386_IE_LIB);
    let main = llvm_mc(&dir, "i386-linux-gnu", "main", I386_IE_MAIN);
    let gnu = driver(&dir, "ld");
    let lld = driver(&dir, "ld.lld");
    let mut failures = Vec::new();
    for (name, linker) in [("ld", &gnu), ("ld.lld", &lld)] {
        let sub = dir.join(name.replace('.', "_"));
        std::fs::create_dir_all(&sub).unwrap();
        run(
            Command::new(linker)
                .current_dir(&sub)
                .args(["-m", "elf_i386", "-shared", "-z", "notext", "-soname", "libt.so", "-o", "libt.so"])
                .arg(&lib),
            &format!("bald as {name}: i386 -shared -z notext"),
        );
        run(
            Command::new(&gnu)
                .current_dir(&sub)
                .args(["-m", "elf_i386", "--dynamic-linker"])
                .arg(&loader)
                .arg("-rpath")
                .arg(&sub)
                .args(["-o", "main"])
                .arg(&main)
                .arg("libt.so"),
            "link the i386 test program",
        );
        let records = run(Command::new("readelf").arg("-rW").arg(sub.join("libt.so")), "readelf relocations");
        let records = String::from_utf8_lossy(&records.stdout);
        assert_eq!(records.matches("R_386_RELATIVE").count(), 2, "{name}: {records}");
        assert_eq!(records.matches("R_386_TLS_TPOFF").count(), 2, "{name}: {records}");
        let executable = sub.join("main");
        let status = if let Some(runner) =
            std::env::var_os("BALD_A34_I386_RUNNER").or_else(|| std::env::var_os("BALD_TEST_I386_EMULATOR"))
        {
            Command::new(runner).arg(&executable).status()
        } else {
            bald_test_support_base::i386::output(&executable, |command| {
                command.stdout(std::process::Stdio::inherit()).stderr(std::process::Stdio::inherit());
            })
            .map(|output| output.status)
        }
        .unwrap();
        if status.code() != Some(0) {
            let relocs = Command::new("readelf").args(["-rW"]).arg(sub.join("libt.so")).output();
            let relocs = relocs.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
            failures.push(format!("bald as {name}: program exited with {status} (want 0)\n{relocs}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Dynamic symbols of `image` that are global or weak but have no name.
fn nameless_global_dynamic_symbols(image: &Path) -> Vec<String> {
    let out = run(Command::new("readelf").args(["--dyn-syms", "-W"]).arg(image), "readelf --dyn-syms");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.len() == 7 && fields[0].ends_with(':') && matches!(fields[4], "GLOBAL" | "WEAK")
        })
        .map(str::to_owned)
        .collect()
}

/// Severity: broken output for a real consumer (category C).
/// Reference: GNU ld 2.44 (`powerpc64le-linux-gnu-ld`, `sparc64-linux-gnu-ld`,
/// `powerpc-linux-gnu-ld`) writes the dynamic records that a shared library
/// needs for an absolute reference to one of its own non-preemptible
/// symbols in a field a RELATIVE record cannot fill — ppc64 absolute
/// `@highest/@higher/@high/@l` (or `@ha/@l`) instruction halves under
/// `-z notext` (`R_PPC64_ADDR16_*`), or a misaligned pointer word
/// (`R_PPC64_UADDR64`, `R_SPARC_UA64`, `R_PPC_UADDR32`) — against an
/// `STB_LOCAL` `STT_SECTION` dynamic symbol of the target's output section
/// (e.g. `.data + 0x20`). Every dynamic symbol past `sh_info` is global, and
/// GNU ld rejects a global dynamic symbol with an empty name when it reads
/// the library: "libt.so: corrupt symbol table ... error adding symbols:
/// bad value".
/// Repro: as below. bald's GNU personality names a nameless `STB_GLOBAL`
/// `STV_HIDDEN` dynamic symbol (value 0, `st_shndx` of the first section)
/// in those records as a load-bias anchor. The library itself loads and
/// runs (glibc treats the hidden symbol as local), but GNU ld 2.44 refuses
/// to link any executable or library against it ("corrupt symbol table";
/// giving the anchor any name makes the same link succeed), so a library
/// built by bald cannot be consumed by the GNU toolchain on ppc64, ppc32
/// and sparc64.
/// Offending code: `crates/bald-output-dyn-symbols/src/lib.rs` (the
/// `dynamic.unaligned_base` symbol: `st_name: 0`, `STB_GLOBAL`), allocated
/// after the globals by `crates/bald-layout-dyn/src/sections.rs::configure_dynamic_sections`
/// whenever `counts.unaligned_relative` is non-zero
/// (`crates/bald-layout-dyn-inputs/src/relocations.rs`).
#[test]
fn gnu_mode_shared_library_has_no_nameless_global_dynamic_symbol() {
    if !have("llvm-mc") || !have("readelf") {
        println!("skipping: llvm-mc/readelf not available");
        return;
    }
    let dir = scratch("load-bias-anchor");
    let gnu = driver(&dir, "ld");
    let cases = [
        (
            "powerpc64le-linux-gnu",
            "ppc64le-halves",
            &["-z", "notext"][..],
            " .text\n .globl get\n .type get,@function\nget:\n lis 3, local@highest\n ori 3, 3, local@higher\n rldicr 3, 3, 32, 31\n oris 3, 3, local@high\n ori 3, 3, local@l\n blr\n .data\n .zero 16\nlocal:\n .long 7\n",
            "powerpc64le-linux-gnu-ld",
        ),
        (
            "powerpc64le-linux-gnu",
            "ppc64le-misaligned",
            &[][..],
            " .data\n .globl tab\ntab:\n .byte 1\n .quad local\n .p2align 3\nlocal:\n .long 7\n",
            "powerpc64le-linux-gnu-ld",
        ),
        (
            "sparcv9-linux-gnu",
            "sparc64-misaligned",
            &[][..],
            " .data\n .globl tab\ntab:\n .byte 1\n .xword local\n .p2align 3\nlocal:\n .long 7\n",
            "sparc64-linux-gnu-ld",
        ),
        (
            "powerpc-linux-gnu",
            "ppc32-misaligned",
            &[][..],
            " .data\n .globl tab\ntab:\n .byte 1\n .long local\n .p2align 2\nlocal:\n .long 7\n",
            "powerpc-linux-gnu-ld",
        ),
    ];
    let mut failures = Vec::new();
    for (triple, name, flags, source, consumer) in cases {
        let obj = llvm_mc(&dir, triple, name, source);
        let image = dir.join(format!("lib{name}.so"));
        run(
            Command::new(&gnu).current_dir(&dir).arg("-shared").args(flags).arg("-o").arg(&image).arg(&obj),
            &format!("{name}: bald as ld -shared"),
        );
        // Repairing the symbol's metadata must retain every loader fixup.
        let records = run(Command::new("readelf").arg("-rW").arg(&image), "readelf relocations");
        let records = String::from_utf8_lossy(&records.stdout);
        let (kind, count) = match name {
            "ppc64le-halves" => ("R_PPC64_ADDR16_", 4),
            "ppc64le-misaligned" => ("R_PPC64_UADDR64", 1),
            "sparc64-misaligned" => ("R_SPARC_UA64", 1),
            "ppc32-misaligned" => ("R_PPC_UADDR32", 1),
            _ => unreachable!(),
        };
        assert_eq!(records.matches(kind).count(), count, "{name}: {records}");
        let nameless = nameless_global_dynamic_symbols(&image);
        if !nameless.is_empty() {
            failures.push(format!("{name}: nameless global dynamic symbols:\n{}", nameless.join("\n")));
        }
        // Also check the reported consumer where installed. Debian GNU 2.44
        // accepts the old nameless hidden anchor; the table contract above
        // does not depend on that distribution-specific refusal.
        if have(consumer) {
            let out = Command::new(consumer)
                .current_dir(&dir)
                .args(["-shared", "-o"])
                .arg(dir.join(format!("consumer-{name}.so")))
                .arg(&image)
                .output()
                .unwrap();
            if !out.status.success() {
                failures.push(format!(
                    "{name}: {consumer} cannot link against the library: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        } else {
            println!("{name}: {consumer} not installed; checked the dynamic symbol table only");
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
