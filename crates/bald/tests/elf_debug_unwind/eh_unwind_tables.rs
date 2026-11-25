#![cfg(target_os = "linux")]
//! Round-31 audit: exception handling and unwind tables (random C++/C
//! throw/catch programs across translation units, C cleanup frames,
//! hand-written CFI, `-r`, `--gc-sections`, LTO and scripts on x86-64, i386,
//! AArch64, RISC-V, ARM EHABI, ppc64le and s390x), comparing bald's GNU and
//! ld.lld personalities with GNU ld 2.44 and LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::{available, m32_links};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit31-eh-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// A directory holding only an `ld` symlink to `target`, for `gcc -B`.
fn ld_dir(dir: &Path, name: &str, target: &Path) -> PathBuf {
    let bin = dir.join(name);
    std::fs::create_dir_all(&bin).expect("create ld dir");
    let link = bin.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(target, &link).expect("symlink ld");
    }
    bin
}

/// Run `exe`; returns (exit code or -signal, stdout).
fn run_program(exe: &Path) -> (i32, String) {
    use std::os::unix::process::ExitStatusExt;
    let out = match Command::new(exe).output() {
        Err(error) if error.raw_os_error() == Some(8) && available("qemu-i386") => Command::new("qemu-i386")
            .env("QEMU_LD_PREFIX", bald_test_support_base::cross::sysroot_path("/"))
            .arg(exe)
            .output(),
        result => result,
    }
    .expect("run program");
    let code = out.status.code().unwrap_or_else(|| -out.status.signal().unwrap_or(0));
    (code, String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Severity: runtime. Input: compiler-generated (two C++ translation units
/// compiled `g++ -m32 -O1 -fno-pic -c` — non-PIC i386 objects, as projects
/// that pass `-fno-pic` for speed produce — linked by the distro-default
/// `g++ -m32 -pie`; found by the round-31 EH probes of absolute `.eh_frame`
/// encodings; the same happens with `-shared` and with C files compiled
/// `-fexceptions` using `__attribute__((cleanup))`).
///
/// A non-PIC i386 object's CIE holds the personality as an absolute
/// `udata4` (`R_386_32 __gxx_personality_v0`) and its FDEs hold absolute
/// LSDA pointers (`R_386_32 .gcc_except_table`). GNU ld 2.44 links such
/// objects into a PIE with DT_TEXTREL: it turns the LSDA fields
/// PC-relative and emits one `R_386_32 __gxx_personality_v0` for the shared
/// CIE, keeps `.rel.plt` (DT_JMPREL/DT_PLTRELSZ) holding only the
/// `R_386_JUMP_SLOT`s, and the program prints `~G` / `caught 1`. bald emits
/// the eh_frame dynamic relocations (the personality plus an
/// `R_386_RELATIVE` per LSDA) but sizes `.rel.dyn` for fewer of them than
/// it writes as soon as a second object contributes frames: the surplus
/// records run into the `.rel.plt` range (here `R_386_PC32 _Unwind_Resume`
/// and an `R_386_RELATIVE` into `.eh_frame` become the "PLT" relocations)
/// and the real `R_386_JUMP_SLOT`s are lost, so the first call through the
/// PLT jumps to an unrelocated link-time address and the program dies with
/// SIGSEGV before `main`; a `-shared` library built the same way is refused
/// by ld.so ("unexpected PLT reloc type 0x02"). With one object, or
/// `-no-pie`, bald's output runs.
#[test]
fn gnu_i386_non_pic_eh_frame_relocations_in_a_pie_do_not_overrun_rel_plt() {
    if !available("g++") || !gnu_ld().exists() {
        eprintln!("skipping: g++ or GNU ld 2.44 missing");
        return;
    }
    if !m32_links("g++") {
        eprintln!("skipping: g++ -m32 cannot link (no i386 C++ multilib)");
        return;
    }
    let dir = scratch("i386-nopic-pie");
    std::fs::write(
        dir.join("a.cc"),
        "extern \"C\" int printf(const char*, ...);\n\
         void thrower(int x);\n\
         int main(int argc, char**) {\n\
         \x20 try { thrower(argc); } catch (int v) { printf(\"caught %d\\n\", v); }\n\
         \x20 return 0;\n\
         }\n",
    )
    .expect("write a.cc");
    std::fs::write(
        dir.join("b.cc"),
        "extern \"C\" int puts(const char*);\n\
         struct G { ~G() { puts(\"~G\"); } };\n\
         void thrower(int x) { G g; if (x > 0) throw x; }\n",
    )
    .expect("write b.cc");
    for src in ["a.cc", "b.cc"] {
        let out = Command::new("g++")
            .current_dir(&dir)
            .args(["-m32", "-O1", "-fno-pic", "-c", src])
            .output()
            .expect("run g++ -m32");
        if !out.status.success() {
            eprintln!("skipping: no i386 multilib: {}", String::from_utf8_lossy(&out.stderr));
            return;
        }
    }
    let reference_dir = ld_dir(&dir, "ref", &gnu_ld());
    let bald_dir = ld_dir(&dir, "bald", &bald_test_support_base::bald_executable());
    let mut results = Vec::new();
    for (name, bin) in [("ref", &reference_dir), ("bald", &bald_dir)] {
        let exe = dir.join(format!("{name}.exe"));
        run_ok(
            Command::new("g++")
                .env("BALD_CACHE", "0")
                .current_dir(&dir)
                .arg("-m32")
                .arg(format!("-B{}", bin.display()))
                .args(["-pie", "a.o", "b.o", "-o"])
                .arg(&exe),
            &format!("{name} link"),
        );
        let relocs = run_ok(Command::new("readelf").args(["-rW"]).arg(&exe), "readelf -r");
        let relocs = String::from_utf8_lossy(&relocs.stdout).into_owned();
        let plt = relocs.split("'.rel.plt'").nth(1).unwrap_or("").to_owned();
        let foreign = plt.lines().filter(|line| line.starts_with('0') && !line.contains("R_386_JUMP_SLOT")).count();
        results.push((run_program(&exe), foreign));
    }
    assert_eq!(results[0], ((0, "~G\ncaught 1\n".to_owned()), 0), "GNU ld 2.44 behaviour changed");
    assert_eq!(
        results[1], results[0],
        "((exit, stdout), non-JUMP_SLOT records in .rel.plt): bald vs GNU ld 2.44 — the .eh_frame dynamic \
         relocations of a second non-PIC object must not spill into DT_JMPREL"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
