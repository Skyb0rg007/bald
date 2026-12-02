#![cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::cross::sysroot_path;
use bald_test_support_base::elf_tools::available;

/// A cross target: gcc driver, qemu runner and glibc sysroot.
struct Target {
    gcc: &'static str,
    qemu: &'static str,
    sysroot: &'static str,
}

const ARM: Target =
    Target { gcc: "arm-linux-gnueabihf-gcc", qemu: "qemu-arm-static", sysroot: "/usr/arm-linux-gnueabihf" };

impl Target {
    fn usable(&self) -> bool {
        for tool in [self.gcc, self.qemu] {
            if !available(tool) {
                eprintln!("skipping: {tool} is not available");
                return false;
            }
        }
        if !sysroot_path(self.sysroot).join("lib").exists() {
            eprintln!("skipping: no sysroot {}", self.sysroot);
            return false;
        }
        true
    }

    fn gcc(&self, dir: &Path, bin: &Path, args: &[&str]) {
        let out = Command::new(self.gcc)
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}/", bin.display()))
            .args(args)
            .output()
            .expect("run gcc");
        assert!(out.status.success(), "{} {args:?} failed: {}", self.gcc, String::from_utf8_lossy(&out.stderr));
    }

    /// Runs `exe` under qemu; returns stdout and whether it exited with 0.
    fn run(&self, dir: &Path, exe: &str) -> (String, bool) {
        let out = Command::new(self.qemu)
            .current_dir(dir)
            .arg("-L")
            .arg(sysroot_path(self.sysroot))
            .arg(exe)
            .output()
            .expect("run qemu");
        (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.success())
    }
}

fn bald_dir(dir: &Path) -> PathBuf {
    let bin = dir.join("bald-bin");
    std::fs::create_dir_all(&bin).expect("create bin dir");
    bald_test_support_base::stage_bfd_linker(bald_test_support_base::bald_bfd_executable(), bin.join("ld"))
        .expect("symlink bald");
    bin
}

/// GNU's `armelf_linux_eabi` default script, like the AArch64 one, assigns
/// `__bss_start__ = .;`, `_bss_end__ = .; __bss_end__ = .;` and `__end__ = .;`
/// unconditionally (not `PROVIDE`), so they are always defined and, with `-E`,
/// exported: arm-linux-gnueabihf-ld 2.42 puts all four in `.dynsym` and
/// `dlsym(RTLD_DEFAULT, "__bss_start__")` / `"__end__"` succeed (prints `1 1`).
#[test]
fn arm_gnu_default_script_bss_bounds_are_exported_with_export_dynamic() {
    if !ARM.usable() {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(
        dir.path().join("main.c"),
        "#include <dlfcn.h>\n\
         #include <stdio.h>\n\
         int counter[8];\n\
         int main(void) {\n\
           printf(\"%d %d\\n\", dlsym(RTLD_DEFAULT, \"__bss_start__\") != 0, dlsym(RTLD_DEFAULT, \"__end__\") != 0);\n\
           return 0;\n\
         }\n",
    )
    .expect("write main.c");
    ARM.gcc(dir.path(), &bin, &["-O2", "-pie", "-fPIE", "-rdynamic", "main.c", "-ldl", "-o", "prog"]);
    let (stdout, ok) = ARM.run(dir.path(), "./prog");
    assert!(
        ok && stdout == "1 1\n",
        "arm-linux-gnueabihf-ld exports the default script's unconditional __bss_start__/__end__ \
         with -E, so dlsym finds them (`1 1`); bald's program printed {stdout:?} (exit ok: {ok})"
    );
}

/// The only address reference is the `R_ARM_GOT_BREL f` GOT load of `p = f` (no
/// data word names `f`). arm-linux-gnueabihf-ld 2.42 gives the slot an
/// `R_ARM_IRELATIVE` and the program prints `42 42`. With a data word `= f` as
/// well the link succeeds; `-no-pie`, `-shared` and the ld.lld personality
/// link.
#[test]
fn arm_gnu_pie_ifunc_got_load_without_data_word_links() {
    if !ARM.usable() {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(
        dir.path().join("main.c"),
        "#include <stdio.h>\n\
         static int impl(void) { return 42; }\n\
         static int (*res(void))(void) { return impl; }\n\
         int f(void) __attribute__((ifunc(\"res\")));\n\
         int main(void) {\n\
           int (*volatile p)(void) = f;\n\
           printf(\"%d %d\\n\", f(), p());\n\
           return 0;\n\
         }\n",
    )
    .expect("write main.c");
    let out = Command::new(ARM.gcc)
        .current_dir(dir.path())
        .env("BALD_CACHE", "0")
        .arg(format!("-B{}/", bin.display()))
        .args(["-O2", "-fPIE", "-pie", "main.c", "-o", "prog"])
        .output()
        .expect("run gcc");
    assert!(
        out.status.success(),
        "arm-linux-gnueabihf-ld links a PIE whose IFUNC is only reached through a GOT load; \
         bald failed: {}",
        String::from_utf8_lossy(&out.stderr).lines().take(3).collect::<Vec<_>>().join("\n")
    );
    let (stdout, ok) = ARM.run(dir.path(), "./prog");
    assert!(ok && stdout == "42 42\n", "the program printed {stdout:?} (exit ok: {ok})");
}
