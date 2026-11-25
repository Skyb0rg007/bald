#![cfg(target_os = "linux")]

use crate::support::{BOTH, Work};

fn x86_64_work(tools: &[&str]) -> Option<Work> {
    if !cfg!(target_arch = "x86_64") {
        eprintln!("skipping: needs an x86-64 host");
        return None;
    }
    Work::new(tools)
}

impl Work {
    fn dynsym_type(&self, file: &str, name: &str) -> Option<String> {
        self.readelf(&["--dyn-syms"], file).lines().find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[7] == name && fields[6] != "UND").then(|| fields[3].to_string())
        })
    }

    fn run_program(&self, name: &str) -> String {
        String::from_utf8_lossy(&self.ok(&self.path(name).display().to_string(), &[]).stdout).into_owned()
    }
}

/// LLD 23 (`handleNonPreemptibleIfunc`) makes a non-preemptible IFUNC's
/// `.iplt` entry canonical only when a relocation references it directly; a
/// PLT call does not, so `.dynsym` exports `f` as `STT_GNU_IFUNC` at its
/// resolver and a plugin binding to `f` gets the resolved implementation.
/// (A PIE gets LLD's answer.)
#[test]
fn lld_non_pie_exported_call_only_ifunc_stays_ifunc_export() {
    let Some(w) = x86_64_work(&["clang", "llvm-readelf"]) else {
        return;
    };
    w.write(
        "dispatch.c",
        "static int impl_generic(void) { return 7; }\n\
         static int impl_avx2(void) { return 7; }\n\
         static void *resolve_f(void) {\n\
         \x20 __builtin_cpu_init();\n\
         \x20 return __builtin_cpu_supports(\"avx2\") ? (void *)impl_avx2 : (void *)impl_generic;\n\
         }\n\
         int f(void) __attribute__((ifunc(\"resolve_f\")));\n",
    );
    w.write("main.c", "#include <stdio.h>\nint f(void);\nint main(void) { printf(\"%d\\n\", f()); return 0; }\n");
    w.ok("clang", &["-O1", "-fno-pic", "-c", "dispatch.c", "-o", "dispatch.o"]);
    w.ok("clang", &["-O1", "-fno-pic", "-c", "main.c", "-o", "main.o"]);
    for linker in BOTH {
        let exe = format!("host-{linker:?}");
        w.clang_link(linker, &["-no-pie", "-rdynamic", "dispatch.o", "main.o", "-o", &exe]);
        assert_eq!(w.run_program(&exe), "7\n", "{linker:?}: program output");
        assert_eq!(
            w.dynsym_type(&exe, "f").as_deref(),
            Some("IFUNC"),
            "{linker:?}: exported `f` should stay an IFUNC at its resolver:\n{}",
            w.readelf(&["--dyn-syms", "-r"], &exe)
        );
    }
}

/// LLD 23 adds the `GLIBC_ABI_DT_RELR` version requirement on libc.so.6
/// whenever `-z pack-relative-relocs` is in effect and the output needs a
/// GLIBC_2.* version, position-dependent executables included (even though
/// such an executable ends up without a `.relr.dyn`).
#[test]
fn lld_non_pie_pack_relative_relocs_requires_glibc_abi_dt_relr() {
    let Some(w) = x86_64_work(&["clang", "llvm-readelf"]) else {
        return;
    };
    w.write("tool.c", "#include <stdio.h>\nint main(void) { puts(\"ok\"); return 0; }\n");
    w.ok("clang", &["-O1", "-fno-pic", "-c", "tool.c", "-o", "tool.o"]);
    for linker in BOTH {
        let exe = format!("tool-{linker:?}");
        w.clang_link(linker, &["-no-pie", "-Wl,-z,pack-relative-relocs", "tool.o", "-o", &exe]);
        assert_eq!(w.run_program(&exe), "ok\n", "{linker:?}: program output");
        let versions = w.readelf(&["-V"], &exe);
        assert!(
            versions.contains("GLIBC_ABI_DT_RELR"),
            "{linker:?}: libc.so.6 requirement should include GLIBC_ABI_DT_RELR:\n{versions}"
        );
    }
}
