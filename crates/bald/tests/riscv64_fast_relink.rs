//! riscv64 fast relinks: a changed object is patched into the old output,
//! and the patched image must be the one a scratch link writes. Relaxation
//! deletes bytes from the sections it touches; the cache records where, so
//! same-size edits patch through relaxed calls, gp/tp accesses and ALIGN
//! padding. Where qemu is available, the patched program also runs.

use std::path::PathBuf;
use std::process::Command;

use bald_test_support_base::elf_tools::available;
use bald_test_support_elf::elf_cache::assert_verdict;

fn tools() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let Ok(probe) = tempfile::tempdir() else {
            return false;
        };
        Command::new("clang")
            .args(["-target", "riscv64-linux-gnu", "-c", "-x", "c", "-", "-o"])
            .arg(probe.path().join("probe.o"))
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|output| output.status.success())
    })
}

fn qemu() -> Option<&'static str> {
    ["qemu-riscv64-static", "qemu-riscv64"]
        .into_iter()
        .find(|candidate| available(candidate))
}

/// Startup that exits with `value(5)`, and a `helper` for calls to reach.
const MAIN_S: &str = ".globl helper\nhelper:\n slli a0, a0, 1\n ret\n\
    .globl _start\n_start:\n li a0, 5\n call value\n li a7, 93\n ecall\n";

/// References `__global_pointer$` the way startup code does, so the link
/// defines it and relaxes small-data accesses to gp.
const GP_S: &str = ".globl gpinit\ngpinit:\n.option push\n.option norelax\n\
    lla gp, __global_pointer$\n.option pop\n ret\n";

struct Relink {
    dir: tempfile::TempDir,
    objects: Vec<PathBuf>,
    flags: Vec<&'static str>,
}

impl Relink {
    /// Compile `sources` (name, text, clang flags) and link them once.
    fn new(sources: &[(&str, &str, &[&str])], flags: &[&'static str]) -> Self {
        let mut relink = Relink {
            dir: tempfile::tempdir().unwrap(),
            objects: Vec::new(),
            flags: flags.to_vec(),
        };
        for &(name, source, cflags) in sources {
            let object = relink.compile(name, source, cflags);
            relink.objects.push(object);
        }
        assert_verdict(&relink.link("out"), "full");
        relink
    }

    fn compile(&self, name: &str, source: &str, cflags: &[&str]) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("o");
        let out = Command::new("clang")
            .args(["-target", "riscv64-linux-gnu", "-c"])
            .args(cflags)
            .arg(&path)
            .arg("-o")
            .arg(&object)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        object
    }

    /// Link to `output`; a `scratch` output never reuses a cache.
    fn link(&self, output: &str) -> std::process::Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        command.env_remove("BALD_CACHE");
        if output == "scratch" {
            command.env("BALD_CACHE", "0");
        }
        command
            .args(["--no-fork", "--stats"])
            .args(&self.flags)
            .arg("-o")
            .arg(self.dir.path().join(output))
            .args(&self.objects)
            .output()
            .unwrap()
    }

    /// Recompile `name` from `source`, relink, and check the verdict, the
    /// image against a scratch link, and (under qemu) the exit status when
    /// the program can run bare.
    fn edit(&self, name: &str, source: &str, cflags: &[&str], verdict: &str, exit: Option<i32>) {
        self.compile(name, source, cflags);
        assert_verdict(&self.link("out"), verdict);
        assert_verdict(&self.link("scratch"), "full");
        let read = |name: &str| std::fs::read(self.dir.path().join(name)).unwrap();
        assert!(
            read("out") == read("scratch"),
            "patched output differs from a scratch link"
        );
        if let (Some(qemu), Some(exit)) = (qemu(), exit) {
            let status = Command::new(qemu).arg(self.dir.path().join("out")).status();
            assert_eq!(status.unwrap().code(), Some(exit));
        }
    }
}

fn skip() -> bool {
    if !tools() {
        eprintln!("skipping: clang without the RISC-V backend");
        return true;
    }
    false
}

/// `value` calls `helper` (relaxed to `jal`, deleting its `jalr`) and pads
/// to 32 bytes (ALIGN padding relaxation shortens); the edited `li` sits
/// right after both.
fn relaxed_value(result: u32) -> String {
    format!(
        ".section .text.value,\"ax\"\n.globl value\nvalue:\n addi sp, sp, -16\n sd ra, 8(sp)\n \
         call helper\n li a1, {result}\n .balign 32\n li a0, {result}\n ld ra, 8(sp)\n \
         addi sp, sp, 16\n ret\n"
    )
}

#[test]
fn relaxed_same_size_edits_patch_like_scratch_links() {
    if skip() {
        return;
    }
    for flags in [&[][..], &["--incremental"], &["--no-relax"]] {
        let relink = Relink::new(
            &[
                ("value.s", &relaxed_value(42), &[]),
                ("main.s", MAIN_S, &[]),
            ],
            flags,
        );
        relink.edit("value.s", &relaxed_value(43), &[], "patch", Some(43));
        relink.edit("value.s", &relaxed_value(44), &[], "patch", Some(44));
    }
}

/// Editing a relocated instruction (here the call's `jalr`, which `tail`
/// makes link through `t1` rather than `ra`) changes its window.
#[test]
fn edits_inside_a_relocated_instruction_fall_back() {
    if skip() {
        return;
    }
    let relink = Relink::new(
        &[
            ("value.s", &relaxed_value(42), &[]),
            ("main.s", MAIN_S, &[]),
        ],
        &[],
    );
    let tail = relaxed_value(42).replace("call helper", "tail helper");
    relink.edit("value.s", &tail, &[], "full", Some(10));
}

const DRIFT_BASE: &str = "int value(int x) { int a = x + 7; a *= 3; a ^= 12; return a + 10; }\n";
const DRIFT_EDIT: &str =
    "int value(int x) { int a = x + 7; a *= 3; a ^= 12; a += x; return a + 10; }\n";

/// A leaf function that grows within its `--incremental` slot: resized in
/// place, with its st_size and `.eh_frame` FDE repaired.
#[test]
fn incremental_leaf_growth_patches() {
    if skip() {
        return;
    }
    for cflags in [&["-O1", "-ffunction-sections"][..], &["-O1", "-mno-relax"]] {
        let relink = Relink::new(
            &[("value.c", DRIFT_BASE, cflags), ("main.s", MAIN_S, &[])],
            &["--incremental"],
        );
        relink.edit("value.c", DRIFT_EDIT, cflags, "patch", Some(55));
    }
}

/// A function with a relaxable call cannot move it: the call could relax
/// differently at its new address.
#[test]
fn incremental_growth_moving_a_relaxable_call_falls_back() {
    if skip() {
        return;
    }
    let relink = Relink::new(
        &[
            ("value.s", &relaxed_value(42), &[]),
            ("main.s", MAIN_S, &[]),
        ],
        &["--incremental"],
    );
    let grown = relaxed_value(42).replace("addi sp, sp, -16", "addi sp, sp, -16\n nop");
    relink.edit("value.s", &grown, &[], "full", Some(42));
}

const GP_TLS_C: &str = r#"
int helper(int);
int counter = 3;
__thread int local = 4;
static const char text[] = "x0123";
int value(int x) {
    counter += x;
    local += helper(x);
    return counter + local + text[2] + VALUE;
}
"#;

/// Edits beside gp-relative, tp-relative and relaxed-call sequences, under
/// both code models and with or without function sections. Without a TLS
/// runtime the program cannot run bare, so only the image is compared.
#[test]
fn edits_beside_gp_and_tls_relaxation_patch() {
    if skip() {
        return;
    }
    for model in ["-mcmodel=medlow", "-mcmodel=medany"] {
        for sections in [&[][..], &["-ffunction-sections", "-fdata-sections"]] {
            let base = [&["-O1", "-ftls-model=local-exec", model][..], sections].concat();
            let cflags = |value: u32| {
                let mut flags = base.clone();
                flags.push(Box::leak(format!("-DVALUE={value}").into_boxed_str()));
                flags
            };
            let relink = Relink::new(
                &[
                    ("value.c", GP_TLS_C, &cflags(1)),
                    ("main.s", MAIN_S, &[]),
                    ("gp.s", GP_S, &[]),
                ],
                &[],
            );
            relink.edit("value.c", GP_TLS_C, &cflags(2), "patch", None);
        }
    }
}
