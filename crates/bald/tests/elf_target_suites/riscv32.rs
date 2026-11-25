//! riscv32 (ELFCLASS32, RELA) tests.
//!
//! There is no riscv32 glibc to link against, so these programs are
//! freestanding: raw Linux syscalls, and a small start routine that does what
//! a C library would — apply the image's own RELATIVE, RELR and IRELATIVE
//! relocations (a static PIE relocates itself), copy PT_TLS into a block and
//! point `tp` at it, and supply `__tls_get_addr` for the one module. The
//! program then exercises word relocations in data, every TLS access model
//! (local-exec near and far, initial-exec, general-dynamic, descriptors),
//! IFUNC and relaxation, and exits with the number of failed checks. They run
//! under `qemu-riscv32-static`.
//!
//! What cannot run without a loader — shared libraries and the executables
//! that use them — is compared with ld.lld's output of the same objects:
//! dynamic symbols, relocation types, dynamic tags and program headers.

use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::elf_tools::{available, readelf};

const RT_H: &str = r#"
typedef unsigned int u32;
typedef unsigned long ulong;
static inline long sys3(long n, long a, long b, long c) {
  register long a7 asm("a7") = n;
  register long a0 asm("a0") = a;
  register long a1 asm("a1") = b;
  register long a2 asm("a2") = c;
  asm volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2) : "memory");
  return a0;
}
static inline void rt_exit(int code) {
  sys3(93, code, 0, 0);
  for (;;) {
  }
}
static inline void rt_puts(const char *s) {
  long n = 0;
  while (s[n]) n++;
  sys3(64, 1, (long)s, n);
}
"#;

/// The start routine: self-relocation (RELA, RELR, IRELATIVE), then TLS.
/// A tls_index module id must already be 1 — a static image has no loader to
/// fill one in, so any TLS dynamic relocation here is a linker bug (exit 121).
const START_C: &str = concat!(
    r#"
#include "rt.h"
typedef struct { u32 p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align; } Phdr;
typedef struct { u32 r_offset, r_info; int r_addend; } Rela;
typedef struct { int d_tag; u32 d_val; } Dyn;
#ifdef __PIE__
extern Dyn _DYNAMIC[] __attribute__((visibility("hidden")));
#else
extern Dyn _DYNAMIC[] __attribute__((weak, visibility("hidden")));
#endif
extern const Rela __rela_iplt_start[] __attribute__((weak, visibility("hidden")));
extern const Rela __rela_iplt_end[] __attribute__((weak, visibility("hidden")));
int main(void);
static unsigned char tls_area[8192] __attribute__((aligned(64)));
__attribute__((used)) void rt_start(ulong *sp) {
"#,
    include_str!("../fixtures/glibc/initial_stack.inc"),
    r#"  if ((ulong)_DYNAMIC) {
    const Rela *rela = 0;
    const ulong *relr = 0;
    ulong relasz = 0, relaent = 12, relrsz = 0, relrent = 4;
    for (const Dyn *d = _DYNAMIC; d->d_tag; d++) {
      if (d->d_tag == 7) rela = (const Rela *)(base + d->d_val);
      if (d->d_tag == 8) relasz = d->d_val;
      if (d->d_tag == 9) relaent = d->d_val;
      if (d->d_tag == 36) relr = (const ulong *)(base + d->d_val);
      if (d->d_tag == 35) relrsz = d->d_val;
      if (d->d_tag == 37) relrent = d->d_val;
    }
    if (relaent != 12 || relrent != 4) rt_exit(120);
    ulong *where = 0;
    for (ulong i = 0; i < relrsz / 4; i++) {
      if (!(relr[i] & 1)) {
        where = (ulong *)(base + relr[i]);
        *where++ += base;
      } else {
        for (ulong b = 0; b < 31; b++)
          if ((relr[i] >> (b + 1)) & 1) where[b] += base;
        where += 31;
      }
    }
    for (ulong i = 0; i < relasz / 12; i++) {
      u32 type = rela[i].r_info & 0xff;
      if (type == 3) *(u32 *)(base + rela[i].r_offset) = base + rela[i].r_addend;
      else if (type != 58) rt_exit(121);
    }
    for (ulong i = 0; i < relasz / 12; i++)
      if ((rela[i].r_info & 0xff) == 58)
        *(u32 *)(base + rela[i].r_offset) = ((ulong (*)(void))(base + rela[i].r_addend))();
  }
  for (ulong i = 0; i < phnum; i++) {
    if (phdr[i].p_type != 7) continue;
    const unsigned char *image = (const unsigned char *)(base + phdr[i].p_vaddr);
    for (ulong k = 0; k < phdr[i].p_memsz; k++)
      tls_area[k] = k < phdr[i].p_filesz ? image[k] : 0;
  }
  asm volatile("mv tp, %0" ::"r"(tls_area));
  for (const Rela *r = __rela_iplt_start; r < __rela_iplt_end; r++)
    *(u32 *)(base + r->r_offset) = ((ulong (*)(void))(base + r->r_addend))();
  rt_exit(main());
}
typedef struct { ulong module, offset; } tls_index;
void *__tls_get_addr(tls_index *ti) {
  if (ti->module != 1) rt_exit(122);
  return tls_area + ti->offset + 0x800;
}
asm(".globl _start\n_start:\n.option push\n.option norelax\n"
    "lla gp, __global_pointer$\n.option pop\nmv a0, sp\ncall rt_start\n");
"#
);

const MAIN_C: &str = r#"
#include "rt.h"
int global = 7;
int *global_ptr = &global;
static int local_fn(void) { return 3; }
int (*fn_ptr)(void) = local_fn;
const char *const names[] = {"zero", "one", "two"};
long long wide = 0x1122334455667788LL;
__thread int tls_le = 11;
__thread int tls_bss;
extern int get_ie(void), get_gd(void), get_desc(void);
extern int *addr_desc(void);
extern __thread int tls_far[1024];
static int impl(void) { return 42; }
/* Opaque, or newer compilers resolve the ifunc and emit no IRELATIVE. */
static void *resolve(void) { void *p = (void *)impl; __asm__("" : "+r"(p)); return p; }
int ifunc_fn(void) __attribute__((ifunc("resolve")));
__attribute__((noinline)) int add1(int x) { return x + 1; }
#define CHECK(c) do { if (!(c)) { rt_puts("FAIL: " #c "\n"); fails++; } } while (0)
int main(void) {
  int fails = 0;
  CHECK(*global_ptr == 7);
  CHECK(fn_ptr() == 3);
  CHECK(names[2][1] == 'w');
  CHECK(wide == 0x1122334455667788LL);
  CHECK(tls_le == 11);
  tls_bss = 5;
  CHECK(tls_bss == 5);
  CHECK(get_ie() == 22);
  CHECK(get_gd() == 33);
  CHECK(get_desc() == 44);
  CHECK(*addr_desc() == 44);
  tls_far[1000] = 9;
  CHECK(tls_far[1000] == 9);
  CHECK(ifunc_fn() == 42);
  int (*ip)(void) = ifunc_fn;
  CHECK(ip() == 42);
  CHECK(add1(add1(1)) == 3);
  if (!fails) rt_puts("ok\n");
  return fails;
}
"#;

const TLS_DEFS_C: &str = "__thread int tls_ie_var = 22;\n__thread int tls_gd_var = 33;\n\
                          __thread int tls_desc_var = 44;\n__thread int tls_far[1024];\n";
const TLS_IE_C: &str = "extern __thread int tls_ie_var;\nint get_ie(void) { return tls_ie_var; }\n";
const TLS_GD_C: &str = "extern __thread int tls_gd_var;\nint get_gd(void) { return tls_gd_var; }\n";
const TLS_DESC_C: &str = "extern __thread int tls_desc_var;\n\
                          int get_desc(void) { return tls_desc_var; }\n\
                          int *addr_desc(void) { return &tls_desc_var; }\n";

/// Can this host compile RV32 (clang's RISC-V backend, including TLS
/// descriptors)? Running the output additionally needs qemu.
fn compiler() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let Ok(probe) = tempfile::tempdir() else {
            return false;
        };
        let src = probe.path().join("probe.c");
        std::fs::write(&src, TLS_DESC_C).is_ok()
            && Command::new("clang")
                .args([
                    "--target=riscv32-unknown-linux-gnu",
                    "-march=rv32gc",
                    "-fPIC",
                    "-mtls-dialect=desc",
                    "-c",
                    "-o",
                ])
                .arg(probe.path().join("probe.o"))
                .arg(&src)
                .output()
                .is_ok_and(|output| output.status.success())
            && available(readelf())
    })
}

fn qemu() -> bool {
    available("qemu-riscv32-static")
}

struct T {
    dir: tempfile::TempDir,
}

impl T {
    fn new() -> T {
        let t = T { dir: tempfile::tempdir().expect("tempdir") };
        std::fs::write(t.path("rt.h"), RT_H).expect("write rt.h");
        t
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    /// Compile `source` for `march`/`abi` with the given extra flags.
    fn cc(&self, name: &str, source: &str, target: (&str, &str), flags: &[&str]) -> PathBuf {
        let src = self.path(&format!("{name}.c"));
        std::fs::write(&src, source).expect("write source");
        let obj = self.path(&format!("{name}.o"));
        let out = Command::new("clang")
            .arg("--target=riscv32-unknown-linux-gnu")
            .arg(format!("-march={}", target.0))
            .arg(format!("-mabi={}", target.1))
            .args(["-O2", "-ffreestanding", "-fno-builtin", "-ffunction-sections", "-fdata-sections", "-c"])
            .args(flags)
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("run clang");
        assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }
    /// The test program's objects, position-dependent or PIE.
    fn program(&self, target: (&str, &str), pie: bool) -> Vec<PathBuf> {
        let model = if pie { "-fPIE" } else { "-fno-pic" };
        let tag = if pie { "pie" } else { "nopic" };
        vec![
            self.cc(&format!("start-{tag}"), START_C, target, &[model]),
            self.cc(&format!("main-{tag}"), MAIN_C, target, &[model]),
            self.cc(&format!("defs-{tag}"), TLS_DEFS_C, target, &[model]),
            self.cc(&format!("ie-{tag}"), TLS_IE_C, target, &["-fPIC", "-ftls-model=initial-exec"]),
            self.cc(&format!("gd-{tag}"), TLS_GD_C, target, &["-fPIC"]),
            self.cc(&format!("desc-{tag}"), TLS_DESC_C, target, &["-fPIC", "-mtls-dialect=desc"]),
        ]
    }
    fn bald(&self, args: &[&str], objs: &[PathBuf], out: &str) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("--no-fork")
            .args(args)
            .args(objs)
            .arg("-o")
            .arg(self.path(out))
            .output()
            .expect("run bald")
    }
    /// bald run as ld.lld, for comparing with lld: run as ld it writes
    /// GNU ld's program headers (no PT_PHDR in a library, PT_GNU_STACK
    /// aligned to 16).
    fn bald_lld_ok(&self, args: &[&str], objs: &[PathBuf], out: &str) -> PathBuf {
        let program = self.path("ld.lld");
        if !program.exists() {
            bald_test_support_base::fs::make_file_link(env!("CARGO_BIN_EXE_bald"), &program).unwrap();
        }
        let o = Command::new(program)
            .args(["--no-fork", "-m", "elf32lriscv"])
            .args(args)
            .args(objs)
            .arg("-o")
            .arg(self.path(out))
            .output()
            .expect("run bald as ld.lld");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        self.path(out)
    }
    fn bald_ok(&self, args: &[&str], objs: &[PathBuf], out: &str) -> PathBuf {
        let o = self.bald(args, objs, out);
        assert!(o.status.success(), "bald {args:?} -o {out}: {}", String::from_utf8_lossy(&o.stderr));
        self.path(out)
    }
    /// A stand-in C library, linked by ld.lld, that provides `__tls_get_addr`.
    #[cfg(target_os = "linux")]
    fn tls_libc(&self, target: (&str, &str)) -> PathBuf {
        let libc = self.cc("libc", "void *__tls_get_addr(void *ti) { return ti; }", target, &["-fPIC"]);
        self.lld_ok(&["-shared", "-soname", "libc.so"], &[libc], "libc.so")
    }
    fn lld_ok(&self, args: &[&str], objs: &[PathBuf], out: &str) -> PathBuf {
        let o = reference_lld(Flavor::LdLld)
            .args(["-m", "elf32lriscv"])
            .args(args)
            .args(objs)
            .arg("-o")
            .arg(self.path(out))
            .output()
            .expect("run ld.lld");
        assert!(o.status.success(), "ld.lld {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        self.path(out)
    }
}

fn run_ok(exe: &Path) {
    let out = Command::new("qemu-riscv32-static").arg(exe).output().expect("run qemu");
    assert!(
        out.status.success() && out.stdout == b"ok\n",
        "{}: exit {:?}, stdout {:?}",
        exe.display(),
        out.status.code(),
        String::from_utf8_lossy(&out.stdout)
    );
}

fn readelf_out(args: &[&str], file: &Path) -> String {
    let out = Command::new(readelf()).args(["-W"]).args(args).arg(file).output().expect("run readelf");
    assert!(out.status.success(), "readelf {args:?} {}", file.display());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn dynamic_tag(text: &str, tag: &str) -> String {
    text.lines()
        .find_map(|line| line.split_once(tag).map(|(_, value)| value.split_whitespace().collect::<Vec<_>>().join(" ")))
        .unwrap_or_default()
}

/// A little-endian u32 at virtual address `va` of an ELF32 image.
#[cfg(target_os = "linux")]
fn word_at(file: &Path, va: u64) -> u32 {
    let data = std::fs::read(file).unwrap();
    let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
    let u16_at = |o: usize| u16::from_le_bytes(data[o..o + 2].try_into().unwrap());
    let (phoff, phnum) = (u32_at(28) as usize, u16_at(44) as usize);
    for i in 0..phnum {
        let ph = phoff + i * 32;
        let (offset, vaddr, filesz) = (u32_at(ph + 4), u32_at(ph + 8), u32_at(ph + 16));
        if u32_at(ph) == 1 && va >= u64::from(vaddr) && va + 4 <= u64::from(vaddr + filesz) {
            return u32_at((u64::from(offset) + va - u64::from(vaddr)) as usize);
        }
    }
    panic!("{va:#x} is not in a loaded segment of {}", file.display());
}

const TARGETS: [(&str, &str); 3] = [("rv32gc", "ilp32d"), ("rv32imac", "ilp32"), ("rv32imafc", "ilp32f")];

#[test]
fn static_programs_run_for_each_abi() {
    if !compiler() || !qemu() {
        return;
    }
    for target in TARGETS {
        let t = T::new();
        let objs = t.program(target, false);
        let exe = t.bald_ok(&["-static"], &objs, "static");
        run_ok(&exe);
        run_ok(&t.bald_ok(&["-static", "--no-relax"], &objs, "norelax"));
        run_ok(&t.bald_ok(&["-static", "--gc-sections", "--icf=all"], &objs, "gc"));
        run_ok(&t.bald_ok(&["-static", "--emit-relocs"], &objs, "emit"));
        let header = readelf_out(&["-h"], &exe);
        assert!(header.contains("ELF32") && header.contains("RISC-V"), "{header}");
        let abi = match target.1 {
            "ilp32d" => "double-float ABI",
            "ilp32f" => "single-float ABI",
            _ => "soft-float ABI",
        };
        assert!(header.contains(abi), "{header}");
        // GNU ld's non-PIE base for RISC-V.
        assert!(header.contains("Entry point address:               0x1"));
    }
}

#[test]
fn relaxation_shortens_rv32_code() {
    if !compiler() {
        return;
    }
    let t = T::new();
    let mut objs = t.program(("rv32gc", "ilp32d"), false);
    // LLVM may emit no small-data inputs. Keep the checked live global in
    // the script-owned section so GP relaxation has a real section owner.
    let main = MAIN_C.replace("int global = 7;", "__attribute__((section(\".sdata\"))) int global = 7;");
    let main = main.replace("CHECK(*global_ptr == 7);", "CHECK(*global_ptr == 7); CHECK(global == 7);");
    objs[1] = t.cc("main-relax", &main, ("rv32gc", "ilp32d"), &["-fno-pic"]);
    let size = |exe: &Path| {
        let sections = readelf_out(&["-S"], exe);
        let line = sections.lines().find(|l| l.contains(" .text ")).unwrap();
        let fields: Vec<&str> = line.split_whitespace().collect();
        let at = fields.iter().position(|f| *f == "PROGBITS").unwrap();
        u64::from_str_radix(fields[at + 3], 16).unwrap()
    };
    // Give GP a typed section owner and leave room inside its signed window.
    // An absolute --defsym value cannot prove how data moves during relaxation.
    let script = t.path("gp.ld");
    std::fs::write(
        &script,
        "SECTIONS { .sdata : { __global_pointer$ = . + 0x700; *(.sdata .sdata.*) } } INSERT AFTER .data;\n",
    )
    .unwrap();
    let gp = script.to_str().unwrap();
    let relaxed_image = t.bald_ok(&["-static", "-T", gp], &objs, "relaxed");
    let plain_image = t.bald_ok(&["-static", "-T", gp, "--no-relax"], &objs, "plain");
    let relaxed = size(&relaxed_image);
    let plain = size(&plain_image);
    assert!(relaxed < plain, "relaxed {relaxed:#x} vs {plain:#x}");
    if qemu() {
        run_ok(&relaxed_image);
        run_ok(&plain_image);
    }
    // Relaxed data accesses go through gp: `lw a0, -N(gp)`.
    let disasm = Command::new("llvm-objdump").args(["-d", "--mattr=+c"]).arg(t.path("relaxed")).output();
    if let Ok(out) = disasm
        && out.status.success()
    {
        assert!(String::from_utf8_lossy(&out.stdout).contains("(gp)"), "{}", String::from_utf8_lossy(&out.stdout));
    }
}

#[test]
fn static_pie_relocates_itself_with_rela_and_relr() {
    if !compiler() {
        return;
    }
    let t = T::new();
    let objs = t.program(("rv32gc", "ilp32d"), true);
    let flags = ["-static", "-pie", "--no-dynamic-linker"];
    let pie = t.bald_ok(&flags, &objs, "spie");
    let ignored_flags = [&flags[..], &["-z", "pack-relative-relocs"]].concat();
    let ignored = t.bald(&ignored_flags, &objs, "spie-gnu-ignored");
    assert!(ignored.status.success(), "{}", String::from_utf8_lossy(&ignored.stderr));
    assert!(String::from_utf8_lossy(&ignored.stderr).contains("-z pack-relative-relocs ignored"));
    assert!(!readelf_out(&["-d"], &t.path("spie-gnu-ignored")).contains("(RELR)"));
    let relr_flags = [&flags[..], &["--pack-dyn-relocs=relr"]].concat();
    let relr = t.bald_lld_ok(&relr_flags, &objs, "spie-relr");
    let reference = t.lld_ok(&relr_flags, &objs, "spie-relr-reference");
    // Elf32_Rela: twelve bytes a record, and the tags say RELA.
    let dynamic = readelf_out(&["-d", "-S"], &pie);
    assert_eq!(dynamic_tag(&dynamic, "(RELAENT)"), "12 (bytes)", "{dynamic}");
    assert!(dynamic.lines().any(|l| l.contains(".rela.dyn") && l.contains(" 0c ")), "{dynamic}");
    // A static PIE has no loader to assign it a module id: none is asked for.
    let relocs = readelf_out(&["-r"], &pie);
    assert!(!relocs.contains("DTPMOD"), "{relocs}");
    assert!(relocs.contains("R_RISCV_RELATIVE") && relocs.contains("R_RISCV_IRELATIVE"), "{relocs}");
    // RELR words are four bytes at ELFCLASS32.
    let packed = readelf_out(&["-d", "-S"], &relr);
    for packed in [packed, readelf_out(&["-d", "-S"], &reference)] {
        assert_eq!(dynamic_tag(&packed, "(RELRENT)"), "4 (bytes)", "{packed}");
        assert!(packed.lines().any(|l| l.contains(".relr.dyn") && l.contains(" 04 ")), "{packed}");
    }
    if qemu() {
        run_ok(&pie);
        run_ok(&t.path("spie-gnu-ignored"));
        run_ok(&relr);
        run_ok(&reference);
    }
}

#[test]
fn relocatable_output_is_elf32_rela_and_links_again() {
    if !compiler() {
        return;
    }
    let t = T::new();
    let objs = t.program(("rv32imac", "ilp32"), false);
    let combined = t.bald_ok(&["-r"], &objs[1..], "combined.o");
    let sections = readelf_out(&["-h", "-S"], &combined);
    assert!(sections.contains("ELF32") && sections.contains("REL (Relocatable file)"));
    let relocation_sections: Vec<&str> = sections.lines().filter(|l| l.contains(" RELA ")).collect();
    assert!(!relocation_sections.is_empty(), "{sections}");
    assert!(relocation_sections.iter().all(|l| l.contains(".rela.") && l.contains(" 0c ")), "{sections}");
    let inputs = vec![objs[0].clone(), combined];
    let exe = t.bald_ok(&["-static"], &inputs, "again");
    let other = t.lld_ok(&["-static"], &inputs, "again-lld");
    if qemu() {
        run_ok(&other);
    }
    if qemu() {
        run_ok(&exe);
    }
}

#[cfg(target_os = "linux")]
const LIB_C: &str = concat!(
    r#"
int lib_data = 5;
int lib_array[4] = {1, 2, 3, 4};
"#,
    include_str!("../fixtures/glibc/dso_tls_inputs.c"),
    r#"
"#
);

#[cfg(target_os = "linux")]
const APP_C: &str = r"
extern int lib_data;
extern int lib_array[4];
extern __thread int lib_tls;
extern int lib_fn(int);
extern int lib_get_tls(void);
__thread int ext_tls = 3;
int exe_callback(int x) { return x + 1; }
int *data_ptr = &lib_data;
int _start(void) {
  return lib_fn(1) + lib_data + lib_array[2] + lib_tls + lib_get_tls() + *data_ptr;
}
";

/// Dynamic symbols, relocation-type counts, dynamic tags and non-LOAD
/// program headers (with alignment): what two linkers must agree on.
#[cfg(target_os = "linux")]
fn dynamic_shape(file: &Path, stack_alignment: &str) -> Vec<String> {
    let mut shape = bald_test_support_elf::elf_metadata::dynamic_symbol_shape(&readelf_out(&["--dyn-syms"], file));
    shape.extend(bald_test_support_elf::elf_metadata::relocation_symbol_shape(&readelf_out(&["-r"], file), "R_RISCV"));
    for line in readelf_out(&["-d"], file).lines() {
        if let Some(tag) = line.split_whitespace().nth(1)
            && tag.starts_with('(')
        {
            shape.push(format!("tag {tag}"));
        }
    }
    for fields in bald_test_support_elf::elf_metadata::comparable_program_headers(&readelf_out(&["-l"], file)) {
        if fields[0] == "GNU_STACK" {
            // F359: GNU's RISC-V psABI default is 16, LLD's is zero.
            // Assert each frontend before normalizing this deliberate difference.
            assert_eq!(fields.last().copied(), Some(stack_alignment), "{}", file.display());
            shape.push("phdr GNU_STACK".into());
        } else {
            shape.push(format!("phdr {} {}", fields[0], fields[fields.len() - 1]));
        }
    }
    shape.sort();
    shape
}

#[test]
#[cfg(target_os = "linux")]
fn shared_library_matches_lld() {
    if !compiler() {
        return;
    }
    for desc in [false, true] {
        let t = T::new();
        let target = ("rv32gc", "ilp32d");
        let dialect: &[&str] = if desc { &["-fPIC", "-mtls-dialect=desc"] } else { &["-fPIC"] };
        let lib = vec![t.cc("lib", LIB_C, target, dialect)];
        let libc = t.tls_libc(target);
        let inputs = [lib, vec![libc]].concat();
        let ours = t.bald_lld_ok(&["-shared", "-soname", "libt.so"], &inputs, "bald.so");
        let theirs = t.lld_ok(&["-shared", "-soname", "libt.so"], &inputs, "lld.so");
        assert_eq!(dynamic_shape(&ours, "0"), dynamic_shape(&theirs, "0"), "desc={desc}");
        let relocs = readelf_out(&["-r"], &ours);
        if desc {
            // R_RISCV_TLSDESC (12), which binutils 2.42 cannot name yet.
            assert!(relocs.contains("0000000c") || relocs.contains("R_RISCV_TLSDESC"), "{relocs}");
        } else {
            assert!(relocs.contains("R_RISCV_TLS_DTPMOD32"));
            assert!(relocs.contains("R_RISCV_TLS_DTPREL32"));
        }
        // A general-dynamic tls_index is two words: its DTPREL32 sits four
        // bytes after its DTPMOD32, never eight.
        let mut modules = Vec::new();
        let mut offsets = Vec::new();
        for line in relocs.lines().filter(|l| l.contains("ext_tls")) {
            let at = u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap();
            if line.contains("DTPMOD32") {
                modules.push(at);
            } else if line.contains("DTPREL32") {
                offsets.push(at);
            }
        }
        assert_eq!(modules.iter().map(|m| m + 4).collect::<Vec<_>>(), offsets, "{relocs}");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn dynamic_executable_plt_and_tls() {
    if !compiler() {
        return;
    }
    let t = T::new();
    let target = ("rv32gc", "ilp32d");
    let lib = t.cc("lib", LIB_C, target, &["-fPIC"]);
    let libc = t.tls_libc(target);
    let so = t.bald_ok(&["-shared", "-soname", "libt.so"], &[lib, libc], "libt.so");
    // libt.so needs libc.so, which GNU ld finds through -rpath-link, not
    // beside libt.so.
    let dir = t.path("");
    let dir = dir.to_str().unwrap();
    let interp = ["-dynamic-linker", "/lib/ld-linux-riscv32-ilp32d.so.1", "-rpath-link", dir];
    let app = t.cc("app", APP_C, target, &["-fno-pic"]);
    let exe = t.bald_ok(&interp, &[app, so.clone()], "app");
    let app_pie = t.cc("app-pie", APP_C, target, &["-fPIE"]);
    let pie = t.bald_ok(&[&interp[..], &["-pie"]].concat(), &[app_pie, so.clone()], "app-pie");
    for image in [&exe, &pie] {
        let relocs = readelf_out(&["-r"], image);
        assert!(relocs.contains("R_RISCV_JUMP_SLOT"), "{relocs}");
        assert!(relocs.contains("R_RISCV_TLS_TPREL32"), "{relocs}");
        let tags = readelf_out(&["-d"], image);
        assert_eq!(dynamic_tag(&tags, "(PLTREL)"), "RELA", "{tags}");
        assert!(tags.contains("(PLTRELSZ)"), "{tags}");
    }
    // The PLT: PLT0 scales the entry offset by 2 (4-byte .got.plt slots)
    // and every load is `lw`; an entry reads its own .got.plt slot.
    let sections = readelf_out(&["-S"], &exe);
    let addr_of = |name: &str| {
        let line = sections
            .lines()
            .find(|l| l.contains(&format!(" {name} ")))
            .unwrap_or_else(|| panic!("no {name}: {sections}"));
        let fields: Vec<&str> = line.split_whitespace().collect();
        let at = fields.iter().position(|f| *f == "PROGBITS").unwrap();
        u64::from_str_radix(fields[at + 1], 16).unwrap()
    };
    let plt = addr_of(".plt");
    let got_plt = addr_of(".got.plt");
    assert_eq!(word_at(&exe, plt + 8) & 0x707f, 0x2003, "PLT0 lw t3");
    assert_eq!(word_at(&exe, plt + 20), 0x0023_5313, "srli t1, t1, 2");
    assert_eq!(word_at(&exe, plt + 24), 0x0042_a283, "lw t0, 4(t0)");
    let auipc = word_at(&exe, plt + 32);
    let load = word_at(&exe, plt + 36);
    assert_eq!(load & 0x707f, 0x2003, "PLT entry lw");
    let hi = i64::from((auipc & 0xffff_f000) as i32);
    let lo = i64::from((load as i32) >> 20);
    assert_eq!((plt as i64 + 32 + hi + lo) as u64, got_plt + 8, "first entry reads .got.plt[2]");
    // Its lazy slot starts at PLT0.
    assert_eq!(u64::from(word_at(&exe, got_plt + 8)), plt);
    // Same shape as lld's for the shared library link.
    let (lib, libc) = (t.path("lib.o"), t.path("libc.so"));
    let args = ["-shared", "-soname", "libt.so"];
    let lld_so = t.lld_ok(&args, &[lib.clone(), libc.clone()], "lld-libt.so");
    let ours = t.bald_lld_ok(&args, &[lib, libc], "bald-lld-libt.so");
    let gnu_shape = dynamic_shape(&so, "0x10");
    let mut lld_shape = dynamic_shape(&lld_so, "0");
    assert!(!gnu_shape.iter().any(|field| field == "phdr PHDR 0x4"));
    assert!(lld_shape.iter().any(|field| field == "phdr PHDR 0x4"));
    lld_shape.retain(|field| field != "phdr PHDR 0x4");
    assert_eq!(gnu_shape, lld_shape);
    assert_eq!(dynamic_shape(&ours, "0"), dynamic_shape(&lld_so, "0"));
}

#[test]
fn widths_abis_and_attributes_must_agree() {
    if !compiler() {
        return;
    }
    let t = T::new();
    let f = "int f(void) { return 1; }";
    let d = t.cc("d", f, ("rv32gc", "ilp32d"), &[]);
    let soft = t.cc("soft", f, ("rv32gc", "ilp32"), &[]);
    let rv64 = t.path("rv64.o");
    let out = Command::new("clang")
        .args(["--target=riscv64-unknown-linux-gnu", "-c"])
        .arg(t.path("d.c"))
        .arg("-o")
        .arg(&rv64)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let attr_src = t.path("attr.s");
    std::fs::write(&attr_src, ".attribute arch, \"rv64i2p1\"\n.globl g\ng: ret\n").unwrap();
    let attr = t.path("attr.o");
    let out = Command::new("clang")
        .args(["--target=riscv32-unknown-linux-gnu", "-march=rv32gc", "-c"])
        .arg(&attr_src)
        .arg("-o")
        .arg(&attr)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let fails = |objs: &[PathBuf], want: &str| {
        let o = t.bald(&["-e", "f"], objs, "bad");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && err.contains(want), "{err}");
    };
    fails(&[d.clone(), rv64.clone()], "(ELFCLASS64) does not match");
    fails(&[rv64, d.clone()], "(ELFCLASS32) does not match");
    fails(&[d.clone(), soft], "floating-point ABI");
    fails(&[d.clone(), attr], "names rv64i2p1 but the object is rv32");
    // EF_RISCV_RV64ILP32 describes 64-bit code; an ELFCLASS32 object with it
    // is for a machine it is not.
    let mut bytes = std::fs::read(&d).unwrap();
    bytes[36] |= 0x20;
    let ilp32_on_rv64 = t.path("rv64ilp32.o");
    std::fs::write(&ilp32_on_rv64, bytes).unwrap();
    fails(&[ilp32_on_rv64], "RV64ILP32");
    // The emulation GCC's RV32 driver passes is accepted.
    for emulation in ["elf32lriscv", "elf32lriscv_ilp32f", "elf32lriscv_ilp32"] {
        let o = t.bald(&["-m", emulation, "-e", "f"], std::slice::from_ref(&d), "good");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
}
