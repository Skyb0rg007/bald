//! The big-endian forms of bald's little-endian targets: aarch64_be, armeb
//! (BE8), big-endian RV64 and RV32, and sh4eb.
//!
//! There is no big-endian glibc on the host, so the programs are
//! freestanding: raw Linux syscalls, and a start routine that does what a C
//! library would — apply the image's own RELATIVE, RELR and IRELATIVE
//! relocations (a static PIE relocates itself), copy PT_TLS into a block and
//! point the thread pointer at its TCB, and supply `__tls_get_addr` for the
//! one module. The program exercises data words of every width, function
//! pointers, every TLS access model, IFUNC (not on SH-4, which has none),
//! ARM/Thumb interworking and thunks, and exits with the number of failed
//! checks.
//!
//! Every program is linked twice: from big-endian objects, and from its
//! little-endian twin — the same sources compiled for the little-endian
//! target. The twins run under qemu (big-endian RISC-V has no qemu, so there
//! only the little-endian one runs), and the two images must be the same
//! image in two byte orders: equal sections, segments, symbols, relocation
//! records and disassembly, and equal values in every data word. That is how
//! the big-endian RISC-V images are checked, beside GNU ld's and mold's.
//! Shared libraries and the executables that use them cannot run without a
//! loader; their dynamic tables are compared with mold's (GNU ld's for ARM
//! big-endian, which mold does not support), and with the little-endian twin's.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::{available, readelf};

const RT_H: &str = r#"
typedef unsigned int u32;
typedef unsigned long ulong;
#if defined(__aarch64__)
#define SYS_WRITE 64
#define SYS_EXIT 93
static inline long sys3(long n, long a, long b, long c) {
  register long x8 asm("x8") = n;
  register long x0 asm("x0") = a;
  register long x1 asm("x1") = b;
  register long x2 asm("x2") = c;
  asm volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
  return x0;
}
#elif defined(__arm__)
#define SYS_WRITE 4
#define SYS_EXIT 1
static inline long sys3(long n, long a, long b, long c) {
  register long r7 asm("r7") = n;
  register long r0 asm("r0") = a;
  register long r1 asm("r1") = b;
  register long r2 asm("r2") = c;
  asm volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2) : "memory");
  return r0;
}
#elif defined(__riscv)
#define SYS_WRITE 64
#define SYS_EXIT 93
static inline long sys3(long n, long a, long b, long c) {
  register long a7 asm("a7") = n;
  register long a0 asm("a0") = a;
  register long a1 asm("a1") = b;
  register long a2 asm("a2") = c;
  asm volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2) : "memory");
  return a0;
}
#elif defined(__sh__)
#define SYS_WRITE 4
#define SYS_EXIT 1
static inline long sys3(long n, long a, long b, long c) {
  register long r3 asm("r3") = n;
  register long r4 asm("r4") = a;
  register long r5 asm("r5") = b;
  register long r6 asm("r6") = c;
  register long r0 asm("r0");
  asm volatile("trapa #0x13" : "=r"(r0) : "r"(r3), "r"(r4), "r"(r5), "r"(r6) : "memory");
  return r0;
}
#endif
static inline void rt_exit(int code) {
  sys3(SYS_EXIT, code, 0, 0);
  for (;;) {
  }
}
static inline void rt_puts(const char *s) {
  long n = 0;
  while (s[n]) n++;
  sys3(SYS_WRITE, 1, (long)s, n);
}
"#;

/// The start routine. A static image's tls_index module id must already be
/// 1 — there is no loader to fill it in — so a TLS dynamic relocation is a
/// linker bug (exit 121), as is a relocation record of the wrong size (120).
const START_C: &str = concat!(
    r#"
#include "rt.h"
#if __SIZEOF_POINTER__ == 8
typedef struct { u32 p_type, p_flags; ulong p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align; } Phdr;
#define R_TYPE(i) ((i) & 0xffffffff)
#else
typedef struct { u32 p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align; } Phdr;
#define R_TYPE(i) ((i) & 0xff)
#endif
typedef struct { ulong r_offset, r_info; long r_addend; } Rela;
typedef struct { ulong r_offset, r_info; } Rel;
typedef struct { long d_tag; ulong d_val; } Dyn;
#if defined(__aarch64__)
#define R_RELATIVE 1027
#define R_IRELATIVE 1032
#define TCB 16
#define DTV_BIAS 0
#define SET_TP(p) asm volatile("msr tpidr_el0, %0" ::"r"(p))
asm(".globl _start\n_start:\nmov x0, sp\nbl rt_start\n");
#elif defined(__arm__)
#define USE_REL 1
#define R_RELATIVE 23
#define R_IRELATIVE 160
#define TCB 8
#define DTV_BIAS 0
#define SET_TP(p) sys3(0xf0005, (long)(p), 0, 0)
asm(".arm\n.globl _start\n.type _start, %function\n_start:\nmov r0, sp\nbl rt_start\n");
#elif defined(__riscv)
#define R_RELATIVE 3
#define R_IRELATIVE 58
#define TCB 0
#define DTV_BIAS 0x800
#define SET_TP(p) asm volatile("mv tp, %0" ::"r"(p))
asm(".globl _start\n_start:\n.option push\n.option norelax\n"
    "lla gp, __global_pointer$\n.option pop\nmv a0, sp\ncall rt_start\n");
#elif defined(__sh__)
#define R_RELATIVE 165
#define TCB 8
#define DTV_BIAS 0
#define SET_TP(p) asm volatile("ldc %0, gbr" ::"r"(p))
asm(".globl _start\n_start:\nmov r15, r4\nmova 1f, r0\nmov.l 1f, r1\nadd r0, r1\n"
    "jmp @r1\nnop\n.align 2\n1: .long rt_start - 1b\n");
#endif
#ifdef __PIE__
extern Dyn _DYNAMIC[] __attribute__((visibility("hidden")));
#else
extern Dyn _DYNAMIC[] __attribute__((weak, visibility("hidden")));
#endif
#ifdef R_IRELATIVE
#ifdef USE_REL
extern const Rel __rel_iplt_start[] __attribute__((weak, visibility("hidden")));
extern const Rel __rel_iplt_end[] __attribute__((weak, visibility("hidden")));
#else
extern const Rela __rela_iplt_start[] __attribute__((weak, visibility("hidden")));
extern const Rela __rela_iplt_end[] __attribute__((weak, visibility("hidden")));
#endif
#endif
int main(void);
static unsigned char tls_area[8192] __attribute__((aligned(64)));
static unsigned char *tls_block;
typedef ulong (*resolver)(void);
__attribute__((used)) void rt_start(ulong *sp) {
"#,
    include_str!("../fixtures/glibc/initial_stack.inc"),
    r#"  if ((ulong)_DYNAMIC) {
    const unsigned char *rel = 0;
    const ulong *relr = 0;
    ulong relsz = 0, relent = 0, relrsz = 0;
    for (const Dyn *d = _DYNAMIC; d->d_tag; d++) {
      if (d->d_tag == 7 || d->d_tag == 17) rel = (const unsigned char *)(base + d->d_val);
      if (d->d_tag == 8 || d->d_tag == 18) relsz = d->d_val;
      if (d->d_tag == 9 || d->d_tag == 19) relent = d->d_val;
      if (d->d_tag == 36) relr = (const ulong *)(base + d->d_val);
      if (d->d_tag == 35) relrsz = d->d_val;
    }
#ifdef USE_REL
    if (rel && relent != sizeof(Rel)) rt_exit(120);
#else
    if (rel && relent != sizeof(Rela)) rt_exit(120);
#endif
    const ulong bits = 8 * sizeof(ulong) - 1;
    ulong *where = 0;
    for (ulong i = 0; i < relrsz / sizeof(ulong); i++) {
      if (!(relr[i] & 1)) {
        where = (ulong *)(base + relr[i]);
        *where++ += base;
      } else {
        for (ulong b = 0; b < bits; b++)
          if ((relr[i] >> (b + 1)) & 1) where[b] += base;
        where += bits;
      }
    }
    for (int pass = 0; pass < 2; pass++)
      for (ulong at = 0; relent && at < relsz; at += relent) {
#ifdef USE_REL
        const Rel *r = (const Rel *)(rel + at);
        ulong *place = (ulong *)(base + r->r_offset);
        ulong addend = *place;
#else
        const Rela *r = (const Rela *)(rel + at);
        ulong *place = (ulong *)(base + r->r_offset);
        ulong addend = r->r_addend;
#endif
        /* A whole-word load: a narrower one would sit at an offset that
           depends on the byte order, and the twins would differ. */
        ulong type = R_TYPE(*(volatile const ulong *)&r->r_info);
        if (type == R_RELATIVE) {
          if (pass == 0) *place = base + addend;
#ifdef R_IRELATIVE
        } else if (type == R_IRELATIVE) {
          if (pass == 1) *place = ((resolver)(base + addend))();
#endif
        } else {
          rt_exit(121);
        }
      }
  }
  for (ulong i = 0; i < phnum; i++) {
    if (phdr[i].p_type != 7) continue;
    ulong align = phdr[i].p_align ? phdr[i].p_align : 1;
    tls_block = tls_area + ((TCB + align - 1) & ~(align - 1));
    const unsigned char *image = (const unsigned char *)(base + phdr[i].p_vaddr);
    for (ulong k = 0; k < phdr[i].p_memsz; k++)
      tls_block[k] = k < phdr[i].p_filesz ? image[k] : 0;
  }
  SET_TP(tls_area);
#ifdef R_IRELATIVE
#ifdef USE_REL
  for (const Rel *r = __rel_iplt_start; r < __rel_iplt_end; r++) {
    ulong *place = (ulong *)(base + r->r_offset);
    *place = ((resolver)(base + *place))();
  }
#else
  for (const Rela *r = __rela_iplt_start; r < __rela_iplt_end; r++)
    *(ulong *)(base + r->r_offset) = ((resolver)(base + r->r_addend))();
#endif
#endif
  rt_exit(main());
}
typedef struct { ulong module, offset; } tls_index;
void *__tls_get_addr(tls_index *ti) {
  if (ti->module != 1) rt_exit(122);
  return tls_block + ti->offset + DTV_BIAS;
}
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
short half = 0x1234;
__thread int tls_le = 11;
__thread int tls_bss;
extern int get_ie(void), get_gd(void);
extern int *addr_gd(void);
#ifndef __sh__
static int impl(void) { return 42; }
static void *resolve(void) { void *p = (void *)(impl); __asm__("" : "+r"(p)); return p; }
int ifunc_fn(void) __attribute__((ifunc("resolve")));
#endif
#ifdef __arm__
extern int thumb_calls(int);
extern int get_desc_arm(void), get_desc_thumb(void);
__attribute__((noinline)) int arm_leaf(int x) { return x; }
#endif
__attribute__((noinline)) int add1(int x) { return x + 1; }
#define CHECK(c) do { if (!(c)) { rt_puts("FAIL: " #c "\n"); fails++; } } while (0)
int main(void) {
  int fails = 0;
  CHECK(*global_ptr == 7);
  CHECK(fn_ptr() == 3);
  CHECK(names[2][1] == 'w');
  /* On a 32-bit target the halves' offsets depend on the byte order; the
     twins' data comparison covers the value there. */
#if __SIZEOF_POINTER__ == 8
  CHECK(wide == 0x1122334455667788LL);
#endif
  CHECK(half == 0x1234);
  CHECK(tls_le == 11);
  tls_bss = 5;
  CHECK(tls_bss == 5);
  CHECK(get_ie() == 22);
  CHECK(get_gd() == 33);
  CHECK(*addr_gd() == 33);
#ifndef __sh__
  CHECK(ifunc_fn() == 42);
  int (*ip)(void) = ifunc_fn;
  CHECK(ip() == 42);
#endif
#ifdef __arm__
  CHECK(thumb_calls(1) == 1 + 1001 + 2);
#ifdef HAVE_DESC
  CHECK(get_desc_arm() == 44);
  CHECK(get_desc_thumb() == 44);
#endif
#endif
  CHECK(add1(add1(1)) == 3);
  if (!fails) rt_puts("ok\n");
  return fails;
}
"#;

/// Thread-locals and their accessors, compiled once per model with `-D`.
const TLS_C: &str = r"
#ifdef DEFS
__thread int tls_ie_var = 22;
__thread int tls_gd_var = 33;
__thread int tls_desc_var = 44;
#endif
#ifdef IE
extern __thread int tls_ie_var;
int get_ie(void) { return tls_ie_var; }
#endif
#ifdef GD
extern __thread int tls_gd_var;
int get_gd(void) { return tls_gd_var; }
int *addr_gd(void) { return &tls_gd_var; }
#endif
";

/// ARM TLS descriptors (GCC's `-mtls-dialect=gnu2`), in ARM and Thumb code:
/// kept in a shared library, relaxed to local-exec in an executable.
const DESC_C: &str = r"
extern __thread int tls_desc_var;
#ifdef __thumb__
int get_desc_thumb(void) { return tls_desc_var; }
#else
int get_desc_arm(void) { return tls_desc_var; }
#endif
";

/// Thumb code calling ARM code, and a Thumb tail call (`b.w`) into ARM code,
/// which cannot change state and so goes through a thunk.
const THUMB_C: &str = r"
extern int arm_leaf(int);
__attribute__((noinline)) int thumb_leaf(int x) { return x + 1000; }
__attribute__((noinline)) int tail_to_arm(int x) { return arm_leaf(x + 1); }
int thumb_calls(int x) { return arm_leaf(x) + thumb_leaf(x) + tail_to_arm(x); }
";

const LIB_C: &str = concat!(
    r#"
int lib_data = 5;
"#,
    include_str!("../fixtures/glibc/dso_tls_inputs.c"),
    r#"
#ifndef __sh__
static int lib_impl(void) { return 42; }
static void *lib_resolve(void) { void *p = (void *)(lib_impl); __asm__("" : "+r"(p)); return p; }
int lib_ifunc(void) __attribute__((ifunc("lib_resolve")));
int call_ifunc(void) { return lib_ifunc(); }
#endif
"#
);

const APP_C: &str = r"
extern int lib_data;
extern __thread int lib_tls;
extern int lib_fn(int);
extern int lib_get_tls(void);
__thread int ext_tls = 3;
int exe_callback(int x) { return x + 1; }
int *data_ptr = &lib_data;
int _start(void) {
  return lib_fn(1) + lib_data + lib_tls + lib_get_tls() + *data_ptr;
}
";

struct Variant {
    name: &'static str,
    /// The compiler for the big-endian objects, and its little-endian twin.
    cc: &'static [&'static str],
    cc_le: &'static [&'static str],
    qemu: Option<&'static str>,
    qemu_le: &'static str,
    objdump: &'static str,
    /// mold's emulation for this target, and the little-endian one's.
    emulation: &'static str,
    emulation_le: &'static str,
    /// What a big-endian link needs besides the objects.
    args: &'static [&'static str],
    /// GNU ld for this target, if the host has one that speaks big-endian.
    gnu_ld: Option<&'static [&'static str]>,
}

const AARCH64_BE: Variant = Variant {
    name: "aarch64_be",
    cc: &["clang", "--target=aarch64_be-linux-gnu"],
    cc_le: &["clang", "--target=aarch64-linux-gnu"],
    qemu: Some("qemu-aarch64_be-static"),
    qemu_le: "qemu-aarch64-static",
    objdump: "aarch64-linux-gnu-objdump",
    emulation: "aarch64linuxb",
    emulation_le: "aarch64linux",
    args: &[],
    gnu_ld: Some(&["aarch64-linux-gnu-ld", "-EB", "-m", "aarch64linuxb"]),
};

const ARMEB: Variant = Variant {
    name: "armeb",
    cc: &["clang", "--target=armeb-linux-gnueabihf", "-march=armv7-a", "-mtp=cp15"],
    cc_le: &["clang", "--target=arm-linux-gnueabihf", "-march=armv7-a", "-mtp=cp15"],
    qemu: Some("qemu-armeb-static"),
    qemu_le: "qemu-arm-static",
    objdump: "arm-linux-gnueabihf-objdump",
    emulation: "armelfb_linux_eabi",
    emulation_le: "armelf_linux_eabi",
    args: &["--be8"],
    gnu_ld: Some(&["arm-linux-gnueabihf-ld", "-EB", "--be8"]),
};

const RISCV64_BE: Variant = Variant {
    name: "riscv64be",
    cc: &["riscv64-linux-gnu-gcc", "-mbig-endian"],
    cc_le: &["riscv64-linux-gnu-gcc", "-mlittle-endian"],
    qemu: None,
    qemu_le: "qemu-riscv64-static",
    objdump: "riscv64-linux-gnu-objdump",
    emulation: "elf64briscv",
    emulation_le: "elf64lriscv",
    args: &[],
    gnu_ld: Some(&["riscv64-linux-gnu-ld", "-EB", "-m", "elf64briscv"]),
};

const RISCV32_BE: Variant = Variant {
    name: "riscv32be",
    cc: &["riscv64-linux-gnu-gcc", "-mbig-endian", "-march=rv32gc", "-mabi=ilp32d"],
    cc_le: &["riscv64-linux-gnu-gcc", "-mlittle-endian", "-march=rv32gc", "-mabi=ilp32d"],
    qemu: None,
    qemu_le: "qemu-riscv32-static",
    objdump: "riscv64-linux-gnu-objdump",
    emulation: "elf32briscv",
    emulation_le: "elf32lriscv",
    args: &[],
    gnu_ld: Some(&["riscv64-linux-gnu-ld", "-EB", "-m", "elf32briscv"]),
};

const SH4EB: Variant = Variant {
    name: "sh4eb",
    cc: &["sh4-linux-gnu-gcc", "-mb", "-m4"],
    cc_le: &["sh4-linux-gnu-gcc", "-ml", "-m4"],
    qemu: Some("qemu-sh4eb-static"),
    qemu_le: "qemu-sh4-static",
    objdump: "sh4-linux-gnu-objdump",
    emulation: "shelf_linux",
    emulation_le: "shlelf_linux",
    args: &[],
    // The host's sh4 binutils link little-endian only.
    gnu_ld: None,
};

const VARIANTS: [&Variant; 5] = [&AARCH64_BE, &ARMEB, &RISCV64_BE, &RISCV32_BE, &SH4EB];

const MOLD: &str = "/dev/shm/bald-mold-attribution-build/release/mold";
const ARM_GCC: &str = "arm-linux-gnueabihf-gcc";

fn arm_gcc() -> bool {
    available(ARM_GCC)
}

impl Variant {
    fn is(&self, name: &str) -> bool {
        self.name == name
    }
    /// Both compilers, the objdump that reads the target, and the
    /// little-endian twin's qemu: what every test here needs.
    fn usable(&self) -> bool {
        let ok = available(self.cc[0]) && available(self.objdump) && available(self.qemu_le) && available(readelf());
        if !ok {
            eprintln!("skipping {}: compiler, objdump or qemu missing", self.name);
        }
        ok
    }
    /// The emulator that runs the big-endian image, if the host has it.
    fn qemu(&self) -> Option<&'static str> {
        self.qemu.filter(|qemu| available(qemu))
    }
}

fn mold() -> bool {
    Path::new(MOLD).exists()
}

struct T {
    dir: tempfile::TempDir,
    v: &'static Variant,
}

impl T {
    fn new(v: &'static Variant) -> T {
        let t = T { dir: tempfile::tempdir().expect("tempdir"), v };
        std::fs::write(t.path("rt.h"), RT_H).expect("write rt.h");
        t
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    /// Compile `source` into `<name>-be.o` or `<name>-le.o`.
    fn cc(&self, big: bool, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let compiler = if big { self.v.cc } else { self.v.cc_le };
        self.compile(compiler, big, name, source, flags)
    }
    /// The same with GCC, for armeb's TLS descriptors, which clang does not
    /// emit for ARM.
    fn arm_gcc(&self, big: bool, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let order = if big { "-mbig-endian" } else { "-mlittle-endian" };
        self.compile(&[ARM_GCC, order], big, name, source, flags)
    }
    fn compile(&self, compiler: &[&str], big: bool, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let src = self.path(&format!("{name}.c"));
        std::fs::write(&src, source).expect("write source");
        let obj = self.path(&format!("{name}-{}.o", if big { "be" } else { "le" }));
        let out = Command::new(compiler[0])
            .args(&compiler[1..])
            .args(["-O2", "-ffreestanding", "-fno-builtin", "-ffunction-sections", "-fdata-sections", "-c"])
            .args(flags)
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .expect("run the compiler");
        assert!(out.status.success(), "{} {name}: {}", self.v.name, String::from_utf8_lossy(&out.stderr));
        obj
    }
    /// The test program's objects (without the start routine, which
    /// `start` compiles), position-dependent or PIE.
    fn program(&self, big: bool, pie: bool) -> Vec<PathBuf> {
        let model = if pie { "-fPIE" } else { "-fno-pic" };
        let tag = if pie { "pie" } else { "nopic" };
        let desc = self.v.is("armeb") && arm_gcc();
        let main_flags: &[&str] = if desc { &[model, "-DHAVE_DESC"] } else { &[model] };
        let mut objs = vec![
            self.cc(big, &format!("main-{tag}"), MAIN_C, main_flags),
            self.cc(big, &format!("defs-{tag}"), TLS_C, &[model, "-DDEFS"]),
            self.cc(big, "ie", TLS_C, &["-fPIC", "-ftls-model=initial-exec", "-DIE"]),
            self.cc(big, "gd", TLS_C, &["-fPIC", "-DGD"]),
        ];
        if self.v.is("armeb") {
            objs.push(self.cc(big, &format!("thumb-{tag}"), THUMB_C, &[model, "-mthumb"]));
        }
        if desc {
            let gnu2 = ["-fPIC", "-mtls-dialect=gnu2"];
            let arm = [&gnu2[..], &["-marm"]].concat();
            objs.push(self.arm_gcc(big, "desc-arm", DESC_C, &arm));
            let thumb = [&gnu2[..], &["-mthumb"]].concat();
            objs.push(self.arm_gcc(big, "desc-thumb", DESC_C, &thumb));
        }
        objs
    }
    fn start(&self, big: bool, pie: bool) -> PathBuf {
        let (model, tag) = if pie { ("-fPIE", "start-pie") } else { ("-fno-pic", "start-nopic") };
        self.cc(big, tag, START_C, &[model])
    }
    fn bald(&self, big: bool, args: &[&str], objs: &[PathBuf], out: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("--no-fork")
            .args(if big { self.v.args } else { &[] })
            .args(args)
            .args(objs)
            .arg("-o")
            .arg(self.path(out))
            .output()
            .expect("run bald")
    }
    fn bald_ok(&self, big: bool, args: &[&str], objs: &[PathBuf], out: &str) -> PathBuf {
        let o = self.bald(big, args, objs, out);
        assert!(o.status.success(), "{}: bald {args:?} -o {out}: {}", self.v.name, String::from_utf8_lossy(&o.stderr));
        self.path(out)
    }
    /// mold is the dynamic-table reference except for ARM big-endian,
    /// which it does not support. GNU ld supplies that independent oracle.
    fn reference_ok(&self, big: bool, args: &[&str], objs: &[PathBuf], out: &str) -> PathBuf {
        let mut command = if big && self.v.is("armeb") {
            let ld = self.v.gnu_ld.expect("ARM big-endian GNU reference");
            let mut command = Command::new(ld[0]);
            command.args(&ld[1..]).arg("--hash-style=both");
            command
        } else {
            let emulation = if big { self.v.emulation } else { self.v.emulation_le };
            let mut command = Command::new(MOLD);
            command.args(["-m", emulation]);
            command
        };
        let o = command.args(args).args(objs).arg("-o").arg(self.path(out)).output().expect("run reference linker");
        assert!(o.status.success(), "{}: reference {args:?}: {}", self.v.name, String::from_utf8_lossy(&o.stderr));
        self.path(out)
    }
    /// Run a program that prints "ok" and exits zero when every check held.
    /// The big-endian one runs where the host has its emulator.
    fn run_ok(&self, big: bool, exe: &Path) {
        let qemu = if big {
            match self.v.qemu() {
                Some(qemu) => qemu,
                None => return,
            }
        } else {
            self.v.qemu_le
        };
        let out = Command::new(qemu).arg(exe).output().expect("run qemu");
        assert!(
            out.status.success() && out.stdout == b"ok\n",
            "{}: {}: exit {:?}, stdout {:?}",
            self.v.name,
            exe.display(),
            out.status.code(),
            String::from_utf8_lossy(&out.stdout)
        );
    }
    /// Link the program both ways round with `args`, run both, and check the
    /// two images are one image in two byte orders.
    fn twins(&self, pie: bool, args: &[&str], out: &str) -> (PathBuf, PathBuf) {
        let mut images = Vec::new();
        for big in [true, false] {
            let objs = [vec![self.start(big, pie)], self.program(big, pie)].concat();
            let name = format!("{out}-{}", if big { "be" } else { "le" });
            let exe = self.bald_ok(big, args, &objs, &name);
            self.run_ok(big, &exe);
            images.push(exe);
        }
        let le = images.pop().unwrap();
        let be = images.pop().unwrap();
        assert_twins(self.v, &be, &le);
        (be, le)
    }
}

fn tool_out(tool: &str, args: &[&str], file: &Path) -> String {
    let out = Command::new(tool).args(args).arg(file).output().unwrap_or_else(|e| panic!("run {tool}: {e}"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && stderr.trim().is_empty(), "{tool} {args:?} {}: {stderr}", file.display());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn readelf_out(args: &[&str], file: &Path) -> String {
    let args = [&["-W"][..], args].concat();
    tool_out(readelf(), &args, file)
}

/// Just enough ELF, in either class and byte order, to read words at
/// addresses and list the symbols and sections.
struct Elf {
    data: Vec<u8>,
    big: bool,
    wide: bool,
    /// (name, sh_type, sh_flags, sh_addr, sh_offset, sh_size)
    sections: Vec<(String, u32, u64, u64, u64, u64)>,
    /// (name, st_value, st_size, st_info, st_shndx)
    symbols: Vec<(String, u64, u64, u8, u16)>,
}

impl Elf {
    fn read(path: &Path) -> Elf {
        let data = std::fs::read(path).unwrap();
        let mut elf = Elf { big: data[5] == 2, wide: data[4] == 2, data, sections: Vec::new(), symbols: Vec::new() };
        let (shoff, shentsize, shnum, shstrndx) = if elf.wide {
            (elf.uint(40, 8), 64, elf.uint(60, 2), elf.uint(62, 2))
        } else {
            (elf.uint(32, 4), 40, elf.uint(48, 2), elf.uint(50, 2))
        };
        let header = |elf: &Elf, i: u64| {
            let at = (shoff + i * shentsize) as usize;
            let w = if elf.wide { 8 } else { 4 };
            let field = |k: usize| elf.uint(at + 8 + k * w, w);
            (
                elf.uint(at, 4),
                elf.uint(at + 4, 4) as u32,
                field(0),
                field(1),
                field(2),
                field(3),
                elf.uint(at + 8 + 4 * w, 4),
            )
        };
        let strtab = header(&elf, shstrndx);
        let name = |elf: &Elf, table: u64, at: u64| {
            let start = (table + at) as usize;
            let end = start + elf.data[start..].iter().position(|&b| b == 0).unwrap();
            String::from_utf8_lossy(&elf.data[start..end]).into_owned()
        };
        let mut symtab = None;
        for i in 0..shnum {
            let (sh_name, sh_type, flags, addr, offset, size, link) = header(&elf, i);
            elf.sections.push((name(&elf, strtab.4, sh_name), sh_type, flags, addr, offset, size));
            if sh_type == 2 {
                symtab = Some((offset, size, header(&elf, link).4));
            }
        }
        if let Some((offset, size, names)) = symtab {
            let entsize = if elf.wide { 24 } else { 16 };
            for at in (offset..offset + size).step_by(entsize) {
                let at = at as usize;
                let symbol = if elf.wide {
                    (
                        elf.uint(at, 4),
                        elf.uint(at + 8, 8),
                        elf.uint(at + 16, 8),
                        elf.data[at + 4],
                        elf.uint(at + 6, 2) as u16,
                    )
                } else {
                    (
                        elf.uint(at, 4),
                        elf.uint(at + 4, 4),
                        elf.uint(at + 8, 4),
                        elf.data[at + 12],
                        elf.uint(at + 14, 2) as u16,
                    )
                };
                elf.symbols.push((name(&elf, names, symbol.0), symbol.1, symbol.2, symbol.3, symbol.4));
            }
        }
        elf
    }
    fn uint(&self, at: usize, width: usize) -> u64 {
        let bytes = &self.data[at..at + width];
        let mut value = 0u64;
        for i in 0..width {
            let byte = if self.big { bytes[i] } else { bytes[width - 1 - i] };
            value = (value << 8) | u64::from(byte);
        }
        value
    }
    /// The `width` bytes at `addr`, if a file-backed section holds them.
    fn bytes(&self, addr: u64, width: usize) -> Option<&[u8]> {
        self.sections.iter().find(|s| s.2 & 2 != 0 && s.1 != 8 && addr >= s.3 && addr + width as u64 <= s.3 + s.5).map(
            |s| {
                let at = (s.4 + addr - s.3) as usize;
                &self.data[at..at + width]
            },
        )
    }
    /// The `width`-byte value at `addr`, in the image's byte order.
    fn at(&self, addr: u64, width: usize) -> Option<u64> {
        self.bytes(addr, width).map(|bytes| {
            let at = bytes.as_ptr() as usize - self.data.as_ptr() as usize;
            self.uint(at, width)
        })
    }
    fn section(&self, name: &str) -> Option<&(String, u32, u64, u64, u64, u64)> {
        self.sections.iter().find(|s| s.0 == name)
    }
}

/// `be` and `le` are one image in two byte orders: the same sections,
/// segments, symbols and relocation records, the same instructions, and the
/// same value in every data object and table word.
fn assert_twins(v: &Variant, be: &Path, le: &Path) {
    // Decoded, so that `.eh_frame`, the notes, the version tables and
    // ARM's unwind index are compared as what they say.
    let what = ["-S", "-l", "-s", "-r", "-d", "--dyn-syms", "-n", "-V", "--debug-dump=frames", "-u"];
    assert_eq!(
        readelf_out(&what, be),
        readelf_out(&what, le),
        "{}: {} and its little-endian twin differ",
        v.name,
        be.display()
    );
    let (b, l) = (Elf::read(be), Elf::read(le));
    assert!(b.big && !l.big, "{}: byte orders", v.name);
    // Disassembly, without the raw bytes: a line may differ only where the
    // word under it is data — a literal the linker wrote in a thunk or stub
    // with no mapping symbol — holding the same value in each order.
    // (objdump folds runs of zeros into `...`, which the orders may split
    // differently, so lines are matched by address.)
    let disasm = |file: &Path| {
        let mut lines = std::collections::BTreeMap::new();
        for line in tool_out(v.objdump, &["-d", "--no-show-raw-insn"], file).lines() {
            if let Some((addr, text)) = line.split_once(":\t")
                && let Ok(addr) = u64::from_str_radix(addr.trim(), 16)
            {
                lines.insert(addr, text.to_owned());
            }
        }
        lines
    };
    let (db, dl) = (disasm(be), disasm(le));
    assert!(!db.is_empty(), "{}: nothing disassembled", v.name);
    let addresses: std::collections::BTreeSet<u64> = db.keys().chain(dl.keys()).copied().collect();
    for addr in addresses {
        let (x, y) = (db.get(&addr), dl.get(&addr));
        if x == y {
            continue;
        }
        assert!(
            !(v.is("aarch64_be") || v.name.starts_with("riscv")),
            "{}: instructions differ at {addr:#x}: {x:?} / {y:?}",
            v.name
        );
        // Code the same bytes (objdump took it for data), or data the same
        // value.
        let word = addr & !3;
        assert!(
            b.bytes(word, 4) == l.bytes(word, 4) || b.at(word, 4) == l.at(word, 4),
            "{}: code at {addr:#x} differs: {x:?} / {y:?}",
            v.name
        );
    }
    // Every data object of a scalar's size, pointers above all.
    let mut compared = 0;
    for sym in &b.symbols {
        let (name, value, size, info, _) = sym;
        if info & 0xf != 1 || !matches!(size, 2 | 4 | 8) {
            continue;
        }
        if let Some(x) = b.at(*value, *size as usize) {
            assert_eq!(Some(x), l.at(*value, *size as usize), "{}: `{name}` differs", v.name);
            compared += 1;
        }
    }
    assert!(compared > 0, "{}: no data objects compared", v.name);
    // Tables of words the linker filled.
    let word = if b.wide { 8 } else { 4 };
    for name in [".got", ".got.plt", ".igot", ".init_array", ".fini_array", ".data.rel.ro", ".ARM.exidx", ".relr.dyn"] {
        let Some(section) = b.section(name) else {
            continue;
        };
        let width = if name == ".ARM.exidx" { 4 } else { word };
        for addr in (section.3..section.3 + section.5).step_by(width) {
            assert_eq!(b.at(addr, width), l.at(addr, width), "{}: {name} word at {addr:#x}", v.name);
        }
    }
}

#[test]
fn static_programs_run_and_match_their_twins() {
    for v in VARIANTS {
        if !v.usable() {
            continue;
        }
        let t = T::new(v);
        let (be, _) = t.twins(false, &["-static"], "static");
        let header = readelf_out(&["-h"], &be);
        assert!(header.contains("big endian"), "{header}");
        t.twins(false, &["-static", "--gc-sections", "--icf=all"], "gc");
        t.twins(false, &["-static", "--emit-relocs"], "emit");
        if v.name.starts_with("riscv") {
            t.twins(false, &["-static", "--no-relax"], "norelax");
        }
    }
}

#[test]
fn static_pie_relocates_itself() {
    for v in VARIANTS {
        if !v.usable() {
            continue;
        }
        let t = T::new(v);
        let flags = ["-static", "-pie", "--no-dynamic-linker"];
        let ordinary = [&flags[..], &["--personality=gnu"]].concat();
        let (pie, _) = t.twins(true, &ordinary, "spie");
        let relr = [&ordinary[..], &["-z", "pack-relative-relocs"]].concat();
        let (packed, _) = t.twins(true, &relr, "spie-gnu-relr");
        let relocs = readelf_out(&["-r"], &pie);
        assert!(relocs.contains("_RELATIVE"), "{}: {relocs}", v.name);
        assert!(!relocs.contains("DTPMOD"), "{}: {relocs}", v.name);
        if v.name.starts_with("riscv") {
            let tags = readelf_out(&["-d"], &pie);
            assert!(tags.contains("(RELA)") && !tags.contains("(RELR)"), "{}: {tags}", v.name);
        }
        let tags = readelf_out(&["-d"], &packed);
        if v.name.starts_with("aarch64") {
            assert!(tags.contains("(RELR)"), "{}: {tags}", v.name);
        } else {
            // GNU target ports without RELR support ignore the request.
            assert!(!tags.contains("(RELR)"), "{}: {tags}", v.name);
            assert!(readelf_out(&["-r"], &packed).contains("_RELATIVE"), "{}", v.name);
        }
        if v.name.starts_with("riscv") {
            // Keep a positive packed-RELR image and endian twin comparison
            // beside the GNU port's ignored-option control.
            let relr = [&flags[..], &["--personality=lld", "-z", "pack-relative-relocs"]].concat();
            let (packed, _) = t.twins(true, &relr, "spie-lld-relr");
            let tags = readelf_out(&["-d"], &packed);
            assert!(tags.contains("(RELR)"), "{}: {tags}", v.name);
        }
    }
}

#[test]
fn relocatable_output_links_again() {
    for v in VARIANTS {
        if !v.usable() {
            continue;
        }
        let t = T::new(v);
        let mut combined = Vec::new();
        for big in [true, false] {
            let tag = if big { "be" } else { "le" };
            let objs = t.program(big, false);
            let out = t.bald_ok(big, &["-r"], &objs, &format!("combined-{tag}.o"));
            let header = readelf_out(&["-h", "-S"], &out);
            assert!(header.contains("REL (Relocatable file)"), "{header}");
            // An armeb relocatable object stays BE32: no BE8 flag.
            assert!(!header.contains("BE8"), "{}: {header}", v.name);
            let inputs = vec![t.start(big, false), out];
            let exe = t.bald_ok(big, &["-static"], &inputs, &format!("again-{tag}"));
            t.run_ok(big, &exe);
            combined.push((inputs, exe));
        }
        assert_twins(v, &combined[0].1, &combined[1].1);
        // GNU ld reads bald's big-endian relocatable output too.
        if let (Some(ld), Some(qemu)) = (v.gnu_ld, v.qemu())
            && available(ld[0])
        {
            let exe = t.path("gnu-again");
            let out = Command::new(ld[0])
                .args(&ld[1..])
                .arg("-static")
                .args(&combined[0].0)
                .arg("-o")
                .arg(&exe)
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let run = Command::new(qemu).arg(&exe).output().unwrap();
            assert_eq!(run.stdout, b"ok\n", "{}: GNU ld's relink", v.name);
        }
    }
}

/// Dynamic symbols, relocation types, dynamic tags and non-LOAD program
/// headers: what two linkers must agree on. mold leaves out the RELCOUNT
/// hint, so it is not compared.
fn dynamic_shape(file: &Path) -> Vec<String> {
    let mut shape = bald_test_support_elf::elf_metadata::dynamic_symbol_shape(
        &readelf_out(&["--dyn-syms"], file).replace("<OS specific>: 10", "FUNC").replace("IFUNC", "FUNC"),
    );
    shape.extend(bald_test_support_elf::elf_metadata::relocation_symbol_shape(&readelf_out(&["-r"], file), "R_"));
    for line in readelf_out(&["-d"], file).lines() {
        if let Some(tag) = line.split_whitespace().nth(1)
            && tag.starts_with('(')
            && !tag.contains("RELCOUNT")
            && !tag.contains("RELACOUNT")
        {
            shape.push(format!("tag {tag}"));
        }
    }
    for fields in bald_test_support_elf::elf_metadata::comparable_program_headers(&readelf_out(&["-l"], file)) {
        if !fields[0].starts_with("GNU_") {
            shape.push(format!("phdr {}", fields[0]));
        }
    }
    shape.sort();
    shape
}

/// GNU ARM and AArch64 keep lazy descriptor resolver tags which mold omits.
/// Validate their actual targets before allowing that policy difference.
fn assert_gnu_tlsdesc_tags(file: &Path, expected: bool) {
    let elf = Elf::read(file);
    let dynamic = elf.section(".dynamic").expect("ARM .dynamic");
    let word = if elf.wide { 8 } else { 4 };
    let mut tags = Vec::new();
    for at in (dynamic.4..dynamic.4 + dynamic.5).step_by(2 * word) {
        let tag = elf.uint(at as usize, word);
        if matches!(tag, 0x6fff_fef6 | 0x6fff_fef7) {
            tags.push((tag, elf.uint(at as usize + word, word)));
        }
    }
    if !expected {
        assert!(tags.is_empty(), "{}: unexpected lazy TLSDESC tags: {tags:?}", file.display());
        return;
    }
    assert_eq!(tags.len(), 2, "{}: exactly one TLSDESC tag pair: {tags:?}", file.display());
    let resolver_size = if elf.wide { 16 } else { 32 };
    for (tag, section_name, width) in [(0x6fff_fef6, ".plt", resolver_size), (0x6fff_fef7, ".got", word as u64)] {
        let values: Vec<u64> = tags.iter().filter(|entry| entry.0 == tag).map(|entry| entry.1).collect();
        assert_eq!(values.len(), 1, "{}: unique {tag:#x}: {tags:?}", file.display());
        let section = elf.section(section_name).expect("ARM resolver section");
        let value = values[0];
        assert!(
            value >= section.3 && value.checked_add(width).is_some_and(|end| end <= section.3 + section.5),
            "{}: {tag:#x} target {value:#x} outside {section_name}",
            file.display()
        );
        if !elf.wide {
            assert_eq!(
                value + width,
                section.3 + section.5,
                "{}: ARM resolver occupies the section tail",
                file.display()
            );
        }
    }
}

#[test]
fn shared_libraries_and_their_users_match_reference_linkers() {
    if !mold() {
        eprintln!("skipping: no mold");
        return;
    }
    for v in VARIANTS {
        if !v.usable() {
            continue;
        }
        let t = T::new(v);
        let mut libs = Vec::new();
        for big in [true, false] {
            let tag = if big { "be" } else { "le" };
            // A general-dynamic access calls into the C library.
            let libc = t.cc(big, "libc", "void *__tls_get_addr(void *ti) { return ti; }", &["-fPIC"]);
            let so = ["-shared", "-soname", "libc.so"];
            let libc = t.bald_ok(big, &so, &[libc], &format!("libc-{tag}.so"));
            let mut lib = vec![t.cc(big, "lib", LIB_C, &["-fPIC"]), libc.clone()];
            // armeb's descriptors kept, with the trampoline that calls them.
            if v.is("armeb") && arm_gcc() {
                let source = "extern __thread int lib_tls;\n\
                              int lib_desc(void) { return lib_tls; }\n";
                let flags = ["-fPIC", "-mtls-dialect=gnu2", "-marm"];
                lib.push(t.arm_gcc(big, "lib-desc", source, &flags));
            }
            let so = ["-shared", "-soname", "libt.so"];
            let ours = t.bald_ok(big, &so, &lib, &format!("{tag}.so"));
            let theirs = t.reference_ok(big, &so, &lib, &format!("reference-{tag}.so"));
            let gnu_reference = big && v.is("armeb");
            // bald binds the library's call to its own exported IFUNC as GNU
            // ld does, through a JUMP_SLOT, where mold uses IRELATIVE.
            let ifunc_binding = |line: &String| line.contains("IRELATIVE") || line.contains("JUMP_SLOT lib_ifunc");
            // GNU ld omits PT_PHDR from a DSO; mold deliberately retains it.
            // Assert that frontend contract before normalizing the comparison.
            assert!(!dynamic_shape(&ours).iter().any(|line| line == "phdr PHDR"), "{} {tag} GNU DSO", v.name);
            assert_eq!(
                dynamic_shape(&theirs).iter().any(|line| line == "phdr PHDR"),
                !gnu_reference,
                "{} {tag} reference DSO",
                v.name
            );
            // GNU ARM and AArch64 use a lazy descriptor resolver; mold uses
            // its eager scheme. Validate both backends before normalizing it.
            let gnu_tlsdesc = (v.is("aarch64_be") || (v.is("armeb") && arm_gcc()))
                && std::env::var("BALD_PERSONALITY").as_deref() == Ok("gnu");
            if gnu_tlsdesc {
                assert_gnu_tlsdesc_tags(&ours, true);
                assert_gnu_tlsdesc_tags(&theirs, gnu_reference);
            }
            let shape = |file: &Path| -> Vec<String> {
                dynamic_shape(file)
                    .into_iter()
                    .filter(|l| {
                        !ifunc_binding(l)
                            && l != "phdr PHDR"
                            && !(gnu_tlsdesc && matches!(l.as_str(), "tag (TLSDESC_GOT)" | "tag (TLSDESC_PLT)"))
                            // BFD exposes local section symbols in ARM's dynsym.
                            && !(gnu_reference && file == theirs.as_path() && l.starts_with("sym SECTION LOCAL "))
                    })
                    .collect()
            };
            assert_eq!(shape(&ours), shape(&theirs), "{} {tag} shared library", v.name);
            let app = t.cc(big, "app", APP_C, &["-fno-pic"]);
            let interp = ["-dynamic-linker", "/lib/ld.so.1"];
            let objs = vec![app.clone(), ours.clone(), libc.clone()];
            let exe = t.bald_ok(big, &interp, &objs, &format!("app-{tag}"));
            let objs = [app, theirs, libc.clone()];
            let reference_exe = t.reference_ok(big, &interp, &objs, &format!("reference-app-{tag}"));
            // mold also marks an executable that uses initial-exec TLS
            // DF_STATIC_TLS, which GNU ld and bald keep for libraries,
            // exports RISC-V's `__global_pointer$` from one, and on SH-4 —
            // in some runs and not others, little-endian too — binds a
            // pointer to a copy-relocated object with a symbolic R_SH_DIR32
            // besides the copy, where bald writes the copy's address.
            let executable = |file: &Path| {
                let mut shape = dynamic_shape(file);
                shape.retain(|line| {
                    line != "tag (FLAGS)" && !line.contains("__global_pointer$") && line != "rel R_SH_DIR32 lib_data"
                });
                shape
            };
            assert_eq!(executable(&exe), executable(&reference_exe), "{} {tag} executable", v.name);
            let pie_app = t.cc(big, "app-pie", APP_C, &["-fPIE"]);
            let pie = t.bald_ok(
                big,
                &[&interp[..], &["-pie"]].concat(),
                &[pie_app, ours.clone(), libc],
                &format!("pie-{tag}"),
            );
            libs.push((ours, exe, pie));
        }
        let (be, le) = (&libs[0], &libs[1]);
        assert_twins(v, &be.0, &le.0);
        assert_twins(v, &be.1, &le.1);
        assert_twins(v, &be.2, &le.2);
        // GNU ld's view of the same library, where it links this target.
        if let Some(ld) = v.gnu_ld
            && available(ld[0])
        {
            let lib = t.path("lib-be.o");
            let gnu = t.path("gnu.so");
            let out = Command::new(ld[0])
                .args(&ld[1..])
                .args(["-shared", "-soname", "libt.so", "--hash-style=both"])
                .arg(&lib)
                .args(Some(t.path("lib-desc-be.o")).filter(|desc| desc.exists()))
                .arg(t.path("libc-be.so"))
                .arg("-o")
                .arg(&gnu)
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            // GNU ld adds section symbols and, on aarch64, the TLSDESC tags
            // of a lazy descriptor scheme it keeps for every library.
            // Nor does it give a library a PT_PHDR; on RISC-V it leaves an
            // R_RISCV_NONE where it reserved one record too many; and it
            // binds a call to the library's own exported IFUNC through a
            // JUMP_SLOT where mold and bald resolve it with IRELATIVE.
            let keep = |line: &String| {
                !line.contains("SECTION")
                    && !line.contains("TLSDESC_")
                    && line != "phdr PHDR"
                    && !line.contains("_NONE")
                    && !line.contains("IRELATIVE")
                    && !line.contains("JUMP_SLOT lib_ifunc")
            };
            let gnu_shape: Vec<String> = dynamic_shape(&gnu).into_iter().filter(keep).collect();
            let ours: Vec<String> = dynamic_shape(&be.0).into_iter().filter(keep).collect();
            assert_eq!(ours, gnu_shape, "{}: GNU ld's shared library", v.name);
        }
    }
}

#[test]
fn thunks_and_veneers_reach_their_targets() {
    // aarch64_be: a branch range shrunk below the program's size (but not
    // below its largest function), with the start routine last, puts its
    // call to `main` out of reach.
    let v = &AARCH64_BE;
    if v.usable() {
        let t = T::new(v);
        let mut images = Vec::new();
        for big in [true, false] {
            let objs = [t.program(big, false), vec![t.start(big, false)]].concat();
            let name = format!("veneer-{}", if big { "be" } else { "le" });
            let out = Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["--no-fork", "-static", "-e", "_start"])
                .args(&objs)
                .arg("-o")
                .arg(t.path(&name))
                .env("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE", "1000")
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            t.run_ok(big, &t.path(&name));
            images.push(t.path(&name));
        }
        assert_twins(v, &images[0], &images[1]);
        let disasm = tool_out(v.objdump, &["-d"], &images[0]);
        assert!(disasm.contains("br\tx16"), "no veneer: {disasm}");
    }
    // armeb: a 20 MiB gap puts Thumb code beyond a BL's reach, and the
    // Thumb tail call into ARM code needs a state-changing thunk anyway.
    let v = &ARMEB;
    if v.usable() {
        let t = T::new(v);
        let filler = t.path("filler.s");
        std::fs::write(&filler, "\t.section .text.filler,\"ax\",%progbits\n\t.space 20*1024*1024\n").unwrap();
        let mut images = Vec::new();
        for big in [true, false] {
            let tag = if big { "be" } else { "le" };
            let compiler = if big { v.cc } else { v.cc_le };
            let filler_obj = t.path(&format!("filler-{tag}.o"));
            let out = Command::new(compiler[0])
                .args(&compiler[1..])
                .arg("-c")
                .arg(&filler)
                .arg("-o")
                .arg(&filler_obj)
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let mut objs = [vec![t.start(big, false)], t.program(big, false)].concat();
            // main, the gap, then the Thumb code main calls.
            let thumb = objs.pop().unwrap();
            objs.push(filler_obj);
            objs.push(thumb);
            let exe = t.bald_ok(big, &["-static"], &objs, &format!("far-{tag}"));
            t.run_ok(big, &exe);
            images.push(exe);
        }
        assert_twins(v, &images[0], &images[1]);
    }
}

#[test]
fn be8_images_carry_little_endian_code_and_big_endian_data() {
    let v = &ARMEB;
    if !v.usable() {
        return;
    }
    let t = T::new(v);
    let (be, _) = t.twins(false, &["-static"], "be8");
    let header = readelf_out(&["-h"], &be);
    assert!(header.contains("BE8"), "{header}");
    let elf = Elf::read(&be);
    let symbol = |name: &str| elf.symbols.iter().find(|s| s.0 == name).unwrap_or_else(|| panic!("no {name}")).1;
    // `add1` is ARM code: `add r0, r0, #1` stored little-endian.
    let add1 = symbol("add1") & !1;
    let text = elf.section(".text").unwrap();
    let at = (text.4 + add1 - text.3) as usize;
    assert_eq!(&elf.data[at..at + 4], &0xe280_0001u32.to_le_bytes());
    // `global_ptr` holds `global`'s address, big-endian.
    assert_eq!(elf.at(symbol("global_ptr"), 4), Some(symbol("global")));
    // A relocatable link keeps the objects' BE32 code.
    let objs = t.program(true, false);
    let combined = t.bald_ok(true, &["-r"], &objs, "combined.o");
    let flags = readelf_out(&["-h"], &combined);
    assert!(!flags.contains("BE8"), "{flags}");
}

#[test]
fn byte_order_options_and_mismatches() {
    let v = &AARCH64_BE;
    if !v.usable() {
        return;
    }
    let t = T::new(v);
    let objs = [vec![t.start(true, false)], t.program(true, false)].concat();
    let le_objs = [vec![t.start(false, false)], t.program(false, false)].concat();
    for emulation in ["aarch64linuxb", "aarch64elfb"] {
        t.bald_ok(true, &["-static", "-m", emulation, "-EB"], &objs, "m");
    }
    let fails = |big: bool, args: &[&str], objs: &[PathBuf], want: &str| {
        let out = t.bald(big, args, objs, "bad");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains(want), "{args:?}: {err}");
    };
    fails(true, &["-static", "-EL"], &objs, "-EL does not match");
    fails(true, &["-static", "-m", "aarch64linux"], &objs, "little-endian target");
    fails(false, &["-static", "-m", "aarch64linuxb"], &le_objs, "big-endian target");
    let mixed = [objs[..2].to_vec(), le_objs[2..].to_vec()].concat();
    fails(true, &["-static"], &mixed, "does not match");
    fails(true, &["-static", "--be8"], &objs, "--be8 applies to big-endian ARM only");
    // armeb: BE8 is the image bald writes, and it has to be asked for.
    let v = &ARMEB;
    if v.usable() {
        let t = T::new(v);
        let objs = [vec![t.start(true, false)], t.program(true, false)].concat();
        let plain = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-static"])
            .args(&objs)
            .arg("-o")
            .arg(t.path("be32"))
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&plain.stderr);
        assert!(!plain.status.success() && err.contains("--be8"), "{err}");
        let be32 = t.bald(true, &["--be32", "-static"], &objs, "be32");
        assert!(!be32.status.success());
        t.bald_ok(true, &["-static", "-m", "armelfb_linux_eabi", "-EB"], &objs, "m");
    }
    for (v, emulation) in [(&RISCV64_BE, "elf64briscv"), (&RISCV32_BE, "elf32briscv_ilp32f"), (&SH4EB, "shelf_linux")] {
        if !v.usable() {
            continue;
        }
        let t = T::new(v);
        let objs = [vec![t.start(true, false)], t.program(true, false)].concat();
        t.bald_ok(true, &["-static", "-m", emulation], &objs, "m");
    }
}
