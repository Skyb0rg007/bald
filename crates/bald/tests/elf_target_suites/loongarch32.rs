//! LoongArch32 (LA32, ELFCLASS32, RELA) ELF backend tests.
//!
//! There is no LA32 qemu or C library on this host, but LA32's instructions
//! are a subset of LA64's, so an LA32 program runs on `qemu-loongarch64`
//! once its segments are put in an ELF64 container (and it stays below
//! 2 GiB, where the `.w` arithmetic cannot tell the widths apart). The
//! programs here are freestanding: a small runtime relocates a static PIE,
//! copies the TLS image, applies IRELATIVE records and exits through a
//! system call with the number of the first check that failed. Clang
//! compiles the C; GNU as (`-mabi=ilp32d -mrelax`) assembles the relaxable
//! sequences Clang 18 does not emit. What cannot run is compared: a shared
//! library's dynamic relocations with ld.lld's, its PLT entries decoded back
//! to the slots their JUMP_SLOTs fill, and relaxed code with mold's.

use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::cross::mold;
use bald_test_support_base::elf_tools::{available, objdump_mnemonics};

const CLANG_TARGET: &str = "--target=loongarch32-unknown-linux-gnu";
const AS: &str = "loongarch64-linux-gnu-as";
const QEMU: &str = "qemu-loongarch64-static";
const READELF: &str = "loongarch64-linux-gnu-readelf";
const OBJDUMP: &str = "loongarch64-linux-gnu-objdump";

/// Clang with the LoongArch backend and GNU as for LoongArch.
fn tools() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let Ok(probe) = tempfile::tempdir() else {
            return false;
        };
        let src = probe.path().join("p.c");
        let ok = std::fs::write(&src, "int f(void) { return 1; }\n").is_ok()
            && Command::new("clang")
                .args([CLANG_TARGET, "-c", "-o"])
                .arg(probe.path().join("p.o"))
                .arg(&src)
                .output()
                .is_ok_and(|o| o.status.success())
            && available(AS)
            && available(READELF);
        if !ok {
            eprintln!("skipping: no clang LoongArch32 backend or LoongArch binutils");
        }
        ok
    })
}

fn bald() -> PathBuf {
    bald_test_support_base::bald_executable()
}

struct T {
    dir: tempfile::TempDir,
}

impl T {
    fn new() -> T {
        T { dir: tempfile::tempdir().expect("tempdir") }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    fn cc(&self, name: &str, src: &str, flags: &[&str]) -> PathBuf {
        let c = self.path(&format!("{name}.c"));
        std::fs::write(&c, src).unwrap();
        let o = self.path(&format!("{name}.o"));
        let out = Command::new("clang")
            .args([
                CLANG_TARGET,
                "-mfpu=64",
                "-mabi=ilp32d",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-addrsig",
                "-c",
            ])
            .args(flags)
            .arg(&c)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
        o
    }
    fn asm(&self, name: &str, src: &str, defs: &[&str]) -> PathBuf {
        let s = self.path(&format!("{name}.s"));
        std::fs::write(&s, src).unwrap();
        let o = self.path(&format!("{name}.o"));
        let mut cmd = Command::new(AS);
        cmd.args(["-mabi=ilp32d", "-mrelax"]);
        for d in defs {
            cmd.args(["--defsym", &format!("{d}=1")]);
        }
        let out = cmd.arg(&s).arg("-o").arg(&o).output().unwrap();
        assert!(out.status.success(), "as {name}: {}", String::from_utf8_lossy(&out.stderr));
        o
    }
    /// The test program's objects, compiled for a static executable or a
    /// static PIE; `defs` select assembler-file variants other linkers need.
    fn program(&self, pie: bool, defs: &[&str]) -> Vec<PathBuf> {
        let tag = if pie { "pie" } else { "exe" };
        let cflags: &[&str] = if pie { &["-fPIE", "-DPIE"] } else { &["-fno-pic"] };
        let mut asm_defs = defs.to_vec();
        if pie {
            asm_defs.push("PIC");
        }
        let suffix = format!("{tag}{}", defs.join(""));
        vec![
            self.asm(&format!("start_{tag}"), START_S, &[]),
            self.cc(&format!("rt_{tag}"), RT_C, cflags),
            self.cc(&format!("main_{tag}"), MAIN_C, cflags),
            self.cc(&format!("other_{tag}"), OTHER_C, cflags),
            self.asm(&format!("asm_{suffix}"), ASM_S, &asm_defs),
        ]
    }
    fn link(&self, linker: &Path, args: &[&str], objs: &[PathBuf], out: &str) -> PathBuf {
        let o = self.path(out);
        let r = Command::new(linker)
            .args(["-m", "elf32loongarch"])
            .args(args)
            .args(objs)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(r.status.success(), "{} {args:?}: {}", linker.display(), String::from_utf8_lossy(&r.stderr));
        o
    }
}

/// Put an LA32 executable's loadable segments in an ELF64 container that
/// qemu-loongarch64 loads, `base` bytes higher (a static PIE's load address).
/// The segments' bytes, the LA32 ELF header among them, are unchanged.
fn rewrap(src: &Path, dst: &Path, base: u64) {
    let data = std::fs::read(src).unwrap();
    let u16_at = |o: usize| u16::from_le_bytes(data[o..o + 2].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
    let (entry, phoff) = (u32_at(24), u32_at(28) as usize);
    let (phentsize, phnum) = (u16_at(42) as usize, u16_at(44) as usize);
    let loads: Vec<[u32; 8]> = (0..phnum)
        .map(|i| std::array::from_fn(|k| u32_at(phoff + i * phentsize + k * 4)))
        .filter(|p: &[u32; 8]| p[0] == 1)
        .collect();
    const DELTA: u64 = 0x1_0000;
    let mut out = vec![0u8; DELTA as usize];
    out[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    let mut put = |at: usize, bytes: &[u8]| out[at..at + bytes.len()].copy_from_slice(bytes);
    put(16, &2u16.to_le_bytes()); // ET_EXEC
    put(18, &258u16.to_le_bytes());
    put(20, &1u32.to_le_bytes());
    put(24, &(u64::from(entry) + base).to_le_bytes());
    put(32, &64u64.to_le_bytes());
    put(48, &0x43u32.to_le_bytes());
    put(52, &64u16.to_le_bytes());
    put(54, &56u16.to_le_bytes());
    put(56, &(loads.len() as u16).to_le_bytes());
    put(58, &64u16.to_le_bytes());
    for (i, p) in loads.iter().enumerate() {
        let at = 64 + i * 56;
        put(at, &1u32.to_le_bytes());
        put(at + 4, &p[6].to_le_bytes());
        let va = u64::from(p[2]) + base;
        for (k, v) in [u64::from(p[1]) + DELTA, va, va, p[4].into(), p[5].into(), p[7].into()].into_iter().enumerate() {
            put(at + 8 + k * 8, &v.to_le_bytes());
        }
    }
    out.extend_from_slice(&data);
    std::fs::write(dst, out).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

/// Run an LA32 image (a static PIE at 4 MiB) and require the runtime's
/// all-clear.
fn run_ok(image: &Path, pie: bool) {
    let wrapped = image.with_extension("la64");
    rewrap(image, &wrapped, if pie { 0x40_0000 } else { 0 });
    let r = Command::new(QEMU).arg(&wrapped).output().unwrap();
    assert!(
        r.status.code() == Some(0) && String::from_utf8_lossy(&r.stdout) == "la32 ok\n",
        "{} failed check {:?} (a code above 1000 is the assembly file's)\n{}",
        image.display(),
        r.status,
        String::from_utf8_lossy(&r.stderr)
    );
}

fn readelf(args: &[&str], file: &Path) -> String {
    let out = Command::new(READELF).args(args).arg(file).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn mnemonics(file: &Path, function: &str) -> Vec<String> {
    objdump_mnemonics(OBJDUMP, file, function)
}

/// A shared object's dynamic relocations as sorted (type, symbol) pairs.
fn dynamic_relocations(file: &Path) -> Vec<String> {
    let mut v: Vec<String> = readelf(&["-rW"], file)
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() >= 3 && f[2].starts_with("R_LARCH_")).then(|| {
                let sym = if f[2].ends_with("RELATIVE") { "" } else { f.get(4).copied().unwrap_or("") };
                format!("{} {sym}", f[2])
            })
        })
        .collect();
    v.sort();
    v
}

const RT_C: &str = r#"
/* Freestanding LA32 runtime: relocate, set up TLS, run IFUNC resolvers,
   call test_main, exit with its result. */
typedef unsigned u32;
typedef struct { u32 r_offset, r_info; int r_addend; } Rela32;
typedef struct { unsigned char e_ident[16]; unsigned short e_type, e_machine; u32 e_version,
  e_entry, e_phoff, e_shoff, e_flags; unsigned short e_ehsize, e_phentsize, e_phnum,
  e_shentsize, e_shnum, e_shstrndx; } Ehdr32;
typedef struct { u32 p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align; } Phdr32;
typedef struct { int d_tag; u32 d_val; } Dyn32;

extern const Ehdr32 __ehdr_start __attribute__((visibility("hidden")));
#ifdef PIE
/* Reached PC-relatively: nothing may go through the GOT before it is relocated. */
extern Dyn32 _DYNAMIC[] __attribute__((visibility("hidden")));
#else
extern const Rela32 __rela_iplt_start[] __attribute__((visibility("hidden")));
extern const Rela32 __rela_iplt_end[] __attribute__((visibility("hidden")));
#endif
int test_main(void);

static long sys(long n, long a, long b, long c) {
  register long a0 __asm__("$a0") = a, a1 __asm__("$a1") = b, a2 __asm__("$a2") = c;
  register long a7 __asm__("$a7") = n;
  __asm__ volatile("syscall 0" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");
  return a0;
}

static char tls_block[4096] __attribute__((aligned(64)));

static void apply(const Rela32 *r, const Rela32 *end, u32 bias) {
  for (; r < end; r++) {
    u32 *where = (u32 *)(r->r_offset + bias);
    switch (r->r_info & 0xff) {
    case 3: /* R_LARCH_RELATIVE */ *where = bias + r->r_addend; break;
    case 12: /* R_LARCH_IRELATIVE */ *where = ((u32(*)(void))(bias + r->r_addend))(); break;
    default: sys(93, 100 + (r->r_info & 0xff), 0, 0);
    }
  }
}

void c_start(void) {
  const Ehdr32 *eh = &__ehdr_start;
  const Phdr32 *ph = (const Phdr32 *)((const char *)eh + eh->e_phoff);
  u32 bias = 0;
  for (int i = 0; i < eh->e_phnum; i++)
    if (ph[i].p_type == 1 && ph[i].p_offset == 0) { bias = (u32)eh - ph[i].p_vaddr; break; }
  for (int i = 0; i < eh->e_phnum; i++)
    if (ph[i].p_type == 7) {
      const char *src = (const char *)(ph[i].p_vaddr + bias);
      for (u32 k = 0; k < ph[i].p_memsz; k++) tls_block[k] = k < ph[i].p_filesz ? src[k] : 0;
      __asm__ volatile("move $tp, %0" ::"r"(tls_block));
    }
#ifdef PIE
  {
    const Dyn32 *d = _DYNAMIC;
    u32 rela = 0, relasz = 0;
    for (; d->d_tag; d++) {
      if (d->d_tag == 7) rela = d->d_val;
      if (d->d_tag == 8) relasz = d->d_val;
    }
    if (rela) apply((const Rela32 *)(rela + bias), (const Rela32 *)(rela + bias + relasz), bias);
  }
#else
  apply(__rela_iplt_start, __rela_iplt_end, 0);
#endif
  int r = test_main();
  if (r == 0) sys(64, 1, (long)"la32 ok\n", 8);
  sys(93, r, 0, 0);
}

void *__tls_get_addr(u32 *ti) {
  char *tp;
  __asm__("move %0, $tp" : "=r"(tp));
  return tp + ti[1];
}

void *memcpy(void *d, const void *s, unsigned n) {
  char *dd = d; const char *ss = s;
  while (n--) *dd++ = *ss++;
  return d;
}
void *memset(void *d, int c, unsigned n) {
  char *dd = d;
  while (n--) *dd++ = c;
  return d;
}
"#;

const MAIN_C: &str = r#"
/* LA32 checks; returns 0 or the failing line. */
extern int other_data;
extern int other_array[8];
extern int other_func(int);
extern int (*other_fp)(int);
extern const char *other_str;
extern __thread int other_tls;

__thread int gd_var __attribute__((tls_model("global-dynamic"))) = 11;
static __thread int ld_var __attribute__((tls_model("local-dynamic"))) = 12;
__thread int ie_var __attribute__((tls_model("initial-exec"))) = 13;
__thread int le_var __attribute__((tls_model("local-exec"))) = 14;
__thread int zero_tls;

int counter = 5;
static int local_table[4] = {1, 2, 3, 4};
int *ptr_to_counter = &counter;
int (*fn_ptr)(int) = other_func;

static int one(void) { return 1; }
static int two(void) { return 2; }
static int (*pick(void))(void) { int (*p)(void) = two; __asm__("" : "+r"(p)); return p; }
int which(void) __attribute__((ifunc("pick")));
int (*which_ptr)(void) = which;

int asm_checks(void);

__attribute__((noinline)) static int loop(int n) {
  int s = 0;
  for (int i = 0; i < n; i++)
    if (i & 1) s += i;
    else s -= 1;
  return s;
}

int test_main(void) {
#define CHECK(c) do { if (!(c)) return __LINE__; } while (0)
  CHECK(counter == 5);
  CHECK(*ptr_to_counter == 5);
  CHECK(local_table[2] == 3);
  CHECK(other_data == 42);
  CHECK(other_array[7] == 8);
  CHECK(other_func(1) == 43);
  CHECK(fn_ptr(2) == 44);
  CHECK(other_fp(3) == 45);
  CHECK(other_str[0] == 'l' && other_str[3] == '2');
  CHECK(gd_var == 11 && ld_var == 12 && ie_var == 13 && le_var == 14);
  CHECK(zero_tls == 0 && other_tls == 21);
  gd_var += 1;
  zero_tls = 7;
  CHECK(gd_var == 12 && zero_tls == 7);
  CHECK(&gd_var != &ie_var);
  CHECK(which() == 2 && which_ptr() == 2 && one() == 1);
  CHECK(loop(10) == 20);
  int a = asm_checks();
  if (a) return 1000 + a;
  return 0;
}
"#;

const OTHER_C: &str = r#"
int other_data = 42;
int other_array[8] = {1, 2, 3, 4, 5, 6, 7, 8};
__thread int other_tls = 21;
int other_func(int x) { return x + other_data; }
int (*other_fp)(int) = other_func;
const char *other_str = "la32";
"#;

const ASM_S: &str = r#"
	# LA32 relocation and relaxation forms, checked at run time by value.
	.text
	.globl	asm_checks
	.type	asm_checks, @function
asm_checks:
	addi.w	$sp, $sp, -16
	st.w	$ra, $sp, 12
	# call36 marked relaxable: becomes bl.
	.reloc	., R_LARCH_CALL36, callee
	.reloc	., R_LARCH_RELAX
	pcaddu18i	$ra, 0
	jirl	$ra, $ra, 0
	li.w	$t1, 7
	li.w	$t2, 1
	bne	$a0, $t1, .Lfail
	# la.local and la.global of the same word.
	la.local	$t0, data_word
	ld.w	$t1, $t0, 0
	li.w	$t2, 2
	li.w	$t3, 100
	bne	$t1, $t3, .Lfail
	la.global	$t0, data_word
	ld.w	$t1, $t0, 0
	li.w	$t2, 3
	bne	$t1, $t3, .Lfail
	# pcaddi (mold does not take R_LARCH_PCREL20_S2 as input).
.ifndef NO_PCREL20
	pcaddi	$t0, %pcrel_20(data_word)
	ld.w	$t1, $t0, 0
	li.w	$t2, 4
	bne	$t1, $t3, .Lfail
.endif
.ifndef PIC
	# Absolute address.
	lu12i.w	$t0, %abs_hi20(data_word)
	ori	$t0, $t0, %abs_lo12(data_word)
	ld.w	$t1, $t0, 0
	li.w	$t2, 5
	bne	$t1, $t3, .Lfail
.endif
	# Local-exec, the relaxable three-instruction form.
	lu12i.w	$t0, %le_hi20_r(tls_word)
	.reloc	., R_LARCH_TLS_LE_ADD_R, tls_word
	.reloc	., R_LARCH_RELAX
	add.w	$t0, $t0, $tp
	ld.w	$t1, $t0, %le_lo12_r(tls_word)
	li.w	$t2, 6
	li.w	$t3, 77
	bne	$t1, $t3, .Lfail
	# A TLS descriptor, relaxed in an executable.
	la.tls.desc	$a0, tls_word
	add.w	$t0, $a0, $tp
	ld.w	$t1, $t0, 0
	li.w	$t2, 7
	bne	$t1, $t3, .Lfail
	# Data: a pointer and a PC-relative word.
	la.local	$t0, ptr_word
	ld.w	$t1, $t0, 0
	la.local	$t4, data_word
	li.w	$t2, 8
	bne	$t1, $t4, .Lfail
	la.local	$t0, pcrel_word
	ld.w	$t1, $t0, 0
	add.w	$t1, $t1, $t0
	li.w	$t2, 9
	bne	$t1, $t4, .Lfail
	# A label difference across relaxed code.
	la.local	$t0, span
	ld.w	$t1, $t0, 0
	li.w	$t2, 10
	li.w	$t3, 8
	beq	$t1, $t3, 1f
	li.w	$t3, 12
	bne	$t1, $t3, .Lfail
1:
	li.w	$t2, 0
	.p2align 4
.Lfail:
	move	$a0, $t2
	ld.w	$ra, $sp, 12
	addi.w	$sp, $sp, 16
	ret
	.size	asm_checks, .-asm_checks

	.type	callee, @function
callee:
	li.w	$a0, 7
.Lspan_start:
	.reloc	., R_LARCH_CALL36, far_tail
	.reloc	., R_LARCH_RELAX
	pcaddu18i	$t0, 0
	jirl	$zero, $t0, 0
.Lspan_end:
	.size	callee, .-callee
	.type	far_tail, @function
far_tail:
	ret
	.size	far_tail, .-far_tail

	.data
	.p2align 2
	.globl	data_word
data_word:
	.word	100
ptr_word:
	.word	data_word
pcrel_word:
	.word	data_word - .
span:
	# pcaddu18i+jirl relax to one `b`, and 4 bytes of the 8 go.
	.word	.Lspan_end - .Lspan_start + 4
	.section	.tdata,"awT",@progbits
	.p2align 2
tls_word:
	.word	77
"#;

const START_S: &str = r"
	.text
	.globl	_start
	.type	_start, @function
_start:
	# qemu-loongarch64 starts the stack above 4 GiB, where LA32's .w
	# arithmetic cannot follow it: run on a stack in the image instead.
	pcalau12i	$sp, %pc_hi20(stack_top)
	addi.w	$sp, $sp, %pc_lo12(stack_top)
	bl	c_start
1:	b	1b
	.size	_start, .-_start

	.bss
	.p2align 4
	.space	65536
stack_top:
";

const LIB_C: &str = r#"
extern int ext_data;
extern int ext_func(int);
extern __thread int ext_tls;
int lib_data = 7;
int *lib_ptr = &lib_data;
int *ext_ptr = &ext_data;
__thread int lib_gd = 3;
static __thread int lib_ld = 4;
__thread int lib_ie __attribute__((tls_model("initial-exec"))) = 5;
static int helper(int x) { return x + lib_data; }
int lib_entry(int x) {
  return helper(x) + *lib_ptr + ext_data + ext_func(x) + lib_gd + lib_ld + lib_ie + ext_tls;
}
int (*lib_fp)(int) = lib_entry;
static int impl(void) { return 1; }
static int (*resolve(void))(void) { int (*p)(void) = impl; __asm__("" : "+r"(p)); return p; }
int lib_ifunc(void) __attribute__((ifunc("resolve")));
int call_ifunc(void) { return lib_ifunc(); }
"#;

const EXE_C: &str = r"
extern int lib_data;
extern int *lib_ptr;
extern __thread int lib_ie;
extern int lib_entry(int);
int ext_data = 1;
__thread int ext_tls = 2;
int ext_func(int x) { return x; }
int _start(void) { return lib_entry(1) + lib_data + *lib_ptr + lib_ie; }
";

/// (address, file offset, size) of a section, from readelf.
fn section(file: &Path, name: &str) -> Option<(u64, usize, usize)> {
    readelf(&["-SW"], file).lines().find_map(|line| {
        let line = line.split(']').nth(1)?;
        let f: Vec<&str> = line.split_whitespace().collect();
        (f.first() == Some(&name)).then(|| {
            let hex = |s: &str| u64::from_str_radix(s, 16).unwrap();
            (hex(f[2]), hex(f[3]) as usize, hex(f[4]) as usize)
        })
    })
}

/// Static executables and static PIEs, relaxed and not, and with
/// --emit-relocs, --gc-sections and --icf: every check passes when run.
#[test]
fn static_programs_run_on_la64_qemu() {
    if !tools() || !available(QEMU) {
        return;
    }
    let t = T::new();
    let exe = t.program(false, &[]);
    let pie = t.program(true, &[]);
    let b = bald();
    for (name, args) in [
        ("static", &["-static"][..]),
        ("norelax", &["-static", "--no-relax"]),
        ("gc_icf", &["-static", "--emit-relocs", "--gc-sections", "--icf=all"]),
    ] {
        let image = t.link(&b, args, &exe, name);
        run_ok(&image, false);
        assert!(readelf(&["-h"], &image).contains("ELF32"));
    }
    let image = t.link(&b, &["-static", "-pie", "--no-dynamic-linker"], &pie, "spie");
    assert!(readelf(&["-rW"], &image).contains("R_LARCH_RELATIVE"));
    run_ok(&image, true);
}

#[test]
fn packed_relative_relocations_follow_the_selected_personality() {
    if !tools() {
        return;
    }
    let t = T::new();
    let pie = t.program(true, &[]);
    let flags = ["-static", "-pie", "--no-dynamic-linker", "-z", "pack-relative-relocs"];
    let gnu = t.link(&bald(), &[&["--personality=gnu"][..], &flags].concat(), &pie, "gnu_relr");
    assert!(!readelf(&["-SW"], &gnu).contains(".relr.dyn"));
    assert!(readelf(&["-rW"], &gnu).contains("R_LARCH_RELATIVE"));
    if available(QEMU) {
        run_ok(&gnu, true);
    }
    let reference = t.link(&reference_lld_path(Flavor::LdLld), &flags, &pie, "lld_relr");
    let image = t.link(&bald(), &[&["--personality=lld"][..], &flags].concat(), &pie, "bald_lld_relr");
    for output in [&reference, &image] {
        assert!(readelf(&["-SW"], output).contains(".relr.dyn"));
    }
}

/// The harness itself is checked against another linker: the reference
/// ld.lld links the same program, TLS sequences included, and it passes.
#[test]
fn lld_output_passes_the_same_checks() {
    if !tools() || !available(QEMU) {
        return;
    }
    let t = T::new();
    let exe = t.program(false, &[]);
    let lld = reference_lld_path(Flavor::LdLld);
    run_ok(&t.link(&lld, &["-static"], &exe, "lld_static"), false);
    run_ok(&t.link(&bald(), &["-static"], &exe, "bald_static"), false);
}

/// Relaxation on LA32 is mold's: CALL36 to `bl`/`b`, the local-exec triple
/// to one instruction, a TLS descriptor to local-exec, ALIGN padding
/// trimmed — and, as in mold, no `pcaddi` for `addi.w`/`ld.w` pairs, which
/// its relaxations only take in their `.d` forms.
#[test]
fn relaxation_matches_mold() {
    if !tools() || !available(OBJDUMP) {
        return;
    }
    let Some(mold) = mold() else {
        return;
    };
    let t = T::new();
    // mold does not take R_LARCH_PCREL20_S2 as input.
    let exe = t.program(false, &["NO_PCREL20"]);
    let ours = t.link(&bald(), &["-static"], &exe, "bald");
    let ours_asm = mnemonics(&ours, "asm_checks");
    assert!(ours_asm.iter().any(|m| m == "bl"), "{ours_asm:?}");
    assert!(!ours_asm.iter().any(|m| m == "pcaddu18i"), "{ours_asm:?}");
    if available(QEMU) {
        run_ok(&ours, false);
    }
    let theirs = t.path("mold");
    let result = Command::new(&mold)
        .args(["-m", "elf32loongarch", "-static"])
        .args(&exe)
        .arg("-o")
        .arg(&theirs)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    let errors: Vec<_> = stderr.lines().filter(|line| line.contains("error:")).collect();
    if !result.status.success()
        && !errors.is_empty()
        && errors
            .iter()
            .all(|line| (128..=133).any(|code| line.ends_with(&format!("unknown relocation: unknown (0x{code:x})"))))
    {
        eprintln!("skipping: mold cannot link clang's LoongArch32 PCADD relocations");
        return;
    }
    assert!(result.status.success(), "{}: {stderr}", mold.display());
    assert_eq!(ours_asm, mnemonics(&theirs, "asm_checks"));
    assert_eq!(mnemonics(&ours, "callee"), mnemonics(&theirs, "callee"));
    if available(QEMU) {
        run_ok(&theirs, false);
    }
}

/// A shared library: the dynamic relocations ld.lld writes for the same
/// object (IFUNCs aside — bald binds a local IFUNC with IRELATIVE, lld
/// exports it through the PLT), ELF32 RELA records, and PLT entries that
/// load exactly the .got.plt slot their JUMP_SLOT fills.
#[test]
fn shared_library_matches_lld() {
    if !tools() {
        return;
    }
    let t = T::new();
    let src = LIB_C.replace("int lib_ifunc(void)", "static int lib_ifunc(void)");
    let obj = t.cc("lib", &src, &["-fPIC"]);
    let ours = t.link(&bald(), &["-shared"], std::slice::from_ref(&obj), "ours.so");
    let lld = t.link(&reference_lld_path(Flavor::LdLld), &["-shared"], &[obj], "lld.so");
    let strip = |v: Vec<String>| -> Vec<String> {
        v.into_iter().filter(|r| !r.contains("IRELATIVE") && !r.contains("lib_ifunc")).collect()
    };
    let ours_relocs = strip(dynamic_relocations(&ours));
    let mut reference = strip(dynamic_relocations(&lld));
    // Clang 22 emits TLS_GD_PCADD_HI20 here. LLD 23.1.1 accepts it but
    // omits the external TLS index's loader records on LA32. Check those
    // mandatory psABI records independently; compare every other record.
    let required = ["R_LARCH_TLS_DTPMOD32 ext_tls", "R_LARCH_TLS_DTPREL32 ext_tls"];
    for record in required {
        assert!(ours_relocs.iter().any(|r| r == record), "{ours_relocs:?}");
    }
    if !reference.iter().any(|r| r.ends_with(" ext_tls")) {
        reference.extend(required.into_iter().map(str::to_owned));
        reference.sort();
    }
    assert_eq!(ours_relocs, reference);
    assert!(readelf(&["-h"], &ours).contains("ELF32"));
    assert!(readelf(&["-d"], &ours).lines().any(|l| l.contains("(RELAENT)") && l.contains(" 12 (bytes)")));

    // A non-PIC executable against it — GOT loads of its data, a PLT call,
    // an initial-exec import — gets the same relocations as lld's. (A data
    // pointer to library data differs by design: bald copies the datum, lld
    // leaves a symbolic relocation.)
    let exe_obj = t.cc("exe", EXE_C, &["-fno-pic"]);
    let args = ["-dynamic-linker", "/lib/ld.so", "--allow-shlib-undefined"];
    let exe_ours = t.link(&bald(), &args, &[exe_obj.clone(), ours.clone()], "ours.exe");
    let exe_lld = t.link(&reference_lld_path(Flavor::LdLld), &args, &[exe_obj, ours.clone()], "lld.exe");
    assert_eq!(dynamic_relocations(&exe_ours), dynamic_relocations(&exe_lld));

    // Decode each PLT entry's pcalau12i + ld.w and match it to the
    // JUMP_SLOT record at the same index.
    let data = std::fs::read(&ours).unwrap();
    let word = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
    let (plt, plt_off, plt_size) = section(&ours, ".plt").expect(".plt");
    let (_, rel_off, rel_size) = section(&ours, ".rela.plt").expect(".rela.plt");
    let entries = (plt_size - 32) / 16;
    assert_eq!(entries, rel_size / 12);
    assert!(entries > 0);
    for i in 0..entries {
        let at = plt_off + 32 + i * 16;
        let pc = plt + 32 + i as u64 * 16;
        let (hi, lo) = (word(at), word(at + 4));
        assert_eq!(hi & 0xfe00_001f, 0x1a00_000f, "pcalau12i $t3");
        assert_eq!(lo & 0xffc0_03ff, 0x2880_01ef, "ld.w $t3, $t3");
        let page = ((hi >> 5) & 0xf_ffff) as i64;
        let page = ((page << 44) >> 32) as u64;
        let low = ((((lo >> 10) & 0xfff) as i64) << 52 >> 52) as u64;
        let slot = (pc & !0xfff).wrapping_add(page).wrapping_add(low) & 0xffff_ffff;
        let r_offset = u64::from(word(rel_off + i * 12));
        assert_eq!(slot, r_offset, "PLT entry {i} loads the wrong slot");
        assert_eq!(word(rel_off + i * 12 + 4) & 0xff, 5, "R_LARCH_JUMP_SLOT");
    }
}

/// `-r` writes ELF32 RELA, keeping the relaxation markers, and its output
/// links and runs.
#[test]
fn relocatable_output_links_again() {
    if !tools() {
        return;
    }
    let t = T::new();
    let exe = t.program(false, &[]);
    let combined = t.link(&bald(), &["-r"], &exe[1..], "combined.o");
    let header = readelf(&["-hrW"], &combined);
    assert!(header.contains("ELF32") && header.contains("REL (Relocatable file)"));
    assert!(header.contains("R_LARCH_RELAX") && header.contains("R_LARCH_ALIGN"));
    let image = t.link(&bald(), &["-static"], &[exe[0].clone(), combined], "again");
    if available(QEMU) {
        run_ok(&image, false);
    }
}

/// Refusals: a 64-bit field in an LA32 allocated section, mixing the two
/// widths, and a local-exec access in a shared object.
#[test]
fn refusals_are_named() {
    if !tools() {
        return;
    }
    let t = T::new();
    // bald's diagnostics for a link it must refuse.
    let refused = |args: &[&str], inputs: &[&Path], out: &str| {
        let r = Command::new(bald()).args(args).args(inputs).arg("-o").arg(t.path(out)).output().unwrap();
        assert!(!r.status.success());
        String::from_utf8_lossy(&r.stderr).into_owned()
    };
    let dword = t.asm("dword", "\t.data\n\t.globl d\nd:\t.dword d\n", &[]);
    let args = ["-m", "elf32loongarch", "-static", "-e", "0"];
    assert!(refused(&args, &[&dword], "x").contains("R_LARCH_64"));

    let la32 = t.cc("w32", "int f(void) { return 1; }\n", &[]);
    let la64 = t.path("w64.o");
    let out = Command::new("clang")
        .args(["--target=loongarch64-unknown-linux-gnu", "-c", "-x", "c", "-", "-o"])
        .arg(&la64)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    if out.status.success() {
        let err = refused(&["-shared"], &[&la32, &la64], "mixed.so");
        assert!(err.contains("ELFCLASS64"));
    }

    let le = t.cc("le", "__thread int v; int g(void) { return v; }\n", &["-ftls-model=local-exec"]);
    let err = refused(&["-m", "elf32loongarch", "-shared"], &[&le], "le.so");
    assert!(err.contains("-fPIC"));
}
