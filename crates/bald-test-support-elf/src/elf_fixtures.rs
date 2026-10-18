use std::path::Path;

use crate::elf_tools::readelf_stdout;

/// Freestanding flags: no libc, no PIC, no unwind tables.
pub const PLAIN: &[&str] = &[
    "-ffreestanding",
    "-fno-pic",
    "-fno-asynchronous-unwind-tables",
];

/// Default modern compiler output: PIC with GOT/PLT-style relocations.
pub const PIC: &[&str] = &["-ffreestanding", "-fpic"];

pub const START_EXIT_STATIC_VALUE: &str = r"
    .globl _start
    .text
_start:
    mov exit_code(%rip), %edi
    mov $60, %rax        # SYS_exit
    syscall
";

pub const EXIT_HELPERS: &str = r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
"#;

/// Freestanding TLS bootstrap, mirroring what libc startup does: locate
/// PT_TLS via __ehdr_start, carve a TLS block out of static storage, copy the
/// template, and point %fs at the TCB with arch_prctl(ARCH_SET_FS).
pub const TLS_SETUP: &str = r#"
typedef unsigned long u64;
typedef unsigned short u16;
typedef unsigned int u32;
extern char __ehdr_start[];
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
static long arch_prctl_set_fs(u64 addr) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(158), "D"(0x1002L), "S"(addr)
                     : "rcx", "r11", "memory");
    return ret;
}
static char tls_area[16384] __attribute__((aligned(256)));
static void setup_tls(void) {
    char *e = __ehdr_start;
    u64 phoff = *(u64 *)(e + 32);
    u16 phentsize = *(u16 *)(e + 54);
    u16 phnum = *(u16 *)(e + 56);
    u64 vaddr = 0, filesz = 0, memsz = 0, align = 1;
    int found = 0;
    for (int i = 0; i < phnum; i++) {
        char *p = e + phoff + (u64)i * phentsize;
        if (*(u32 *)p == 7) { /* PT_TLS */
            vaddr = *(u64 *)(p + 16);
            filesz = *(u64 *)(p + 32);
            memsz = *(u64 *)(p + 40);
            align = *(u64 *)(p + 48);
            found = 1;
        }
    }
    if (!found) exit(97);
    if (align > 256) exit(96);
    /* Block size must round up by the real p_align (it determines the
       distance from TP); TP itself just needs to be at least p_align
       aligned, so over-align it to 256. */
    u64 size = (memsz + align - 1) & ~(align - 1);
    u64 tp = ((u64)tls_area + 8192) & ~(u64)255;
    char *block = (char *)(tp - size);
    for (u64 i = 0; i < filesz; i++) block[i] = ((char *)vaddr)[i];
    for (u64 i = filesz; i < size; i++) block[i] = 0;
    *(u64 *)tp = tp; /* TCB self-pointer at %fs:0 */
    if (arch_prctl_set_fs(tp) != 0) exit(98);
}
"#;

/// The shared "header" both C++ TUs include: vague-linkage entities that GCC
/// emits into COMDAT groups.
pub const CXX_SHARED: &str = r"
inline int shared_add(int a, int b) {
    static int calls = 0;   /* COMDAT .bss group member */
    ++calls;
    return a + b + calls;
}
template <typename T> T tmax(T a, T b) { return a > b ? a : b; }
";

pub fn text_size(exe: &Path) -> u64 {
    let text = readelf_stdout(&["-S", "-W"], exe);
    for line in text.lines() {
        if line.contains(" .text ") {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // [Nr] Name Type Address Off Size ...
            let idx = fields.iter().position(|&f| f == ".text").unwrap();
            return u64::from_str_radix(fields[idx + 4], 16).unwrap();
        }
    }
    panic!("no .text in readelf output");
}

pub const IFUNC_DEF_SRC: &str = r#"
static int real(int x){ return x + 100; }
static int (*resolve(void))(int) { return real; }
int myfn(int) __attribute__((ifunc("resolve")));
"#;
