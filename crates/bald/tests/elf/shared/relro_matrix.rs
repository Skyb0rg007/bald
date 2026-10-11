//! Exercise loader permissions, not just the presence of ELF headers.
use super::*;
use bald_test_support_base::elf_tools::available;

pub(super) fn prerequisites() -> bool {
    if !cfg!(target_os = "linux") {
        eprintln!("skipping: RELRO runtime matrix requires Linux");
        return false;
    }
    for tool in ["gcc", "readelf", "ld"] {
        if !available(tool) {
            panic!("required RELRO runtime tool missing: {tool}");
        }
    }
    true
}

fn kernel_page_size() -> u64 {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(page > 0);
    page as u64
}

fn elf_page_sizes() -> impl Iterator<Item = usize> {
    let kernel_page = kernel_page_size();
    eprintln!("RELRO kernel page size: {kernel_page}");
    // ELF LOAD offsets/addresses must be congruent at the kernel's page size.
    // A user-requested maximum page size below it is not a portable image.
    [4096, 16384, 65536]
        .into_iter()
        .filter(move |page| *page as u64 >= kernel_page)
}

const PROBE: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int hook(void) { return 42; }
static void permissions(void *ptr, int writable) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f || !ptr) exit(10);
    char line[512], mode[5];
    unsigned long lo, hi;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%lx-%lx %4s", &lo, &hi, mode) != 3) continue;
        if ((uintptr_t)ptr < lo || (uintptr_t)ptr >= hi) continue;
        fclose(f);
        if (mode[0] != 'r' || (mode[1] == 'w') != writable || mode[2] == 'x') {
            fprintf(stderr, "bad permissions for %p: %s", ptr, line);
            exit(11);
        }
        return;
    }
    fprintf(stderr, "unmapped address %p\n", ptr);
    exit(12);
}
int main(int argc, char **argv) {
    (void)argc;
    void *h = dlopen(argv[1], RTLD_LAZY);
    if (!h) { fprintf(stderr, "%s\n", dlerror()); return 1; }
    int writable = atoi(argv[2]);
    size_t size = strtoul(argv[3], 0, 0);
    char *protected = dlsym(h, "protected_bytes");
    permissions(protected, writable);
    permissions(protected + size - 1, writable);
    if (protected[0] != 1 || protected[size - 1] != 2) return 2;
    if (writable) { protected[0] = 3; protected[size - 1] = 4; }
    char *data = dlsym(h, "data_bytes"), *bss = dlsym(h, "bss_bytes");
    if ((!strcmp(argv[6], "data") && !data) || (!strcmp(argv[6], "bss") && !bss)) return 8;
    for (int i = 0; i < 2; i++) {
        char *p = i ? bss : data;
        if (!p) continue;
        permissions(p, 1); permissions(p + size - 1, 1);
        if (p[0] != (i ? 0 : 7) || p[size - 1] != (i ? 0 : 8)) return 3;
        p[0] = 9; p[size - 1] = 10;
    }
    if (!strcmp(argv[6], "tls")) {
        char *tls = dlsym(h, "tls_bytes");
        permissions(tls, 1); permissions(tls + size - 1, 1);
        if (tls[0] || tls[size - 1]) return 9;
        tls[0] = 11; tls[size - 1] = 12;
    }
    int (*score)(void) = dlsym(h, "score");
    if (!score) return 4;
    Dl_info info;
    if (!dladdr(protected, &info)) return 5;
    // Inspect the actual hook relocation slot, including scripts that merge
    // .got.plt into .got. Observe it both before and after lazy resolution.
    char *slot = (char *)info.dli_fbase + strtoul(argv[4], 0, 0);
    permissions(slot, atoi(argv[5]));
    // Under lazy binding the first call must resolve the external hook.
    if (score() != 42 || score() != 42) return 6;
    permissions(slot, atoi(argv[5]));
    if (dlclose(h)) return 7;
    return 0;
}
"#;

fn fixture(t: &TestDir, page: usize, size: usize, tail: &str) {
    let mut source = format!(
        "__attribute__((section(\".data.rel.ro\"), aligned({page})))\n\
         char protected_bytes[{size}] = {{[0] = 1, [{last}] = 2}};\n\
         extern int hook(void); int score(void) {{ return hook(); }}\n\
         static char unused[31] __attribute__((used)) = {{5}};\n",
        last = size - 1,
    );
    if tail == "data" {
        source.push_str(&format!(
            "char data_bytes[{size}] = {{[0] = 7, [{}] = 8}};\n",
            size - 1,
        ));
    } else if tail == "bss" {
        source.push_str(&format!("char bss_bytes[{size}];\n"));
    } else if tail == "tls" {
        source.push_str(&format!(
            "__thread char tls_bytes[{size}] __attribute__((aligned({page})));\n"
        ));
    }
    std::fs::write(t.path("lib.c"), source).unwrap();
    checked(Command::new("gcc").current_dir(t.dir.path()).args([
        "-c",
        "-fPIC",
        "-O2",
        "-ffunction-sections",
        "-fdata-sections",
        "lib.c",
        "-o",
        "lib.o",
    ]));
}

fn section(t: &TestDir, name: &str) -> (u64, u64) {
    let headers = readelf_stdout(&["-SW"], &t.path("lib.so"));
    for line in headers.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if let Some(i) = fields.iter().position(|field| *field == name) {
            let hex = |j: usize| u64::from_str_radix(fields[i + j], 16).unwrap();
            return (hex(2), hex(4));
        }
    }
    panic!("missing {name}: {headers}");
}

fn check_mapping(t: &TestDir, relro: bool, page: usize) {
    let headers = readelf_stdout(&["-lW"], &t.path("lib.so"));
    let range = |line: &str| {
        let f: Vec<_> = line.split_whitespace().collect();
        let hex = |i: usize| u64::from_str_radix(f[i].trim_start_matches("0x"), 16).unwrap();
        (hex(2), hex(2) + hex(5))
    };
    let protected = headers
        .lines()
        .find(|l| l.trim_start().starts_with("GNU_RELRO "));
    for load in headers
        .lines()
        .filter(|l| l.trim_start().starts_with("LOAD "))
    {
        let f: Vec<_> = load.split_whitespace().collect();
        let hex = |i: usize| u64::from_str_radix(f[i].trim_start_matches("0x"), 16).unwrap();
        let align = u64::from_str_radix(f.last().unwrap().trim_start_matches("0x"), 16).unwrap();
        assert!(hex(4) <= hex(5), "filesz exceeds memsz: {load}");
        if align > 1 {
            assert_eq!(hex(1) % align, hex(2) % align, "incongruent LOAD: {load}");
        }
    }
    assert_eq!(protected.is_some(), relro, "{headers}");
    if let Some(protected) = protected {
        let (start, end) = range(protected);
        assert_eq!(
            end % page as u64,
            0,
            "RELRO ends before its maximum-page boundary: {headers}"
        );
        // LOAD mappings are rounded by the running kernel, independently of
        // ELF p_align. Do not reject valid sub-page tails on a 4 KiB kernel.
        let kernel_page = kernel_page_size();
        assert!(
            headers
                .lines()
                .filter(|l| l.trim_start().starts_with("LOAD "))
                .any(|l| {
                    let (lo, hi) = range(l);
                    lo / kernel_page <= start / kernel_page
                        && end / kernel_page <= hi.div_ceil(kernel_page)
                }),
            "RELRO extends beyond LOAD: {headers}"
        );
    }
}

fn prepare_probe(t: &TestDir) {
    std::fs::write(t.path("probe.c"), PROBE).unwrap();
    checked(Command::new("gcc").current_dir(t.dir.path()).args([
        "probe.c",
        "-rdynamic",
        "-ldl",
        "-o",
        "probe",
    ]));
}

fn default_script(t: &TestDir, binding: &str) {
    let output = checked(Command::new("ld").args(["-shared", "-z", binding, "--verbose"]));
    let text = String::from_utf8(output.stdout).unwrap();
    let script = text
        .split("==================================================")
        .nth(1)
        .unwrap();
    std::fs::write(t.path("layout.ld"), script).unwrap();
}

struct Case<'a> {
    page: usize,
    size: usize,
    gc: bool,
    binding: &'a str,
    relro: bool,
    script: bool,
    tail: &'a str,
}

fn link_and_probe(t: &TestDir, case: Case<'_>) {
    let Case {
        page,
        size,
        gc,
        binding,
        relro,
        script,
        tail,
    } = case;
    let mut cmd = Command::new(bald_executable());
    cmd.current_dir(t.dir.path()).args([
        "--no-fork",
        "-shared",
        "-z",
        binding,
        "-z",
        if relro { "relro" } else { "norelro" },
        "-z",
        &format!("max-page-size={page}"),
        "lib.o",
        "-o",
        "lib.so",
    ]);
    if gc {
        cmd.arg("--gc-sections");
    }
    if script {
        cmd.args(["-T", "layout.ld"]);
    }
    checked(&mut cmd);
    check_mapping(t, relro, page);
    let (addr, len) = section(t, ".data.rel.ro");
    assert_eq!(addr % page as u64, 0);
    assert_eq!(len, size as u64);
    let relocations = readelf_stdout(&["-rW"], &t.path("lib.so"));
    let hook = relocations
        .lines()
        .find(|line| line.split_whitespace().any(|field| field == "hook"))
        .expect("no external hook relocation");
    assert!(hook.contains("JUMP_SLOT"), "{hook}");
    let slot = u64::from_str_radix(hook.split_whitespace().next().unwrap(), 16).unwrap();
    checked(Command::new(t.path("probe")).args([
        t.path("lib.so").to_str().unwrap(),
        if relro { "0" } else { "1" },
        &size.to_string(),
        &slot.to_string(),
        if relro && binding == "now" { "0" } else { "1" },
        tail,
    ]));
}

#[test]
fn relro_boundaries_and_permissions() {
    if !prerequisites() {
        return;
    }
    let t = TestDir::new();
    prepare_probe(&t);
    for script in [false, true] {
        if script {
            default_script(&t, "now");
        }
        for page in elf_page_sizes() {
            for size in [page - 1, page, page + 1] {
                for tail in ["none", "data", "bss", "tls"] {
                    fixture(&t, page, size, tail);
                    for gc in [false, true] {
                        eprintln!(
                            "RELRO case: page={page} size={size} tail={tail} gc={gc} script={script}"
                        );
                        link_and_probe(
                            &t,
                            Case {
                                page,
                                size,
                                gc,
                                binding: "now",
                                relro: true,
                                script,
                                tail,
                            },
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn lazy_binding_and_norelro_permissions() {
    if !prerequisites() {
        return;
    }
    let t = TestDir::new();
    prepare_probe(&t);
    for script in [false, true] {
        for binding in ["lazy", "now"] {
            if script {
                default_script(&t, binding);
            }
            for relro in [false, true] {
                for page in elf_page_sizes() {
                    fixture(&t, page, page + 1, "data");
                    eprintln!(
                        "RELRO binding: page={page} binding={binding} relro={relro} script={script}"
                    );
                    link_and_probe(
                        &t,
                        Case {
                            page,
                            size: page + 1,
                            gc: true,
                            binding,
                            relro,
                            script,
                            tail: "data",
                        },
                    );
                }
            }
        }
    }
}

#[test]
fn script_relro_uses_data_segment_maximum_like_gnu_ld() {
    if !prerequisites() {
        return;
    }
    let t = TestDir::new();
    fixture(&t, 4096, 4097, "data");
    default_script(&t, "now");
    let default = std::fs::read_to_string(t.path("layout.ld")).unwrap();
    assert_eq!(
        default
            .lines()
            .filter(|line| line.contains("DATA_SEGMENT_ALIGN"))
            .count(),
        1
    );
    for maximum in [16384, 65536] {
        let script = default
            .lines()
            .map(|line| {
                if line.contains("DATA_SEGMENT_ALIGN") {
                    format!("  . = DATA_SEGMENT_ALIGN({maximum}, 4096);")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(t.path("layout.ld"), script).unwrap();
        let mut ends = Vec::new();
        for linker in [PathBuf::from("ld"), bald_executable()] {
            checked(Command::new(linker).current_dir(t.dir.path()).args([
                "-shared",
                "-z",
                "now",
                "-z",
                "relro",
                "-z",
                "max-page-size=4096",
                "-T",
                "layout.ld",
                "lib.o",
                "-o",
                "lib.so",
            ]));
            let headers = readelf_stdout(&["-lW"], &t.path("lib.so"));
            let relro = headers
                .lines()
                .find(|line| line.trim_start().starts_with("GNU_RELRO "))
                .unwrap();
            let fields: Vec<_> = relro.split_whitespace().collect();
            let hex =
                |i: usize| u64::from_str_radix(fields[i].trim_start_matches("0x"), 16).unwrap();
            ends.push(hex(2) + hex(5));
        }
        assert_eq!(
            ends[0], ends[1],
            "GNU/Bald RELRO ends differ for DATA_SEGMENT_ALIGN({maximum}, 4096)"
        );
        assert_eq!(ends[1] % maximum, 0);
    }
}
