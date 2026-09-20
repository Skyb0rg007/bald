use super::*;

fn checked(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn large_dynamic_tables_preserve_bytes_and_runtime_across_threads() {
    if !elf_x86_64_host() || !glibc_static_available() {
        return;
    }
    let mut t = TestDir::new();
    let mut asm = String::from(
        ".text\n.globl probe\n.type probe,@function\nprobe: mov $42,%eax; ret\n.size probe,.-probe\n",
    );
    for i in 0..131073 {
        let binding = if i % 17 == 0 { ".weak" } else { ".globl" };
        asm.push_str(&format!("{binding} exported_symbol_with_a_long_name_{i}\n.set exported_symbol_with_a_long_name_{i},probe\n"));
    }
    asm.push_str(".section .tdata,\"awT\",@progbits\n.globl exported_tls\n.type exported_tls,@tls_object\nexported_tls: .long 7\n.size exported_tls,4\n.comm exported_common,16,16\n.globl exported_absolute\n.set exported_absolute,0x1234\n.section .note.GNU-stack,\"\",@progbits\n");
    let object = t.compile("exports.s", &asm, &["-fPIC"]);
    let output = t.path("libexports.so");
    let bald = bald_test_support_base::bald_executable();
    let link = |threads: &str| {
        checked(
            Command::new(&bald)
                .env("BALD_CACHE", "0")
                .args(["-shared", "--hash-style=gnu", "--build-id=sha1", threads])
                .arg(&object)
                .arg("-o")
                .arg(&output),
        );
        std::fs::read(&output).unwrap()
    };
    let serial = link("--threads=1");
    assert_eq!(serial, link("--threads=8"));
    let source = t.path("loader.c");
    std::fs::write(
        &source,
        r#"
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    void *lib = dlopen(argv[1], RTLD_NOW);
    if (!lib) return 1;
    for (int i = 0; i <= 131072; i += 1024) {
        char name[100];
        snprintf(name, sizeof name, "exported_symbol_with_a_long_name_%d", i);
        int (*fn)(void) = dlsym(lib, name);
        if (!fn || fn() != 42) return 2;
    }
    int *tls = dlsym(lib, "exported_tls");
    int *common = dlsym(lib, "exported_common");
    if (!tls || *tls != 7 || !common || *common != 0) return 3;
    return dlsym(lib, "exported_absolute") != (void *)0x1234;
}
"#,
    )
    .unwrap();
    let loader = t.path("loader");
    checked(
        Command::new("gcc")
            .arg(&source)
            .args(["-ldl", "-o"])
            .arg(&loader),
    );
    checked(Command::new(loader).arg(&output));
}
