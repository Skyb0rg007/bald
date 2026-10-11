use super::relro_matrix::prerequisites;
use super::*;

#[test]
fn terminal_relro_with_large_pages_can_be_loaded() {
    if !prerequisites() {
        return;
    }
    let t = TestDir::new();
    let mut source = String::new();
    for i in 0..400 {
        source.push_str(&format!(
            "__attribute__((noinline)) int unit{i}(int x) {{ return x; }}\n"
        ));
    }
    source.push_str("int score(void) { int x = 42;\n");
    for i in 0..400 {
        source.push_str(&format!("x = unit{i}(x);\n"));
    }
    source.push_str("return x; }\n");
    std::fs::write(t.path("lib.c"), source).unwrap();
    checked(
        Command::new("gcc")
            .current_dir(t.dir.path())
            .args(["-c", "-fPIC", "-O2", "lib.c", "-o", "lib.o"]),
    );
    checked(
        Command::new(bald_executable())
            .current_dir(t.dir.path())
            .args([
                "--no-fork",
                "-shared",
                "--gc-sections",
                "-z",
                "now",
                "-z",
                "max-page-size=65536",
                "lib.o",
                "-o",
                "libscore.so",
            ]),
    );
    let headers = readelf_stdout(&["-lW"], &t.path("libscore.so"));
    let range = |line: &str| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let number = |index: usize| u64::from_str_radix(&fields[index][2..], 16).unwrap();
        let start = number(2);
        (start, start + number(5))
    };
    let relro = range(
        headers
            .lines()
            .find(|line| line.trim_start().starts_with("GNU_RELRO "))
            .unwrap(),
    );
    assert!(
        headers
            .lines()
            .filter(|line| line.trim_start().starts_with("LOAD "))
            .map(range)
            .any(|load| load.0 <= relro.0 && relro.1 <= load.1),
        "RELRO must fit its mapping:\n{headers}"
    );
    std::fs::write(
        t.path("probe.c"),
        r#"
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    (void)argc;
    void *lib = dlopen(argv[1], RTLD_NOW);
    if (!lib) { fprintf(stderr, "%s\n", dlerror()); return 1; }
    int (*score)(void) = (int (*)(void))dlsym(lib, "score");
    return !score || score() != 42;
}
"#,
    )
    .unwrap();
    checked(
        Command::new("gcc")
            .current_dir(t.dir.path())
            .args(["probe.c", "-ldl", "-o", "probe"]),
    );
    checked(Command::new(t.path("probe")).arg(t.path("libscore.so")));
}
