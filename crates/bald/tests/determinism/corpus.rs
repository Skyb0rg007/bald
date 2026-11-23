//! The generated corpus: C units with ICF and GC fodder, pointer tables,
//! strings and thread locals; C++ units sharing template instantiations,
//! vtables and exceptions; and compiler-driver link lines.

use std::path::{Path, PathBuf};
use std::process::Command;

/// How big the generated corpus is.
#[derive(Clone, Copy)]
pub struct Size {
    pub units: usize,
    pub functions: usize,
    pub cxx_units: usize,
}

/// One C unit. Every fifth function shares a body (ICF folds them), the
/// `dead` functions are referenced by nothing (GC drops them), and the
/// tables hold absolute pointers (relative relocations in a PIE).
pub fn c_unit(unit: usize, size: Size) -> String {
    let mut s = String::from("#ifdef NO_TLS\n#define DET_TLS\n#else\n#define DET_TLS __thread\n#endif\n");
    s += &format!("DET_TLS int u{unit}_tls = {unit};\nint u{unit}_counter = {unit};\n");
    s += &format!("static const char u{unit}_blob[] = \"unit {unit} blob\";\n");
    for f in 0..size.functions {
        let k = f % 5 + 1;
        s += &format!(
            "__attribute__((noinline)) int u{unit}_f{f}(int x) {{ return x * {k} + {k}; }}\n\
             int u{unit}_dead{f}(int x) {{ return x ^ {f}; }}\n\
             const char *const u{unit}_name{f} = \"shared name {k}\";\n"
        );
    }
    s += &format!("int (*const u{unit}_table[])(int) = {{");
    for f in 0..size.functions {
        s += &format!("u{unit}_f{f}, ");
    }
    s += "};\n";
    s += &format!("const char *const u{unit}_names[] = {{");
    for f in 0..size.functions {
        s += &format!("u{unit}_name{f}, ");
    }
    s += &format!("u{unit}_blob}};\n");
    s += &format!(
        "int u{unit}_entry(int x) {{\n\
         \x20   int s = u{unit}_tls + u{unit}_counter;\n\
         \x20   for (unsigned i = 0; i < sizeof u{unit}_table / sizeof *u{unit}_table; i++)\n\
         \x20       s += u{unit}_table[i](x) + u{unit}_names[i][0];\n\
         \x20   return s;\n}}\n"
    );
    s
}

/// The C++ units: each instantiates the same templates (COMDAT groups the
/// link deduplicates), defines a class with a vtable, and throws.
pub fn cxx_unit(unit: usize) -> String {
    format!(
        "template <int N> struct Box {{ virtual ~Box() {{}} virtual int get() const {{ return N * 3; }} }};\n\
         template <int N> __attribute__((noinline)) int boxed() {{ Box<N> b; const Box<N> &r = b; return r.get(); }}\n\
         struct Err{unit} {{ int code; }};\n\
         __attribute__((noinline)) int cxx{unit}_thrower(int x) {{ if (x > 1000) throw Err{unit}{{x}}; return x; }}\n\
         int cxx{unit}_entry(int x) {{\n\
         \x20   try {{ return cxx{unit}_thrower(x) + boxed<1>() + boxed<2>() + boxed<{unit} + 3>(); }}\n\
         \x20   catch (const Err{unit} &e) {{ return e.code; }}\n}}\n"
    )
}

/// `main` calling every unit, printing when `hosted`, and `det_entry` for
/// freestanding links.
pub fn main_unit(size: Size, hosted: bool, cxx: bool) -> String {
    // The C units' functions, declared from C or C++.
    let c = if cxx { "extern \"C\" " } else { "" };
    let mut s = String::new();
    if hosted {
        s += &format!("{c}int printf(const char *, ...);\n");
    }
    for u in 0..size.units {
        s += &format!("{c}int u{u}_entry(int);\n");
    }
    let cxx_units = if cxx { size.cxx_units } else { 0 };
    for u in 0..cxx_units {
        s += &format!("int cxx{u}_entry(int);\n");
    }
    s += &format!("{c}int det_entry(int x) {{\n    int s = 0;\n");
    for u in 0..size.units {
        s += &format!("    s += u{u}_entry(x);\n");
    }
    for u in 0..cxx_units {
        s += &format!("    s += cxx{u}_entry(x);\n");
    }
    s += "    return s;\n}\n";
    if hosted {
        s += "int main(int argc, char **argv) { (void)argv; printf(\"%d\\n\", det_entry(argc)); return 0; }\n";
    }
    s
}

/// Write the corpus sources under `dir`: `(source, is C++)` pairs.
pub fn write(dir: &Path, size: Size, hosted: bool, cxx: bool) -> Vec<(PathBuf, bool)> {
    std::fs::create_dir_all(dir).unwrap();
    let mut sources = Vec::new();
    let mut put = |name: String, text: String, is_cxx: bool| {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        sources.push((path, is_cxx));
    };
    for u in 0..size.units {
        put(format!("unit{u}.c"), c_unit(u, size), false);
    }
    if cxx {
        for u in 0..size.cxx_units {
            put(format!("cxx{u}.cpp"), cxx_unit(u), true);
        }
        put("main.cpp".into(), main_unit(size, hosted, true), true);
    } else {
        put("main.c".into(), main_unit(size, hosted, false), false);
    }
    sources
}

/// Compile every source in parallel: C with `cc`, C++ with `cxx`.
pub fn compile(sources: &[(PathBuf, bool)], cc: &[&str], cxx: &[&str], flags: &[&str]) -> Vec<PathBuf> {
    std::thread::scope(|scope| {
        let jobs: Vec<_> = sources
            .iter()
            .map(|(source, is_cxx)| {
                scope.spawn(move || {
                    let compiler = if *is_cxx { cxx } else { cc };
                    let object = source.with_extension("o");
                    let out = Command::new(compiler[0])
                        .args(&compiler[1..])
                        .args(flags)
                        .arg("-c")
                        .arg(source)
                        .arg("-o")
                        .arg(&object)
                        .output()
                        .unwrap();
                    assert!(
                        out.status.success(),
                        "{compiler:?} {flags:?} {}: {}",
                        source.display(),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    object
                })
            })
            .collect();
        jobs.into_iter().map(|job| job.join().unwrap()).collect()
    })
}

/// The linker command a GCC driver would run for `args`, from `-###`, with
/// the LTO plugin options dropped: bald runs the rest itself.
pub fn driver_link_line(driver: &str, args: &[&str], dir: &Path) -> Vec<String> {
    let out = Command::new(driver).arg("-###").args(args).current_dir(dir).output().unwrap();
    assert!(out.status.success(), "{driver} -### {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stderr);
    let line = text
        .lines()
        .filter(|line| line.starts_with(' '))
        .find(|line| {
            split(line).first().is_some_and(|program| {
                // `collect2.exe` and `ld.exe` on Windows.
                let program = program.strip_suffix(".exe").unwrap_or(program);
                program.ends_with("collect2") || program.ends_with("ld")
            })
        })
        .unwrap_or_else(|| panic!("{driver} -### printed no link line:\n{text}"));
    let mut words = split(line).into_iter().skip(1);
    let mut kept = Vec::new();
    while let Some(word) = words.next() {
        if word == "-plugin" {
            words.next();
        } else if !word.starts_with("-plugin-opt=") {
            kept.push(word);
        }
    }
    kept
}

/// Split a `-###` line: words, or double-quoted strings with `\` escapes.
fn split(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let Some(&first) = chars.peek() else {
            return words;
        };
        let mut word = String::new();
        if first == '"' {
            chars.next();
            while let Some(c) = chars.next() {
                match c {
                    '"' => break,
                    '\\' => word.extend(chars.next()),
                    c => word.push(c),
                }
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                word.push(c);
                chars.next();
            }
        }
        words.push(word);
    }
}

/// Does `program` run (`--version`)?
pub fn have(program: &str) -> bool {
    Command::new(program).arg("--version").output().is_ok_and(|out| out.status.success())
}
