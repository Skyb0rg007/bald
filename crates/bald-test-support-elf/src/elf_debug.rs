use std::path::Path;
use std::process::Command;

use crate::elf_core::run;
use crate::elf_tools::readelf;

/// The source for every RELR test: a program dense in R_*_RELATIVE relocs —
/// an array of function pointers plus a parallel array of string-literal
/// pointers, both of which the loader must relocate by the load bias. If any
/// RELR bit is wrong, a pointer lands at the wrong address and the run's
/// result changes (or it segfaults) — so a correct exit code under ASLR is a
/// strong end-to-end check that the bitmap encodes exactly the right sites.
pub const RELR_PROG: &str = r#"
static int a(void){return 1;} static int b(void){return 2;} static int c(void){return 3;}
static int (*fns[])(void) = {a,b,c,a,b,c,a,b,c,a,b,c};
static const char *msgs[] = {"p","q","r","p","q","r","p","q"};
int main(void){
    int s=0; for(int i=0;i<12;i++) s+=fns[i]();
    for(int i=0;i<8;i++) s+=msgs[i][0];
    // (1+2+3)*4 = 24 ; ('p'+'q'+'r')*2 + 'p'+'q' contributions -> checked below.
    int want = 24; for(int i=0;i<8;i++) want += "pqrpqrpq"[i];
    return s==want ? 42 : 1;
}
"#;

/// True when the gcc driver + a dynamic loader that understands DT_RELR are
/// available (every current glibc does; static-pie also needs the static libs).
pub fn relr_prereqs() -> bool {
    Command::new("gcc").arg("--version").output().is_ok() && Path::new("/usr/bin/readelf").exists()
}

pub fn readelf_dynamic(exe: &Path) -> String {
    let out = Command::new(readelf())
        .args(["-d", "-W"])
        .arg(exe)
        .output()
        .expect("readelf -d");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Run under ASLR `n` times; every run must return `code`. A stray RELR bit
/// typically only misbehaves at some load biases, so repetition is the point.
pub fn run_aslr_times(exe: &Path, n: usize, code: i32) {
    for i in 0..n {
        let r = run(exe);
        assert_eq!(
            r.status.code(),
            Some(code),
            "run {i}: {}",
            String::from_utf8_lossy(&r.stderr)
        );
    }
}

/// A -g C++ program with enough DWARF that .debug_info compresses well.
pub const DEBUG_PROG: &str = r#"
#include <vector>
#include <string>
#include <map>
#include <cstdio>
template <typename T> static T accumulate_sq(const std::vector<T>& v) {
    T s = T{}; for (const auto& x : v) s += x * x; return s;
}
int main() {
    std::vector<int> a = {1,2,3,4,5};
    std::vector<long> b = {6,7,8};
    std::map<std::string,int> m; m["k"] = 9;
    long r = accumulate_sq(a) + accumulate_sq(b) + m["k"];
    printf("%ld\n", r);
    return r == 55 + 149 + 9 ? 42 : 1;
}
"#;

pub fn readelf_sections(exe: &Path) -> String {
    let o = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(exe)
        .output()
        .expect("readelf -S");
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// The section-header line for `name` (readelf -SW), or "".
pub fn section_line<'a>(sections: &'a str, name: &str) -> &'a str {
    sections.lines().find(|l| l.contains(name)).unwrap_or("")
}
