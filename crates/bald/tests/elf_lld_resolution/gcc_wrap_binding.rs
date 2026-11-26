//! LLD wrap binding is captured before redirection and transferred after
//! resolution: GCC-driven programs linked by LLD and by bald's ld.lld
//! extract the same members and run.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::gcc_links::GccLinks;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn ready() -> bool {
    if !elf_x86_64_host() || !have(&["gcc", "ar", "nm"]) {
        eprintln!("skipping: needs gcc, ar and nm on an x86-64 Linux ELF host");
        return false;
    }
    true
}

/// The reference LLD's `-B` directory and bald's, as `(mode, directory)`.
fn modes(t: &GccLinks) -> [(&'static str, std::path::PathBuf); 2] {
    let lld = reference_lld_path(Flavor::LdLld);
    [("reference", t.linker_dir("reference", "ld.lld", Some(&lld))), ("bald", t.linker_dir("bald", "ld.lld", None))]
}

/// Link `args` under each mode and run the program.
fn compare(t: &GccLinks, args: &[&str]) {
    for (mode, folder) in modes(t) {
        let output = format!("{mode}.out");
        t.link(&folder, "lld", args, &output);
        t.run(t.path(&output), &[]);
    }
}

/// Whether each mode's link of `args` defines `marker`.
fn defines_marker(t: &GccLinks, args: &[&str]) -> [bool; 2] {
    modes(t).map(|(mode, folder)| {
        let output = format!("{mode}.out");
        t.link(&folder, "lld", args, &output);
        String::from_utf8_lossy(&t.run("nm", &[&output])).contains(" marker")
    })
}

#[test]
fn weak_wrapped_original_does_not_extract_its_archive_provider() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let obj = t.obj(
        "w",
        "__attribute__((weak)) int x(void); int __real_x(void); int __wrap_x(void){return __real_x();} \
         int use(void){return x ? x() : -1;}",
        &[],
    );
    let archive = t.archive("liba.a", &[&t.obj("a", "int marker=1; int x(void){return 3;}", &[])]);
    assert_eq!(defines_marker(&t, &[&obj, &archive, "-shared", "-Wl,--wrap=x"]), [false; 2]);
}

#[test]
fn later_strong_definition_prevents_defsym_and_script_extraction() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let main = t.obj("m", "int __wrap_x(void){return 9;} int main(void){return 0;}", &[]);
    let archive = t.archive("liba.a", &[&t.obj("a", "int x(void){return 3;}", &[])]);
    let strong = t.obj("s", "int x(void){return 4;}", &[]);
    compare(&t, &[&main, &archive, &strong, "-Wl,--wrap=x,--defsym=alias=x"]);
    t.write("alias.ld", "alias = x;");
    compare(&t, &[&main, &archive, &strong, "alias.ld", "-Wl,--wrap=x"]);
}

#[test]
fn strong_definition_wins_before_weak_real_binding_transfer() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let main = t.obj(
        "m",
        "__attribute__((weak)) int x(void){return 3;} __attribute__((weak)) int __real_x(void); \
         int __wrap_x(void){return 9;} int main(void){return __real_x()!=4;}",
        &[],
    );
    let strong = t.obj("s", "int x(void){return 4;}", &[]);
    compare(&t, &[&main, &strong, "-Wl,--wrap=x"]);
    for storage in ["", "__thread "] {
        let main = t.obj(
            "m",
            &format!(
                "__attribute__((weak)) {storage}int x=3; __attribute__((weak)) extern {storage}int __real_x; \
                 {storage}int __wrap_x=9; int main(void){{return __real_x!=4;}}"
            ),
            &[],
        );
        let strong = t.obj("s", &format!("{storage}int x=4;"), &[]);
        compare(&t, &[&main, &strong, "-Wl,--wrap=x"]);
    }
}

#[test]
fn real_references_demand_and_bind_directly_to_a_shared_definition() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let library = t.dso("libu", "int d=7; int f(void){return 9;}");
    for (pic, kind) in [("-fno-pic", "-no-pie"), ("-fPIE", "-pie")] {
        let main = t.obj(
            "m",
            "extern int d, __real_d; int f(void), __real_f(void); int __wrap_d=100; \
             int __wrap_f(void){return 1000+__real_f();} \
             int main(void){int(*p)(void)=__real_f; return d!=100 || f()!=1009 || __real_d!=7 || p()!=9;}",
            &[pic],
        );
        for needed in ["-Wl,--as-needed", "-Wl,--no-as-needed"] {
            compare(&t, &[&main, needed, &library, kind, "-Wl,--wrap=d,--wrap=f"]);
        }
    }
}

#[test]
fn forced_original_takes_a_weak_real_binding() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let main = t.obj(
        "m",
        "__attribute__((weak)) int x(void); __attribute__((weak)) int __real_x(void); \
         int __wrap_x(void){return __real_x ? __real_x() : 9;} int main(void){return x()!=9;}",
        &[],
    );
    compare(&t, &[&main, "-Wl,--wrap=x,-u,x"]);
}

#[test]
fn strong_wrapper_demand_survives_a_weak_real_probe() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let main = t.obj(
        "m",
        "int x(void); __attribute__((weak)) int __real_x(void); int probe(void){return __real_x!=0;} \
         int main(void){return x()!=9;}",
        &[],
    );
    let library = t.dso("libw", "int __wrap_x(void){return 9;}");
    compare(&t, &[&main, "-Wl,--as-needed", &library, "-Wl,--wrap=x"]);
}

#[test]
fn weak_original_satisfies_the_shared_undefined_check() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let main = t.obj("m", "__attribute__((weak)) int x(void); int main(void){return x ? 1 : 0;}", &[]);
    let library = t.dso("libu", "int x(void); int use(void){return x();}");
    compare(&t, &[&main, "-Wl,--no-as-needed", &library, "-Wl,--wrap=x"]);
}

#[test]
fn active_provide_extracts_the_wrapped_original() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let main = t.obj(
        "m",
        "extern int alias; __attribute__((weak)) int marker; int __wrap_x=9; int main(void){return alias!=9 || marker!=1;}",
        &[],
    );
    let archive = t.archive("liba.a", &[&t.obj("a", "int x=7; int marker=1; int get(void){return x;}", &[])]);
    t.write("alias.ld", "PROVIDE(alias = x);");
    compare(&t, &[&main, &archive, "alias.ld", "-Wl,--wrap=x"]);
    t.write("unused.ld", "PROVIDE(unused = x);");
    let main = t.obj("m", "__attribute__((weak)) extern int marker; int main(void){return &marker!=0;}", &[]);
    compare(&t, &[&main, &archive, "unused.ld", "-Wl,--wrap=x"]);
}

#[test]
fn weak_regular_reference_overrides_a_shared_binding() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let main = t.obj("m", "__attribute__((weak)) int x(void); int main(void){return x ? 1 : 0;}", &[]);
    let archive =
        t.archive("liba.a", &[&t.obj("a", "int __real_x(void); int __wrap_x(void){return __real_x()+1000;}", &[])]);
    let library = t.dso("libu", "int x(void){return 9;}");
    for needed in ["-Wl,--as-needed", "-Wl,--no-as-needed"] {
        for inputs in [[&archive, &library], [&library, &archive]] {
            compare(&t, &[&main, needed, inputs[0], inputs[1], "-Wl,--wrap=x"]);
        }
    }
}

#[test]
fn default_version_definition_is_the_real_target() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let main = t.obj(
        "main",
        "int x(void); int __real_x(void); int __wrap_x(void){return 1000+__real_x();} int main(void){return x()!=1005;}",
        &[],
    );
    let versioned = t.obj("v", "int impl(void){return 5;} __asm__(\".symver impl,x@@V2\");", &[]);
    let weak = t.obj("w", "__attribute__((weak)) int x(void){return 7;}", &[]);
    let archive = t.archive("liba.a", &[&versioned]);
    compare(&t, &[&main, &versioned, "-Wl,--wrap=x"]);
    compare(&t, &[&main, &weak, &versioned, "-Wl,--wrap=x"]);
    compare(&t, &[&main, &archive, "-Wl,--wrap=x"]);
}

#[test]
fn first_shared_mention_does_not_extract_the_wrapper_member() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let main = t.obj("main", "int main(void){return 0;}", &[]);
    let weak = t.dso("weak", "__attribute__((weak)) int x(void); int use(void){return x ? x() : -1;}");
    let strong = t.dso("strong", "int x(void){return 3;}");
    let archive = t.archive("liba.a", &[&t.obj("a", "int marker=1; int __wrap_x(void){return 7;}", &[])]);
    for wraps in ["--wrap=x", "--wrap=x,--wrap=unused1,--wrap=unused2,--wrap=unused3"] {
        let flags = format!("-Wl,--no-as-needed,{wraps}");
        assert_eq!(defines_marker(&t, &[&main, &weak, &strong, &archive, &flags]), [false; 2], "{wraps}");
    }
}

#[test]
fn extracted_weak_reference_does_not_extract_a_provider() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let main = t.obj("main", "int getx(void); int main(void){return getx()!=-1;}", &[]);
    let library = t.dso("libu", "extern int x; int use(void){return x;}");
    let member = t.obj("member", "extern int x __attribute__((weak)); int getx(void){return &x ? x : -1;}", &[]);
    let provider = t.obj("provider", "int x=6; int marker=1;", &[]);
    t.archive("libx.a", &[&member]);
    t.archive("libp.a", &[&provider]);
    t.archive("libboth.a", &[&member, &provider]);
    for archives in
        [&["libx.a", "libp.a"][..], &["libboth.a"], &["-Wl,--start-group", "libx.a", "libp.a", "-Wl,--end-group"]]
    {
        let args = [&[library.as_str(), &main], archives, &["-Wl,--allow-shlib-undefined"]].concat();
        assert_eq!(defines_marker(&t, &args), [false; 2], "{archives:?}");
    }
    let strong = t.obj("strongref", "extern int x; int readx(void){return x;}", &[]);
    let args = [library.as_str(), &main, &strong, "libx.a", "libp.a", "-Wl,--allow-shlib-undefined"];
    assert_eq!(defines_marker(&t, &args), [true; 2]);
}
