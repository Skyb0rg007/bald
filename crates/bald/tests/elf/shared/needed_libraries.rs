//! GNU ld loads the libraries a linked shared library names in DT_NEEDED
//! (ldelf.c's `ldelf_handle_dt_needed`): an executable exports what they
//! reference, and `--no-allow-shlib-undefined` and `--exclude-libs` see
//! them. They come from -rpath-link, -rpath, LD_RUN_PATH, LD_LIBRARY_PATH,
//! the needing library's DT_RUNPATH, ld.so.conf and the default
//! directories, never -L. ld.lld loads none. Each case is checked against
//! the reference linker when it is installed.

use super::*;
use bald_test_support_lld::fuse_ld_lld;

/// How a test links: through gcc, with bald or a reference linker under
/// the name it runs as.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Linker {
    Bald,
    Bfd,
    BaldLld,
    Lld,
}

/// Environment variables a link runs with.
type Env = Vec<(&'static str, String)>;

fn installed(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

/// The linkers to compare: bald, and GNU ld when it is installed.
fn gnu_linkers() -> Vec<Linker> {
    let mut linkers = vec![Linker::Bald];
    if installed("ld.bfd") {
        linkers.push(Linker::Bfd);
    }
    linkers
}

/// A directory holding bald as `ld.lld`, for `gcc -fuse-ld=lld -B`.
fn bald_as_ld_lld(t: &TestDir) -> PathBuf {
    let dir = t.path("lld-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    dir
}

/// `gcc args` in the test directory with `linker`, LD_LIBRARY_PATH and
/// LD_RUN_PATH cleared and then set from `env`.
fn link(t: &TestDir, linker: Linker, args: &[&str], env: &[(&str, String)]) -> Output {
    let mut command = Command::new("gcc");
    match linker {
        Linker::Bald => {
            command.arg(format!("-B{}", bald_as_ld(t).display()));
        }
        Linker::Bfd => {
            command.arg("-fuse-ld=bfd");
        }
        Linker::BaldLld => {
            command.arg(format!("-B{}", bald_as_ld_lld(t).display()));
            command.arg("-fuse-ld=lld");
        }
        Linker::Lld => {
            command.args(fuse_ld_lld());
        }
    }
    command
        .current_dir(t.dir.path())
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_RUN_PATH")
        .envs(env.iter().map(|(name, value)| (name, value)))
        .args(args)
        .output()
        .unwrap()
}

/// Build `dir/lib<name>.so` from C `source`, with gcc and GNU ld.
fn library(t: &TestDir, dir: &str, name: &str, source: &str, extra: &[&str]) -> PathBuf {
    std::fs::create_dir_all(t.path(dir)).unwrap();
    let src = t.path(&format!("{dir}/{name}.c"));
    std::fs::write(&src, source).unwrap();
    let out = t.path(&format!("{dir}/lib{name}.so"));
    checked(
        Command::new("gcc").current_dir(t.dir.path()).args(["-shared", "-fPIC", "-o"]).arg(&out).arg(&src).args(extra),
    );
    out
}

/// The names `image` defines in its .dynsym.
fn exported(image: &Path) -> Vec<String> {
    let mut names: Vec<String> = readelf_stdout(&["--dyn-syms", "-W"], image)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[6] != "UND" && fields[6] != "Ndx")
                .then(|| fields[7].split('@').next().unwrap().to_string())
        })
        .collect();
    names.sort();
    names
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A diagnostic without the reporting linker's name and bald's category.
fn diagnostic_lines(out: &Output, marker: &str) -> Vec<String> {
    stderr(out).lines().filter_map(|line| line.find(marker).map(|at| line[at..].to_string())).collect()
}

const LIBL: &str = "extern int cb(void);\nint lfun(void) { return cb(); }\n";
const LIBA: &str = "extern int lfun(void);\nint afun(void) { return lfun(); }\n";
const MAIN: &str = "extern int afun(void);\nint cb(void) { return 42; }\n\
                    int main(void) { return afun(); }\n";

/// libl.so calls back into the program, liba.so needs libl.so, and the
/// program links only liba.so: `dep` holds both libraries.
fn callback_chain(t: &TestDir) {
    library(t, "dep", "l", LIBL, &[]);
    library(t, "dep", "a", LIBA, &["-Ldep", "-ll"]);
    std::fs::write(t.path("main.c"), MAIN).unwrap();
}

fn skip() -> bool {
    if !elf_x86_64_host() || !installed("gcc") {
        eprintln!("skipping: needs an x86-64 Linux host with gcc");
        return true;
    }
    false
}

/// GNU ld finds libl.so through -rpath-link and exports the program's cb,
/// which libl.so binds to at run time; ld.lld loads nothing for DT_NEEDED,
/// so the program it links fails to start.
#[test]
fn a_needed_librarys_reference_is_exported_and_binds_at_run_time() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    callback_chain(&t);
    let args = ["main.c", "-o", "out", "-Ldep", "-la", "-Wl,-rpath-link,dep"];
    for linker in gnu_linkers() {
        let out = link(&t, linker, &args, &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        assert!(exported(&t.path("out")).contains(&"cb".to_string()), "{linker:?}");
        let ran = run_with_library_path(&t.path("out"), t.path("dep"));
        assert_eq!(ran.status.code(), Some(42), "{linker:?}: {}", stderr(&ran));
        let needed = readelf_stdout(&["-d", "-W"], &t.path("out"));
        assert!(!needed.contains("[libl.so]"), "{linker:?} added libl.so: {needed}");
    }
    for linker in [Linker::BaldLld, Linker::Lld] {
        let out = link(&t, linker, &args, &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        assert!(!exported(&t.path("out")).contains(&"cb".to_string()), "{linker:?}");
        let ran = run_with_library_path(&t.path("out"), t.path("dep"));
        assert_ne!(ran.status.code(), Some(42), "{linker:?}");
        assert!(stderr(&ran).contains("undefined symbol: cb"), "{}", stderr(&ran));
    }
}

/// `--copy-dt-needed-entries` (`--add-needed`): the libraries a shared
/// library read after it needs join the link, found as GNU ld finds them,
/// and bind the program's references; one that binds nothing is not
/// needed. Positional: a library read before it, or after
/// `--no-copy-dt-needed-entries`, brings nothing in.
#[test]
fn copy_dt_needed_entries_binds_to_needed_libraries() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    callback_chain(&t);
    std::fs::write(
        t.path("direct.c"),
        "extern int afun(void), lfun(void);\nint cb(void) { return 21; }\n\
         int main(void) { return afun() + lfun(); }\n",
    )
    .unwrap();
    let rpath_link = "-Wl,-rpath-link,dep";
    for linker in gnu_linkers() {
        for flag in ["--copy-dt-needed-entries", "--add-needed"] {
            let flag = format!("-Wl,{flag}");
            let args = ["direct.c", "-o", "out", "-Ldep", &flag, "-la", rpath_link];
            let out = link(&t, linker, &args, &[]);
            assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
            let needed = readelf_stdout(&["-d", "-W"], &t.path("out"));
            assert!(needed.contains("[libl.so]"), "{linker:?}: {needed}");
            let ran = run_with_library_path(&t.path("out"), t.path("dep"));
            assert_eq!(ran.status.code(), Some(42), "{linker:?}: {}", stderr(&ran));
        }
        let unused = ["main.c", "-o", "out", "-Ldep", "-Wl,--add-needed", "-la", rpath_link];
        let out = link(&t, linker, &unused, &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        let needed = readelf_stdout(&["-d", "-W"], &t.path("out"));
        assert!(!needed.contains("[libl.so]"), "{linker:?}: {needed}");
        for order in [
            &["-la", "-Wl,--copy-dt-needed-entries"][..],
            &["-Wl,--copy-dt-needed-entries,--no-copy-dt-needed-entries", "-la"][..],
        ] {
            let mut args = vec!["direct.c", "-o", "out", "-Ldep", rpath_link];
            args.extend(order);
            let out = link(&t, linker, &args, &[]);
            assert!(!out.status.success(), "{linker:?} {order:?}");
            assert!(stderr(&out).contains("lfun"), "{linker:?}: {}", stderr(&out));
        }
    }
}

/// GNU's original IR definition can satisfy a late library check after codegen
/// omits its body. Explicit shared inputs preserve exportable callbacks before
/// codegen; preservation and final dynamic export are separate decisions.
#[test]
fn lto_callbacks_follow_explicit_shared_inputs_and_the_gnu_plugin_policy() {
    if skip() || !installed("ld.bfd") {
        eprintln!("skipping: GNU ld reference unavailable");
        return;
    }
    fn callback_symbols(image: &Path, dynamic: bool) -> Vec<Vec<String>> {
        let mut result: Vec<Vec<String>> =
            readelf_stdout(&[if dynamic { "--dyn-syms" } else { "--syms" }, "-W"], image)
                .lines()
                .filter_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    (fields.len() >= 8 && fields[7] == "cb" && fields[6] != "UND")
                        .then(|| fields[2..6].iter().map(|field| field.to_string()).collect())
                })
                .collect();
        result.sort();
        result.dedup();
        for symbol in &result {
            assert!(symbol[0].parse::<u64>().unwrap() > 0, "{symbol:?}");
            assert_eq!(symbol[1], "FUNC", "{symbol:?}");
        }
        result
    }
    // (name, explicit child, weak shared reference, retained parent,
    //  allow-shlib-undefined, callback attribute, unresolved callback body)
    for (name, explicit, weak, parent, allow, attribute, missing) in [
        ("indirect", false, false, true, false, "", false),
        ("used", false, false, true, false, "used", false),
        ("visible", false, false, true, false, "externally_visible", false),
        ("explicit", true, false, true, false, "", false),
        ("indirect_weak", false, true, true, false, "", false),
        ("explicit_weak", true, true, true, false, "", false),
        ("dropped_parent", true, false, false, false, "", false),
        ("allow", true, false, true, true, "", false),
        ("allow_weak", true, true, true, true, "", false),
        ("used_allow", false, false, true, true, "used", false),
        ("indirect_dead_body", false, false, true, false, "", true),
        ("dropped_indirect_dead_body", false, false, false, false, "", true),
        ("explicit_dead_body", true, false, true, false, "", true),
        ("dropped_explicit_dead_body", true, false, false, true, "", true),
        ("used_dead_body", false, false, true, false, "used", true),
        ("hidden", true, false, true, false, "visibility(\"hidden\")", false),
        ("protected", true, false, true, false, "visibility(\"protected\")", false),
    ] {
        let t = TestDir::new();
        let libl = if weak {
            "extern int cb(void) __attribute__((weak)); int lfun(void){return cb ? cb() : 43;}"
        } else {
            LIBL
        };
        library(&t, "dep", "l", libl, &[]);
        library(&t, "dep", "a", LIBA, &["-Ldep", "-ll"]);
        let attribute = if attribute.is_empty() { String::new() } else { format!("__attribute__(({attribute}))") };
        let body = if missing { "missing_callback_helper()" } else { "42" };
        std::fs::write(
            t.path("main.c"),
            format!(
                "int afun(void), missing_callback_helper(void); {attribute} int cb(void){{return {body};}}\n\
             int main(void){{return {};}}\n",
                if parent { "afun()" } else { "0" }
            ),
        )
        .unwrap();
        let mut args = vec!["-flto", "-O2", "main.c", "-o", "out", "-Wl,--as-needed", "-Ldep", "-la"];
        if explicit {
            args.push("-ll");
        }
        if allow {
            args.push("-Wl,--allow-shlib-undefined");
        }
        args.push("-Wl,-rpath-link,dep");
        let mut observations = Vec::new();
        for linker in [Linker::Bfd, Linker::Bald] {
            let out = link(&t, linker, &args, &[]);
            if !out.status.success() {
                assert!(
                    missing && stderr(&out).contains("missing_callback_helper"),
                    "{name} {linker:?}: {}",
                    stderr(&out)
                );
                observations.push(None);
                continue;
            }
            let image = t.path("out");
            let body = callback_symbols(&image, false);
            let dynamic = callback_symbols(&image, true);
            let ran = run_with_library_path(&image, t.path("dep"));
            if !missing {
                if !parent {
                    assert_eq!(ran.status.code(), Some(0), "{name} {linker:?}: {}", stderr(&ran));
                    assert!(dynamic.is_empty(), "{name} {linker:?}: {dynamic:?}");
                } else if allow || name == "hidden" {
                    assert_eq!(
                        ran.status.code(),
                        Some(if weak { 43 } else { 127 }),
                        "{name} {linker:?}: {}",
                        stderr(&ran)
                    );
                    assert!(dynamic.is_empty(), "{name} {linker:?}: {dynamic:?}");
                } else if explicit || !attribute.is_empty() {
                    assert_eq!(ran.status.code(), Some(42), "{name} {linker:?}: {}", stderr(&ran));
                    assert_eq!(dynamic.len(), 1, "{name} {linker:?}: {dynamic:?}");
                    assert_eq!(dynamic[0][2], "GLOBAL", "{name} {linker:?}: {dynamic:?}");
                    assert!(!body.is_empty(), "{name} {linker:?}");
                } else if dynamic.is_empty() {
                    // GCC14/GNU2.44 omit an unannotated indirect callback.
                    // A newer plugin may preserve it; compare its actual policy.
                    assert!(body.is_empty(), "{name} {linker:?}: {body:?}");
                    assert_eq!(
                        ran.status.code(),
                        Some(if weak { 43 } else { 127 }),
                        "{name} {linker:?}: {}",
                        stderr(&ran)
                    );
                } else {
                    assert!(!body.is_empty(), "{name} {linker:?}");
                    assert_eq!(ran.status.code(), Some(42), "{name} {linker:?}: {}", stderr(&ran));
                }
            }
            observations.push(Some((
                ran.status.code(),
                String::from_utf8_lossy(&ran.stdout).into_owned(),
                body,
                dynamic,
            )));
        }
        assert_eq!(observations[0], observations[1], "{name}: GNU then Bald");
    }
}

/// Explicit callback exports survive LTO in Bald's LLD personality and GNU ld
/// when the only consumer is a transitive library. Implicit GNU policy is above.
#[test]
fn an_explicit_callback_export_survives_lto_for_a_transitive_library() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    callback_chain(&t);
    let args = [
        "-flto",
        "-O2",
        "main.c",
        "-o",
        "out",
        "-Ldep",
        "-la",
        "-Wl,-rpath-link,dep",
        "-Wl,--export-dynamic-symbol=cb",
    ];
    for linker in [Linker::BaldLld, Linker::Bfd] {
        if linker == Linker::Bfd && !installed("ld.bfd") {
            continue;
        }
        let out = link(&t, linker, &args, &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        assert!(exported(&t.path("out")).contains(&"cb".to_string()), "{linker:?}");
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
        let callback = symbols.lines().find(|line| line.split_whitespace().nth(7) == Some("cb")).unwrap();
        let fields: Vec<_> = callback.split_whitespace().collect();
        assert_eq!((&fields[3], &fields[4]), (&"FUNC", &"GLOBAL"), "{callback}");
        assert!(fields[2].parse::<u64>().unwrap() > 0, "{callback}");
        let ran = run_with_library_path(&t.path("out"), t.path("dep"));
        assert_eq!(ran.status.code(), Some(42), "{linker:?}: {}", stderr(&ran));
    }
}

/// -rpath-link before -rpath before LD_LIBRARY_PATH before the needing
/// library's DT_RUNPATH (`$ORIGIN` expanded); LD_RUN_PATH only without
/// either option; -L never. Each libl.so variant calls back a different
/// name, so the export shows which one GNU ld loaded.
#[test]
fn the_dt_needed_search_order_is_gnu_lds() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    for variant in ["a", "b", "c", "d"] {
        let source = format!("extern int cb_{variant}(void);\nint lfun(void) {{ return cb_{variant}(); }}\n");
        library(&t, &format!("var_{variant}"), "l", &source, &[]);
    }
    library(&t, "plain", "a", LIBA, &["-Lvar_a", "-ll"]);
    // DT_RUNPATH (Ubuntu's GNU ld writes new dtags) relative to liba.so.
    let runpath = ["-Lvar_a", "-ll", "-Wl,-rpath,$ORIGIN/../../var_c"];
    library(&t, "rp/sub", "a", LIBA, &runpath);
    std::fs::write(
        t.path("main.c"),
        "extern int afun(void);\n\
         int cb_a(void) { return 1; } int cb_b(void) { return 2; }\n\
         int cb_c(void) { return 3; } int cb_d(void) { return 4; }\n\
         int main(void) { return afun(); }\n",
    )
    .unwrap();
    let dir = |name: &str| t.path(name).display().to_string();
    let rpath_b = format!("-Wl,-rpath,{}", dir("var_b"));
    let empty = t.path("empty");
    std::fs::create_dir_all(&empty).unwrap();
    // (link flags, environment, the callback exported; None: libl.so is
    // not found, and liba.so's reference to lfun is an error)
    let cases: Vec<(Vec<&str>, Env, Option<&str>)> = vec![
        (vec!["-Lplain", "-Wl,-rpath-link,var_a", &rpath_b], vec![], Some("cb_a")),
        (vec!["-Lplain", &rpath_b], vec![], Some("cb_b")),
        (vec!["-Lrp/sub", &rpath_b], vec![], Some("cb_b")),
        (vec!["-Lrp/sub"], vec![], Some("cb_c")),
        (vec!["-Lrp/sub"], vec![("LD_LIBRARY_PATH", dir("var_d"))], Some("cb_d")),
        (vec!["-Lplain"], vec![("LD_RUN_PATH", dir("var_d"))], Some("cb_d")),
        (vec!["-Lplain", "-Wl,-rpath-link,empty"], vec![("LD_RUN_PATH", dir("var_d"))], None),
        (vec!["-Lplain", "-Lvar_a"], vec![], None),
    ];
    for (flags, env, want) in &cases {
        for linker in gnu_linkers() {
            let mut args = vec!["main.c", "-o", "out"];
            args.extend(flags.iter().copied());
            args.push("-la");
            let out = link(&t, linker, &args, env);
            let got = out.status.success().then(|| {
                exported(&t.path("out"))
                    .into_iter()
                    .filter(|name| name.starts_with("cb_"))
                    .collect::<Vec<_>>()
                    .join(" ")
            });
            assert_eq!(got.as_deref(), *want, "{linker:?} {flags:?} {env:?}: {}", stderr(&out));
        }
    }
}

/// A definition `--exclude-libs` hides from the executable cannot answer a
/// needed library's reference: GNU ld refuses the link. Under
/// --allow-shlib-undefined it loads nothing for DT_NEEDED, and links.
#[test]
fn a_needed_librarys_reference_to_an_excluded_definition_is_refused() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    callback_chain(&t);
    std::fs::write(t.path("cb.c"), "int cb(void) { return 42; }\n").unwrap();
    checked(Command::new("gcc").current_dir(t.dir.path()).args(["-c", "-fPIC", "cb.c"]));
    checked(Command::new("ar").current_dir(t.dir.path()).args(["rcs", "libcb.a", "cb.o"]));
    std::fs::write(
        t.path("main3.c"),
        "extern int afun(void), cb(void);\nint main(void) { return afun() + cb() - 42; }\n",
    )
    .unwrap();
    let base = ["main3.c", "-o", "out", "-Ldep", "-la", "-L.", "-lcb", "-Wl,-rpath-link,dep", "-Wl,--exclude-libs,ALL"];
    for linker in gnu_linkers() {
        let out = link(&t, linker, &base, &[]);
        assert!(!out.status.success(), "{linker:?} linked");
        assert!(stderr(&out).contains("cb"), "{linker:?}: {}", stderr(&out));
        let mut allow = base.to_vec();
        allow.push("-Wl,--allow-shlib-undefined");
        let out = link(&t, linker, &allow, &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        // Without the hiding, the program exports cb and runs.
        let out = link(&t, linker, &base[..8], &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        let ran = run_with_library_path(&t.path("out"), t.path("dep"));
        assert_eq!(ran.status.code(), Some(42), "{linker:?}");
    }
}

/// `--no-allow-shlib-undefined` checks a library loaded for DT_NEEDED as
/// well as those on the line: libl.so's reference to a name nobody defines
/// is an error, which --allow-shlib-undefined waives.
#[test]
fn a_needed_librarys_undefined_reference_is_reported() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    library(&t, "dep", "l", "extern int nowhere(void);\nint lfun(void) { return nowhere(); }\n", &[]);
    library(&t, "dep", "a", LIBA, &["-Ldep", "-ll"]);
    std::fs::write(t.path("main.c"), MAIN).unwrap();
    let args = ["main.c", "-o", "out", "-Ldep", "-la", "-Wl,-rpath-link,dep"];
    for linker in gnu_linkers() {
        let out = link(&t, linker, &args, &[]);
        assert!(!out.status.success(), "{linker:?} linked");
        assert_eq!(
            diagnostic_lines(&out, "dep/libl.so: undefined reference"),
            ["dep/libl.so: undefined reference to `nowhere'"],
            "{linker:?}: {}",
            stderr(&out)
        );
        let mut allow = args.to_vec();
        allow.push("-Wl,--allow-shlib-undefined");
        let out = link(&t, linker, &allow, &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
    }
}

/// GNU ld warns of a DT_NEEDED entry it cannot find, and then reports the
/// references only that library could have answered; a library -L finds
/// is not found. An --as-needed library the link drops needs nothing, and
/// ld.lld looks for nothing.
#[test]
fn a_needed_library_nowhere_to_be_found_is_warned_of() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    callback_chain(&t);
    let args = ["main.c", "-o", "out", "-Ldep", "-la"];
    for linker in gnu_linkers() {
        let out = link(&t, linker, &args, &[]);
        assert!(!out.status.success(), "{linker:?} linked");
        assert_eq!(
            diagnostic_lines(&out, "libl.so, needed by"),
            ["libl.so, needed by dep/liba.so, not found (try using -rpath or -rpath-link)"],
            "{linker:?}: {}",
            stderr(&out)
        );
        assert_eq!(
            diagnostic_lines(&out, "dep/liba.so: undefined reference"),
            ["dep/liba.so: undefined reference to `lfun'"],
            "{linker:?}"
        );
        // gcc passes --as-needed: nothing uses liba.so, so the link drops it.
        std::fs::write(t.path("lone.c"), "int main(void) { return 0; }\n").unwrap();
        let out = link(&t, linker, &["lone.c", "-o", "out", "-Ldep", "-la"], &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        assert!(!stderr(&out).contains("needed by"), "{linker:?}: {}", stderr(&out));
    }
    for linker in [Linker::BaldLld, Linker::Lld] {
        let out = link(&t, linker, &args, &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        assert!(!stderr(&out).contains("needed by"), "{linker:?}");
    }
}

/// GNU ld keeps an --as-needed library that defines what a kept library
/// strongly references unless a kept library names it in DT_NEEDED; the
/// referrer's own dependencies do not matter. liba.so calls b and needs a
/// libbx.so nowhere to be found, or a libb.so its `$ORIGIN` runpath finds
/// but the line does not hold: the line's libb.so.1 is kept either way
/// (and its reference to z extracts z.o from libz.a). LLD 23 keeps an
/// --as-needed library only for the link's own references, so it drops
/// libb.so.1 whatever liba.so needs, and so does bald run as ld.lld.
#[test]
fn a_referrer_with_unseen_dependencies_keeps_an_as_needed_library() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    let libb = "extern int z(void);\nint b(void) { return z() + 1; }\n";
    library(&t, "sub", "b", libb, &["-Wl,-soname,libb.so.1"]);
    library(&t, "stub", "bx", "int b(void) { return 0; }\n", &[]);
    library(&t, "alt", "b", "int b(void) { return 0; }\n", &[]);
    let liba = "extern int b(void);\nint afun(void) { return b(); }\n";
    library(&t, "dep", "a", liba, &["-Wl,--no-as-needed", "-Lstub", "-lbx"]);
    library(&t, "alt-dep", "a", liba, &["-Wl,--no-as-needed", "-Lalt", "-lb", "-Wl,-rpath,$ORIGIN/../alt"]);
    std::fs::create_dir_all(t.path("z")).unwrap();
    std::fs::write(t.path("z/z.c"), "int z(void) { return 41; }\n").unwrap();
    checked(Command::new("gcc").current_dir(t.dir.path()).args(["-c", "-fPIC", "z/z.c", "-o", "z/z.o"]));
    checked(Command::new("ar").current_dir(t.dir.path()).args(["rcs", "z/libz.a", "z/z.o"]));
    std::fs::write(t.path("main.c"), "extern int afun(void);\nint main(void) { return afun(); }\n").unwrap();
    library(&t, "plain-dep", "a", liba, &[]);
    // (where liba.so is, the warning GNU ld gives)
    let cases = [("dep", Some("libbx.so, needed by dep/liba.so, not found")), ("alt-dep", None), ("plain-dep", None)];
    for (dir, warning) in cases {
        let ldir = format!("-L{dir}");
        let args = ["main.c", "-o", "out", &ldir, "-la", "-Lsub", "-lb", "z/libz.a"];
        for linker in gnu_linkers() {
            let out = link(&t, linker, &args, &[]);
            assert!(out.status.success(), "{linker:?} {dir}: {}", stderr(&out));
            assert_eq!(stderr(&out).contains("needed by"), warning.is_some(), "{linker:?} {dir}: {}", stderr(&out));
            if let Some(warning) = warning {
                assert!(stderr(&out).contains(warning), "{linker:?}");
            }
            let dynamic = readelf_stdout(&["-d", "-W"], &t.path("out"));
            assert!(dynamic.contains("[liba.so]") && dynamic.contains("[libb.so.1]"), "{linker:?} {dir}: {dynamic}");
        }
        for linker in [Linker::BaldLld, Linker::Lld] {
            let out = link(&t, linker, &args, &[]);
            assert!(out.status.success(), "{linker:?} {dir}: {}", stderr(&out));
            let dynamic = readelf_stdout(&["-d", "-W"], &t.path("out"));
            assert!(dynamic.contains("[liba.so]") && !dynamic.contains("[libb.so.1]"), "{linker:?} {dir}: {dynamic}");
        }
    }
}

/// GNU ld warns of a DT_NEEDED entry it cannot find once it has loaded its
/// inputs, before an error it reports later (a hidden cb that libn.so
/// references), and on every link: a null or patch relink from bald's
/// cache repeats the warning too.
#[test]
fn a_missing_needed_library_is_warned_of_first_and_on_every_link() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    // OverlayFS cannot prove that its backing inode is unmapped. Probe a
    // separate inode so checking the policy never holds the actual output open.
    let patch_refusal = {
        let file =
            std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(t.path("reuse-probe")).unwrap();
        let staging = bald_output_stage::staging::Staging::default();
        staging.reuse_in_place_only_when_unused();
        staging.check_overwrite(&file).err()
    };
    library(&t, "stub", "gone", "int g(void) { return 0; }\n", &[]);
    let libn = "extern int cb(void);\nint nfun(void) { return cb(); }\n";
    library(&t, "dep", "n", libn, &["-Wl,--no-as-needed", "-Lstub", "-lgone"]);
    let main = |visibility: &str, value: u32| {
        format!(
            "extern int nfun(void);\n__attribute__((visibility(\"{visibility}\"))) \
             int cb(void) {{ return {value}; }}\nint main(void) {{ return nfun(); }}\n"
        )
    };
    std::fs::write(t.path("hidden.c"), main("hidden", 1)).unwrap();
    let warning = "libgone.so, needed by dep/libn.so, not found (try using -rpath or -rpath-link)";
    for linker in gnu_linkers() {
        let out = link(&t, linker, &["hidden.c", "-o", "out", "-Ldep", "-ln"], &[]);
        assert!(!out.status.success(), "{linker:?} linked");
        let text = stderr(&out);
        let (warned, refused) = (text.find(warning), text.find("hidden symbol `cb'"));
        assert!(warned.zip(refused).is_some_and(|(warned, refused)| warned < refused), "{linker:?}: {text}");
        // Linked, linked again unchanged, and with main.o rebuilt.
        for (value, relink) in [(1, "full"), (1, "null"), (2, "patch")] {
            std::fs::write(t.path("main.c"), main("default", value)).unwrap();
            checked(Command::new("gcc").current_dir(t.dir.path()).args(["-c", "main.c", "-o", "main.o"]));
            let mut args = vec!["main.o", "-o", "out", "-Ldep", "-ln"];
            if linker == Linker::Bald {
                args.extend(["-Wl,--stats", "-Wl,--no-fork"]);
            }
            let out = link(&t, linker, &args, &[]);
            if linker == Linker::Bald {
                let text = stderr(&out);
                let verdict = ["null", "patch"].into_iter().find(|verdict| text.contains(&format!("{verdict}-link:")));
                let expected = if relink == "patch" && patch_refusal.is_some() { "full" } else { relink };
                assert_eq!(verdict.unwrap_or("full"), expected, "{value}: {text}");
                if relink == "patch"
                    && let Some(reason) = &patch_refusal
                {
                    assert!(text.contains(&reason.to_string()), "missing patch refusal: {text}");
                }
            }
            assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
            assert_eq!(diagnostic_lines(&out, "libgone.so"), [warning], "{linker:?} {value}: {}", stderr(&out));
        }
    }
}

/// A hidden definition --gc-sections collects is no binding for a kept
/// library's reference: GNU ld links (the reference stays the library's
/// own, here to a dependency it cannot find), and refuses only when the
/// definition stays.
#[test]
fn a_collected_hidden_definition_is_not_referenced_by_a_library() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    library(&t, "stub", "gone", "int cb = 1;\n", &[]);
    library(
        &t,
        "dep",
        "n",
        "extern int cb;\nint nfun(void) { return cb; }\n",
        &["-Wl,--no-as-needed", "-Lstub", "-lgone"],
    );
    std::fs::write(
        t.path("main.c"),
        "extern int nfun(void);\n__attribute__((visibility(\"hidden\"))) int cb = 7;\n\
         int main(void) { return nfun(); }\n",
    )
    .unwrap();
    checked(Command::new("gcc").current_dir(t.dir.path()).args([
        "-c",
        "-fPIC",
        "-fdata-sections",
        "main.c",
        "-o",
        "main.o",
    ]));
    for linker in gnu_linkers() {
        let base = ["main.o", "-o", "out", "-Wl,--as-needed", "-Ldep", "-ln"];
        let out = link(&t, linker, &[&base[..], &["-Wl,--gc-sections"]].concat(), &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        let out = link(&t, linker, &base, &[]);
        assert!(!out.status.success() && stderr(&out).contains("hidden symbol `cb'"), "{linker:?}: {}", stderr(&out));
    }
}

/// A GNU-style link that fails with options only ld.lld takes on its
/// command line (`-mllvm`, as clang passes ld.lld) says, once, how to run
/// bald as ld.lld; a plain failing link and a successful one say nothing
/// more. The failure is Chrome's on a sysroot without libgbm.so's
/// libwayland-server: its hidden `wl_buffer_interface`.
#[test]
fn a_failed_link_with_ld_lld_options_suggests_ld_lld() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    library(&t, "stub", "gone", "int cb = 1;\n", &[]);
    library(
        &t,
        "dep",
        "n",
        "extern int cb;\nint nfun(void) { return cb; }\n",
        &["-Wl,--no-as-needed", "-Lstub", "-lgone"],
    );
    std::fs::write(
        t.path("main.c"),
        "extern int nfun(void);\n__attribute__((visibility(\"hidden\"))) int cb = 7;\n\
         int main(void) { return nfun() + cb; }\n",
    )
    .unwrap();
    std::fs::write(t.path("ok.c"), "extern int nfun(void);\nint main(void) { return nfun(); }\n").unwrap();
    for source in ["main", "ok"] {
        checked(Command::new("gcc").current_dir(t.dir.path()).args([
            "-c",
            "-fPIC",
            &format!("{source}.c"),
            "-o",
            &format!("{source}.o"),
        ]));
    }
    let note = "looks written for ld.lld";
    let lld_options = ["-Wl,-mllvm,-x86-asm-syntax=att", "-Wl,--lto-O2"];
    let base = ["-o", "out", "-Wl,--as-needed", "-Ldep", "-ln", "-Lstub"];
    let failed = link(&t, Linker::Bald, &[&["main.o"][..], &base, &lld_options].concat(), &[]);
    assert!(!failed.status.success());
    assert_eq!(stderr(&failed).matches(note).count(), 1, "{}", stderr(&failed));
    let plain = link(&t, Linker::Bald, &[&["main.o"][..], &base].concat(), &[]);
    assert!(!plain.status.success());
    assert!(!stderr(&plain).contains(note), "{}", stderr(&plain));
    let linked = link(&t, Linker::Bald, &[&["ok.o", "-Wl,-rpath-link,stub"][..], &base, &lld_options].concat(), &[]);
    assert!(linked.status.success(), "{}", stderr(&linked));
    assert!(!stderr(&linked).contains("note"), "{}", stderr(&linked));
}

/// `-w` silences the missing-library warning on every link: a null relink
/// from bald's cache does not repeat what the full link left unsaid.
#[test]
fn no_warnings_keeps_a_relink_from_repeating_the_missing_library_warning() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    library(&t, "stub", "gone", "int g(void) { return 0; }\n", &[]);
    library(&t, "dep", "n", "int nfun(void) { return 0; }\n", &["-Wl,--no-as-needed", "-Lstub", "-lgone"]);
    std::fs::write(t.path("main.c"), "extern int nfun(void);\nint main(void) { return nfun(); }\n").unwrap();
    checked(Command::new("gcc").current_dir(t.dir.path()).args(["-c", "main.c", "-o", "main.o"]));
    for linker in gnu_linkers() {
        for relink in ["full", "null"] {
            let mut args = vec!["main.o", "-o", "out", "-Ldep", "-ln", "-Wl,-w"];
            if linker == Linker::Bald {
                args.extend(["-Wl,--stats", "-Wl,--no-fork"]);
            }
            let out = link(&t, linker, &args, &[]);
            assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
            if linker == Linker::Bald {
                let text = stderr(&out);
                let verdict = text.contains("null-link:").then_some("null");
                assert_eq!(verdict.unwrap_or("full"), relink, "{text}");
            }
            assert!(diagnostic_lines(&out, "libgone.so").is_empty(), "{linker:?} {relink}: {}", stderr(&out));
        }
    }
}

/// The `.dynsym` names of `image` that `keep` accepts.
fn dynamic_names(image: &Path, keep: impl Fn(&str) -> bool) -> Vec<String> {
    let mut names: Vec<String> = readelf_stdout(&["--dyn-syms", "-W"], image)
        .lines()
        .filter_map(|line| line.split_whitespace().nth(7))
        .map(|name| name.split('@').next().unwrap().to_string())
        .filter(|name| keep(name))
        .collect();
    names.sort();
    names
}

/// An executable's general-dynamic TLS access relaxes to local-exec, which
/// drops its `__tls_get_addr` call; the live section still referenced the
/// name, so LLD 23 and GNU ld keep it in `.dynsym` under --gc-sections too,
/// and so does bald.
#[test]
fn a_relaxed_tls_call_keeps_its_import_under_gc_sections() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("tls.c"),
        "__thread int tv;\nint get(void) { return tv; }\nint main(void) { return get(); }\n",
    )
    .unwrap();
    let mut targets = vec![("-m64", "__tls_get_addr")];
    let m32 = Command::new("gcc")
        .current_dir(t.dir.path())
        // The check below links an executable, so object-only support is
        // insufficient on hosts missing the 32-bit startup files or libc.
        .args(["-m32", "-fPIC", "tls.c", "-pie", "-o", "tls32-probe"])
        .output()
        .is_ok_and(|out| out.status.success());
    if m32 {
        targets.push(("-m32", "___tls_get_addr"));
    } else {
        eprintln!("skipping 32-bit TLS import check: no 32-bit link toolchain/runtime");
    }
    for (bits, name) in targets {
        for linker in [Linker::Bald, Linker::Bfd, Linker::BaldLld, Linker::Lld] {
            if linker == Linker::Bfd && !installed("ld.bfd") {
                continue;
            }
            let args = [bits, "-fPIC", "-O2", "tls.c", "-pie", "-Wl,--gc-sections", "-o", "out"];
            let out = link(&t, linker, &args, &[]);
            assert!(out.status.success(), "{linker:?} {bits}: {}", stderr(&out));
            assert_eq!(dynamic_names(&t.path("out"), |symbol| symbol == name), [name], "{linker:?} {bits}");
        }
    }
}

/// The linker defines `_end`, `__bss_start` and their kin at the image's
/// bounds wherever anything names them, a shared library that defines them
/// too (older binutils exported them) included, and exports its own: an
/// executable then exports what such a library defines (through a version
/// script's `global:` too), and a shared library what it references, as
/// GNU ld and LLD 23 both do.
#[test]
fn standard_bounds_a_library_names_are_defined_and_exported() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    std::fs::create_dir_all(t.path("dep")).unwrap();
    std::fs::write(
        t.path("old.s"),
        ".data\n.globl _edata, _end, __bss_start, end, edata, etext\n\
         _edata: _end: __bss_start: end: edata: etext: .long 0\n\
         .text\n.globl libfn\nlibfn: ret\n.section .note.GNU-stack,\"\",@progbits\n",
    )
    .unwrap();
    checked(Command::new("gcc").current_dir(t.dir.path()).args(["-shared", "old.s", "-o", "dep/libold.so"]));
    std::fs::write(t.path("main.c"), "extern void libfn(void);\nint main(void) { libfn(); return 0; }\n").unwrap();
    std::fs::write(
        t.path("refs.c"),
        "extern char _edata[], end[], etext[], __bss_start[];\n\
         void *f(int i) { return i == 0 ? _edata : i == 1 ? end : i == 2 ? etext : __bss_start; }\n",
    )
    .unwrap();
    std::fs::write(t.path("v.map"), "{ global: main; _edata; _end; __bss_start; local: *; };\n").unwrap();
    let bounds = |name: &str| ["_edata", "_end", "__bss_start", "end", "edata", "etext"].contains(&name);
    let cases: [&[&str]; 4] = [
        &["main.c", "-pie", "-Ldep", "-lold"],
        &["main.c", "-no-pie", "-Ldep", "-lold"],
        &["main.c", "-pie", "-Ldep", "-lold", "-Wl,--version-script=v.map"],
        &["-shared", "-fPIC", "refs.c"],
    ];
    for flags in cases {
        let mut args = flags.to_vec();
        args.extend(["-o", "out"]);
        let names = |linker: Linker| {
            let out = link(&t, linker, &args, &[]);
            assert!(out.status.success(), "{linker:?} {flags:?}: {}", stderr(&out));
            dynamic_names(&t.path("out"), bounds)
        };
        let lld = names(Linker::Lld);
        assert!(!lld.is_empty(), "{flags:?}");
        assert_eq!(names(Linker::BaldLld), lld, "{flags:?}");
        let bald = names(Linker::Bald);
        if installed("ld.bfd") {
            assert_eq!(bald, names(Linker::Bfd), "{flags:?}");
        }
        assert_eq!(bald, lld, "{flags:?}");
    }
}

/// A weak import nothing defines takes its `.dynsym` type from a kept
/// library's own reference in GNU ld (libur.so's STT_FUNC `nosuch`), and
/// from the link's objects in LLD 23 (STT_NOTYPE). So does bald, as each.
#[test]
fn an_unresolved_weak_imports_type_follows_the_linker() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    std::fs::create_dir_all(t.path("dep")).unwrap();
    std::fs::write(
        t.path("ur.s"),
        ".text\n.globl useit\n.type useit,@function\nuseit:\n movl $1, %eax\n ret\n\
         .weak nosuch\n.type nosuch,@function\n.data\n.quad nosuch\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    )
    .unwrap();
    checked(Command::new("gcc").current_dir(t.dir.path()).args(["-shared", "ur.s", "-o", "dep/libur.so"]));
    std::fs::write(
        t.path("main.c"),
        "extern int nosuch(void) __attribute__((weak));\nextern int useit(void);\n\
         int main(void) { return (nosuch ? nosuch() : 0) + useit() - 1; }\n",
    )
    .unwrap();
    let args = ["main.c", "-pie", "-Ldep", "-lur", "-o", "out"];
    let kind = |linker: Linker| {
        let out = link(&t, linker, &args, &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
        let line = symbols.lines().find(|line| line.ends_with(" nosuch"));
        line.and_then(|line| line.split_whitespace().nth(3).map(str::to_string))
    };
    assert_eq!(kind(Linker::Lld).as_deref(), Some("NOTYPE"));
    assert_eq!(kind(Linker::BaldLld).as_deref(), Some("NOTYPE"));
    assert_eq!(kind(Linker::Bald).as_deref(), Some("FUNC"));
    if installed("ld.bfd") {
        assert_eq!(kind(Linker::Bfd).as_deref(), Some("FUNC"));
    }
}

/// A cross link searches -rpath-link, -rpath and DT_RUNPATH but not the
/// host's LD_LIBRARY_PATH, as a cross GNU ld does; the program then binds
/// its callback under qemu.
#[test]
fn a_cross_link_loads_needed_libraries_like_a_cross_gnu_ld() {
    let mut ran = 0;
    for (triple, qemu) in [("aarch64-linux-gnu", "qemu-aarch64-static"), ("riscv64-linux-gnu", "qemu-riscv64-static")] {
        let gcc = format!("{triple}-gcc");
        let sysroot = format!("/usr/{triple}");
        if !installed(&gcc) || !installed(qemu) || !Path::new(&sysroot).is_dir() {
            eprintln!("skipping {triple}: needs {gcc}, {qemu} and {sysroot}");
            continue;
        }
        ran += 1;
        let t = TestDir::new();
        std::fs::create_dir_all(t.path("dep")).unwrap();
        let cross = |args: &[&str], bald: bool, env: &[(&str, String)]| {
            let mut command = Command::new(&gcc);
            if bald {
                command.arg(format!("-B{}", bald_as_ld(&t).display()));
            }
            command
                .current_dir(t.dir.path())
                .env_remove("LD_LIBRARY_PATH")
                .env_remove("LD_RUN_PATH")
                .envs(env.iter().map(|(name, value)| (name, value)))
                .args(args)
                .output()
                .unwrap()
        };
        for (name, source) in [("l", LIBL), ("a", LIBA), ("main", MAIN)] {
            std::fs::write(t.path(&format!("{name}.c")), source).unwrap();
        }
        checked(Command::new(&gcc).current_dir(t.dir.path()).args(["-shared", "-fPIC", "l.c", "-o", "dep/libl.so"]));
        checked(Command::new(&gcc).current_dir(t.dir.path()).args([
            "-shared",
            "-fPIC",
            "a.c",
            "-o",
            "dep/liba.so",
            "-Ldep",
            "-ll",
        ]));
        let dep = t.path("dep").display().to_string();
        let rpath = format!("-Wl,-rpath,{dep}");
        let cases: [(&[&str], Env, bool); 4] = [
            (&["-Wl,-rpath-link,dep"], vec![], true),
            // Absolute -rpath entries are prefixed by the linker's sysroot.
            // The compiler may have its own SDK root; this fixture is outside it.
            (&[rpath.as_str(), "-Wl,--sysroot=/"], vec![], true),
            (&["-Wl,-rpath,dep"], vec![], true),
            (&[], vec![("LD_LIBRARY_PATH", dep.clone())], false),
        ];
        for (flags, env, links) in &cases {
            let mut args = vec!["main.c", "-o", "out", "-Ldep", "-la"];
            args.extend(flags.iter().copied());
            for bald in [true, false] {
                let out = cross(&args, bald, env);
                assert_eq!(out.status.success(), *links, "{triple} bald={bald} {flags:?} {env:?}: {}", stderr(&out));
                if !links {
                    assert_eq!(
                        diagnostic_lines(&out, "libl.so, needed by"),
                        ["libl.so, needed by dep/liba.so, not found (try using -rpath or -rpath-link)"],
                        "{triple} bald={bald}"
                    );
                    continue;
                }
                assert!(exported(&t.path("out")).contains(&"cb".to_string()));
                let run = Command::new(qemu)
                    .current_dir(t.dir.path())
                    .args(["-L", &sysroot, "-E", &format!("LD_LIBRARY_PATH={dep}"), "./out"])
                    .output()
                    .unwrap();
                assert_eq!(run.status.code(), Some(42), "{triple} bald={bald}: {}", stderr(&run));
            }
        }
    }
    if ran == 0 {
        eprintln!("skipping: no cross toolchain with qemu");
    }
}

/// A shared library checks its libraries' references only when asked:
/// --no-allow-shlib-undefined (or an --unresolved-symbols mode reporting
/// them), given last, has GNU ld load what they need and report what
/// nobody defines; the library's own undefined references stay allowed.
#[test]
fn an_explicit_no_allow_shlib_undefined_checks_a_shared_output() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    callback_chain(&t);
    std::fs::write(
        t.path("x.c"),
        "extern int afun(void), elsewhere(void);\n\
         int g(void) { return afun() + elsewhere(); }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("y.c"),
        "extern int afun(void);\nint cb(void) { return 1; }\nint g(void) { return afun(); }\n",
    )
    .unwrap();
    let no_allow = "-Wl,--no-allow-shlib-undefined";
    let report_all = "-Wl,--unresolved-symbols=report-all";
    let cb = ["dep/libl.so: undefined reference to `cb'"];
    // (source, flags, the libraries' undefined references reported)
    let cases: [(&str, &[&str], &[&str]); 6] = [
        ("x.c", &["-Wl,-rpath-link,dep"], &[]),
        ("x.c", &[no_allow, "-Wl,-rpath-link,dep"], &cb),
        ("x.c", &["-Wl,-rpath-link,dep", no_allow], &cb),
        ("x.c", &[no_allow, "-Wl,--allow-shlib-undefined"], &[]),
        ("y.c", &[no_allow, "-Wl,-rpath-link,dep"], &[]),
        ("y.c", &[report_all, "-Wl,-rpath-link,dep"], &[]),
    ];
    for (source, flags, reported) in cases {
        for linker in gnu_linkers() {
            let mut args = vec!["-shared", "-fPIC", source, "-o", "libout.so", "-Ldep", "-la"];
            args.extend(flags);
            let out = link(&t, linker, &args, &[]);
            assert_eq!(out.status.success(), reported.is_empty(), "{linker:?} {source} {flags:?}: {}", stderr(&out));
            assert_eq!(
                diagnostic_lines(&out, "dep/libl.so: undefined reference"),
                reported,
                "{linker:?} {source} {flags:?}"
            );
        }
    }
    // Asked for, a library nowhere to be found is warned of too.
    for linker in gnu_linkers() {
        let args = ["-shared", "-fPIC", "y.c", "-o", "libout.so", "-Ldep", "-la", no_allow];
        let out = link(&t, linker, &args, &[]);
        assert!(!out.status.success(), "{linker:?}");
        assert_eq!(
            diagnostic_lines(&out, "libl.so, needed by"),
            ["libl.so, needed by dep/liba.so, not found (try using -rpath or -rpath-link)"],
            "{linker:?}: {}",
            stderr(&out)
        );
    }
}

/// A DT_NEEDED entry with a slash names the file itself: an absolute one
/// is opened as it is, a relative one under each search directory. The
/// library it finds (here without a SONAME) is the one the entry names,
/// so its definitions answer liba.so's reference and the program exports
/// the cb it calls.
#[test]
fn a_needed_entry_naming_a_path_is_kept() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    library(&t, "sub", "l", LIBL, &[]);
    let absolute = t.path("sub/libl.so").display().to_string();
    library(&t, "abs", "a", LIBA, &[absolute.as_str()]);
    library(&t, "rel", "a", LIBA, &["sub/libl.so"]);
    std::fs::write(t.path("main.c"), MAIN).unwrap();
    for linker in gnu_linkers() {
        let out = link(&t, linker, &["main.c", "-o", "out", "-Labs", "-la"], &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        assert!(exported(&t.path("out")).contains(&"cb".to_string()));
        let ran = run_with_library_path(&t.path("out"), t.path("abs"));
        assert_eq!(ran.status.code(), Some(42), "{linker:?}: {}", stderr(&ran));
        let args = ["main.c", "-o", "out", "-Lrel", "-la", "-Wl,-rpath-link,."];
        let out = link(&t, linker, &args, &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        assert!(exported(&t.path("out")).contains(&"cb".to_string()));
    }
}

/// GNU ld looks for the entries of a library it keeps, not those of an
/// --as-needed one it drops: libx.so, which nothing uses, needs libl.so
/// too, but liba.so's DT_RUNPATH decides which libl.so is loaded, and
/// whether libx.so's own DT_RUNPATH finds another one or none does not
/// matter.
#[test]
fn a_dropped_librarys_entries_do_not_decide_a_kept_ones() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    for variant in ["a", "d"] {
        let source = format!("extern int cb_{variant}(void);\nint lfun(void) {{ return cb_{variant}(); }}\n");
        library(&t, &format!("var_{variant}"), "l", &source, &[]);
    }
    let xfun = "extern int lfun(void);\nint xfun(void) { return lfun(); }\n";
    library(&t, "x", "x", xfun, &["-Lvar_a", "-ll", "-Wl,-rpath,$ORIGIN/../var_a"]);
    library(&t, "y", "x", xfun, &["-Lvar_a", "-ll"]);
    library(&t, "a", "a", LIBA, &["-Lvar_a", "-ll", "-Wl,-rpath,$ORIGIN/../var_d"]);
    std::fs::write(
        t.path("main.c"),
        "extern int afun(void);\n\
         int cb_a(void) { return 1; } int cb_d(void) { return 4; }\n\
         int main(void) { return afun(); }\n",
    )
    .unwrap();
    for linker in gnu_linkers() {
        for dropped in ["-Lx", "-Ly"] {
            let args = ["main.c", "-o", "out", "-Wl,--as-needed", dropped, "-lx", "-La", "-la"];
            let out = link(&t, linker, &args, &[]);
            assert!(out.status.success(), "{linker:?} {dropped}: {}", stderr(&out));
            let callbacks: Vec<String> =
                exported(&t.path("out")).into_iter().filter(|name| name.starts_with("cb_")).collect();
            assert_eq!(callbacks, ["cb_d"], "{linker:?} {dropped}");
            let ran = run_with_library_path(&t.path("out"), t.path("a"));
            assert_eq!(ran.status.code(), Some(4), "{linker:?}: {}", stderr(&ran));
        }
    }
}

/// A library's reference asks for the version it was linked against:
/// `--no-allow-shlib-undefined` wants a definition of that version, from a
/// library on the line or loaded for DT_NEEDED, or an object's `.symver`
/// one. An unversioned libl.so, one that defines only another version, or
/// the program's own plain definition does not answer it. LLD 23 checks
/// the reference only when libl.so itself is on the line, the program's
/// own definition included.
#[test]
fn a_versioned_reference_needs_a_definition_of_its_version() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    let lfun = "int lfun(void) { return 7; }\n";
    for (version, dir) in [("V2", "v2"), ("V1", "v1")] {
        let map = t.path(&format!("{dir}.map"));
        std::fs::write(&map, format!("{version} {{ global: lfun; local: *; }};\n")).unwrap();
        let script = format!("-Wl,--version-script,{}", map.display());
        library(&t, dir, "l", lfun, &[script.as_str(), "-Wl,-soname,libl.so"]);
    }
    library(&t, "plain", "l", lfun, &["-Wl,-soname,libl.so"]);
    library(&t, "dep", "a", LIBA, &["-Lv2", "-ll"]);
    std::fs::write(t.path("main.c"), "extern int afun(void);\nint main(void) { return afun(); }\n").unwrap();
    std::fs::write(
        t.path("own.c"),
        "extern int afun(void);\nint lfun(void) { return 9; }\nint main(void) { return afun(); }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("symver.c"),
        "extern int afun(void);\nint lfun_v2(void) { return 9; }\n\
         __asm__(\".symver lfun_v2,lfun@V2\");\nint main(void) { return afun(); }\n",
    )
    .unwrap();
    // (source, where libl.so comes from, whether GNU ld and LLD link)
    let cases: [(&str, &[&str], bool, bool); 10] = [
        ("main.c", &["-Wl,-rpath-link,v2"], true, true),
        ("main.c", &["-Wl,-rpath-link,v1"], false, true),
        ("main.c", &["-Wl,-rpath-link,plain"], false, true),
        ("main.c", &["-Lv2", "-ll"], true, true),
        ("main.c", &["-Lv1", "-ll"], false, false),
        ("main.c", &["-Lplain", "-ll"], false, false),
        ("own.c", &["-Wl,-rpath-link,v1"], false, true),
        ("own.c", &["-Lv1", "-ll"], false, false),
        ("symver.c", &["-Wl,-rpath-link,v1"], true, true),
        ("symver.c", &["-Lv1", "-ll"], true, true),
    ];
    for (source, flags, _, links) in cases {
        for linker in [Linker::BaldLld, Linker::Lld] {
            let mut args = vec![source, "-o", "out", "-Ldep", "-la"];
            args.extend(flags);
            let out = link(&t, linker, &args, &[]);
            assert_eq!(out.status.success(), links, "{linker:?} {source} {flags:?}: {}", stderr(&out));
        }
    }
    for linker in gnu_linkers() {
        for (source, flags, links, _) in cases {
            let mut args = vec![source, "-o", "out", "-Ldep", "-la"];
            args.extend(flags);
            let out = link(&t, linker, &args, &[]);
            assert_eq!(out.status.success(), links, "{linker:?} {source} {flags:?}: {}", stderr(&out));
            if !links {
                assert_eq!(
                    diagnostic_lines(&out, "dep/liba.so: undefined reference"),
                    ["dep/liba.so: undefined reference to `lfun@V2'"],
                    "{linker:?} {source} {flags:?}"
                );
            }
        }
    }
}

/// A hidden definition cannot answer a shared library's reference: GNU ld
/// refuses the executable whatever `--allow-shlib-undefined` says, for a
/// library on the line or one loaded for DT_NEEDED, but not for one the
/// link drops or for a shared output. LLD 23 refuses it as it checks
/// shared libraries' references: not under `--allow-shlib-undefined` or
/// for a shared output unless asked, only a warning under
/// `--warn-unresolved-symbols`, for every library on the line, a dropped
/// one too, and none it does not load. So does bald run as ld.lld.
#[test]
fn a_hidden_definition_a_library_references_is_refused() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    callback_chain(&t);
    std::fs::write(
        t.path("hidden.c"),
        "extern int lfun(void);\n__attribute__((visibility(\"hidden\"))) int cb(void) { return 41; }\n\
         int main(void) { return lfun(); }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("chain.c"),
        "extern int afun(void);\n__attribute__((visibility(\"hidden\"))) int cb(void) { return 41; }\n\
         int main(void) { return afun(); }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("unused.c"),
        "__attribute__((visibility(\"hidden\"))) int cb(void) { return 41; }\n\
         int main(void) { return cb(); }\n",
    )
    .unwrap();
    // (link flags, whether GNU ld refuses, whether LLD does)
    let cases: [(&[&str], bool, bool); 8] = [
        (&["hidden.c", "-Ldep", "-ll"], true, true),
        (&["hidden.c", "-Ldep", "-ll", "-Wl,--allow-shlib-undefined"], true, false),
        (&["hidden.c", "-Ldep", "-ll", "-Wl,--warn-unresolved-symbols"], true, false),
        (&["chain.c", "-Ldep", "-la", "-Wl,-rpath-link,dep"], true, false),
        (&["unused.c", "-Wl,--as-needed", "-Ldep", "-ll"], false, true),
        (&["unused.c", "-Wl,--no-as-needed", "-Ldep", "-ll"], true, true),
        (&["-shared", "-fPIC", "hidden.c", "-Ldep", "-ll"], false, false),
        (&["-shared", "-fPIC", "hidden.c", "-Ldep", "-ll", "-Wl,--no-allow-shlib-undefined"], false, true),
    ];
    for linker in gnu_linkers() {
        for (flags, refused, _) in cases {
            let mut args = flags.to_vec();
            args.extend(["-o", "out"]);
            let out = link(&t, linker, &args, &[]);
            assert_eq!(!out.status.success(), refused, "{linker:?} {flags:?}: {}", stderr(&out));
            if refused {
                let lines = diagnostic_lines(&out, "hidden symbol");
                assert_eq!(lines.len(), 1, "{linker:?} {flags:?}: {}", stderr(&out));
                assert!(
                    lines[0].starts_with("hidden symbol `cb' in ") && lines[0].ends_with(" is referenced by DSO"),
                    "{linker:?} {flags:?}: {}",
                    lines[0]
                );
            }
        }
    }
    let lld_cases = cases.iter().map(|&(flags, _, refused)| (flags, refused));
    for (flags, refused) in lld_cases {
        for linker in [Linker::BaldLld, Linker::Lld] {
            let mut args = flags.to_vec();
            args.extend(["-o", "out"]);
            let out = link(&t, linker, &args, &[]);
            assert_eq!(!out.status.success(), refused, "{linker:?} {flags:?}: {}", stderr(&out));
            let lines = diagnostic_lines(&out, "non-exported symbol");
            let warned = flags.contains(&"-Wl,--warn-unresolved-symbols");
            assert_eq!(lines.len(), usize::from(refused || warned), "{linker:?} {flags:?}");
            assert!(
                lines.iter().all(|line| line.starts_with("non-exported symbol 'cb' in '")
                    && line.ends_with("' is referenced by DSO 'dep/libl.so'")),
                "{linker:?} {flags:?}: {lines:?}"
            );
        }
    }
}

/// LLD 23 checks a library's references only when every DT_NEEDED entry
/// it has names a library on the line, since one it has not seen may
/// define anything: libb.so, needing libl.so, may reference a hidden cb or
/// a zz nobody defines until libl.so joins the line. -rpath-link does not
/// count; LLD loads nothing for DT_NEEDED. A library the check skips still
/// answers another's references. So does bald run as ld.lld.
#[test]
fn lld_checks_a_library_only_when_its_needed_entries_are_on_the_line() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    callback_chain(&t);
    let libb = "extern int cb(void), zz(void);\nint bfun(void) { return cb() + zz(); }\n";
    library(&t, "dep", "b", libb, &["-Wl,--no-as-needed", "-Ldep", "-ll"]);
    let dynamic = readelf_stdout(&["-d", "-W"], &t.path("dep/libb.so"));
    assert!(dynamic.contains("[libl.so]"), "{dynamic}");
    std::fs::write(
        t.path("hidden.c"),
        "extern int bfun(void);\n__attribute__((visibility(\"hidden\"))) int cb(void) { return 41; }\n\
         int zz(void) { return 1; }\nint main(void) { return bfun(); }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("nozz.c"),
        "extern int bfun(void);\nint cb(void) { return 41; }\nint main(void) { return bfun(); }\n",
    )
    .unwrap();
    // (link flags, the diagnostic LLD refuses the link with, if any)
    let cases: [(&[&str], Option<&str>); 6] = [
        (&["hidden.c", "-Ldep", "-lb"], None),
        (&["hidden.c", "-Ldep", "-lb", "-Wl,-rpath-link,dep"], None),
        (&["hidden.c", "-Ldep", "-lb", "-ll"], Some("non-exported symbol 'cb'")),
        (&["nozz.c", "-Ldep", "-lb"], None),
        (&["nozz.c", "-Ldep", "-lb", "-Wl,-rpath-link,dep"], None),
        (&["nozz.c", "-Ldep", "-lb", "-ll"], Some("zz")),
    ];
    for (flags, refused) in cases {
        for linker in [Linker::BaldLld, Linker::Lld] {
            let mut args = flags.to_vec();
            args.extend(["-o", "out"]);
            let out = link(&t, linker, &args, &[]);
            let text = stderr(&out);
            assert_eq!(!out.status.success(), refused.is_some(), "{linker:?} {flags:?}: {text}");
            if let Some(marker) = refused {
                assert!(text.contains(marker) && text.contains("dep/libb.so"), "{linker:?} {flags:?}: {text}");
            }
        }
    }
}

/// A linker script's `SEARCH_DIR` joins the directories GNU ld searches
/// for a DT_NEEDED entry, after the default ones; a `-L` directory does
/// not.
#[test]
fn a_scripts_search_dir_is_searched_for_needed_libraries() {
    if skip() {
        return;
    }
    let t = TestDir::new();
    callback_chain(&t);
    let script = format!("SEARCH_DIR({})\n", t.path("dep").display());
    std::fs::write(t.path("dirs.ld"), script).unwrap();
    for linker in gnu_linkers() {
        let args = ["main.c", "-o", "out", "-Ldep", "-la", "dirs.ld"];
        let out = link(&t, linker, &args, &[]);
        assert!(out.status.success(), "{linker:?}: {}", stderr(&out));
        assert!(exported(&t.path("out")).contains(&"cb".to_string()));
        let ran = run_with_library_path(&t.path("out"), t.path("dep"));
        assert_eq!(ran.status.code(), Some(42), "{linker:?}: {}", stderr(&ran));
    }
}
