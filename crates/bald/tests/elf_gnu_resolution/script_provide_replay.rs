#![cfg(target_os = "linux")]

use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// A scratch directory with `bald/ld` and `ref/ld` (GNU ld 2.44) for `gcc -B`.
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Option<Self> {
        if !have(&["gcc", "readelf"]) {
            return None;
        }
        if !gnu_ld().is_file() {
            eprintln!("skipping: GNU ld 2.44 missing");
            return None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for (sub, target) in [("bald", bald_executable()), ("ref", gnu_ld())] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            std::os::unix::fs::symlink(&target, dir.join(sub).join("ld")).unwrap();
        }
        Some(Self { _tmp: tmp, dir })
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn gcc(&self, args: &[&str]) {
        ok(Command::new("gcc").args(args).current_dir(&self.dir), "gcc");
    }

    fn run(&self, linker: &str, args: &[&str]) -> Result<String, String> {
        let exe = self.dir.join(format!("{linker}.out"));
        let result = Command::new("timeout")
            .args(["15s", "gcc"])
            .arg(format!("-B{}/", self.dir.join(linker).display()))
            .args(args)
            .arg("-o")
            .arg(&exe)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        if !result.status.success() {
            return Err(String::from_utf8_lossy(&result.stderr).into_owned());
        }
        let run = Command::new(&exe).current_dir(&self.dir).env("LD_LIBRARY_PATH", &self.dir).output().unwrap();
        if !run.status.success() {
            return Err(format!("{exe:?} exited {}: {}", run.status, String::from_utf8_lossy(&run.stderr)));
        }
        Ok(String::from_utf8_lossy(&run.stdout).into_owned())
    }

    /// Whether the last `run` output of `linker` defines `name` in `.dynsym`.
    fn exports(&self, linker: &str, name: &str) -> bool {
        let out = ok(
            Command::new("readelf").args(["--dyn-syms", "-W", &format!("{linker}.out")]).current_dir(&self.dir),
            "readelf",
        );
        String::from_utf8_lossy(&out.stdout).lines().any(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            fields.len() >= 8 && fields[7] == name && fields[6] != "UND"
        })
    }
}

/// A script or `--defsym` definition of a name a linked shared library also
/// defines overrides the library, and like an object's definition it is
/// exported so the library's own references bind to it. GNU ld 2.44 exports
/// `hook` and prints `mine` twice.
#[test]
fn gnu_script_definition_over_a_versioned_library_definition_is_exported() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "host.c",
        "const char *hook(void) { return \"lib\"; }\nconst char *call_hook(void) { return hook(); }\n",
    );
    case.write("host.map", "HOST_1 { global: *; };\n");
    case.gcc(&[
        "-O1",
        "-fPIC",
        "-shared",
        "host.c",
        "-o",
        "libhost.so",
        "-Wl,-soname,libhost.so",
        "-Wl,--version-script=host.map",
    ]);
    case.write(
        "main.c",
        "#include <stdio.h>\nextern const char *hook(void);\nextern const char *call_hook(void);\n\
         const char *my_hook(void) { return \"mine\"; }\n\
         int main(void) { puts(hook()); puts(call_hook()); return 0; }\n",
    );
    case.gcc(&["-O1", "-c", "main.c"]);
    case.write("override.ld", "PROVIDE(hook = my_hook);\n");
    for declaration in ["", " __attribute__((weak))"] {
        let main = std::fs::read_to_string(case.dir.join("main.c")).unwrap();
        case.write(
            "ref.c",
            &main.replace("extern const char *hook(void);", &format!("extern const char *hook(void){declaration};")),
        );
        case.gcc(&["-O1", "-c", "ref.c"]);
        for assignment in ["PROVIDE(hook = my_hook);", "hook = my_hook;"] {
            case.write("override.ld", assignment);
            let args = ["ref.o", "override.ld", "-L.", "-lhost", "-Wl,-rpath,$ORIGIN"];
            assert_eq!(case.run("ref", &args).as_deref(), Ok("mine\nmine\n"), "GNU ld 2.44");
            assert!(case.exports("ref", "hook"), "GNU ld 2.44 exports hook");
            assert_eq!(case.run("bald", &args).as_deref(), Ok("mine\nmine\n"), "{declaration} {assignment}");
            assert!(case.exports("bald", "hook"), "a regular declaration requires the override export");
        }
    }
    // A DSO-only default-version nomination retains GNU's local assignment policy.
    case.write("only.c", "#include <stdio.h>\nextern const char *call_hook(void);\nconst char *my_hook(void) { return \"mine\"; }\nint main(void) { puts(call_hook()); }\n");
    case.gcc(&["-O1", "-c", "only.c"]);
    for assignment in ["PROVIDE(hook = my_hook);", "hook = my_hook;"] {
        case.write("override.ld", assignment);
        let args = ["only.o", "override.ld", "-L.", "-lhost", "-Wl,-rpath,$ORIGIN"];
        let reference = case.run("ref", &args);
        assert_eq!(case.run("bald", &args), reference, "DSO only: {assignment}");
        assert_eq!(case.exports("bald", "hook"), case.exports("ref", "hook"));
    }
}

/// `main` references `board_init`, so GNU ld's PROVIDE defines it at its
/// position, and the later `DEFINED(board_init)` sees that definition: GNU
/// ld 2.44 keeps `soc_init` and prints `soc` (`__heap_size` stays 0x2000).
#[test]
fn gnu_self_defined_assignment_sees_an_earlier_active_provide() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "main.c",
        "#include <stdio.h>\nvoid board_init(void);\nvoid generic_init(void) { puts(\"generic\"); }\n\
         void soc_init(void) { puts(\"soc\"); }\nint main(void) { board_init(); return 0; }\n",
    );
    case.gcc(&["-O1", "-c", "main.c"]);
    case.write("board.ld", "PROVIDE(board_init = soc_init);\n");
    case.write("app.ld", "board_init = DEFINED(board_init) ? board_init : generic_init;\n");
    for lto in [false, true] {
        case.gcc(&["-O1", if lto { "-flto" } else { "-fno-lto" }, "-c", "main.c"]);
        case.write(
            "combined.ld",
            "PROVIDE(board_init = soc_init);\nboard_init = DEFINED(board_init) ? board_init : generic_init;\n",
        );
        case.write(
            "insert.ld",
            "SECTIONS { board_init = DEFINED(board_init) ? board_init : generic_init; } INSERT AFTER .text;\n",
        );
        for scripts in [vec!["board.ld", "app.ld"], vec!["combined.ld"], vec!["board.ld", "-Wl,-T,insert.ld"]] {
            let mut args = vec!["-flto", "main.o"];
            args.extend(scripts);
            assert_eq!(case.run("ref", &args).as_deref(), Ok("soc\n"), "GNU ld 2.44: {args:?}");
            assert_eq!(case.run("bald", &args).as_deref(), Ok("soc\n"), "{lto}: {args:?}");
        }
        // The same self-assignment still takes its fallback without an earlier default.
        let args = ["-flto", "main.o", "app.ld"];
        assert_eq!(case.run("ref", &args).as_deref(), Ok("generic\n"));
        assert_eq!(case.run("bald", &args).as_deref(), Ok("generic\n"));
    }
}

/// At the script's position nothing has referenced `uart_isr`, so GNU ld's
/// PROVIDE stays inactive; `uart.o` then defines `uart_isr` and the
/// assignment binds `irq_handler` to the driver: GNU ld 2.44 prints `uart`. A
/// later strong reference does not do this.
#[test]
fn gnu_later_weak_reference_does_not_activate_a_provide_over_an_object_definition() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "main.c",
        "#include <stdio.h>\nextern void irq_handler(void);\nvoid default_isr(void) { puts(\"default\"); }\n\
         int main(void) { irq_handler(); return 0; }\n",
    );
    case.write("uart.c", "#include <stdio.h>\nvoid uart_isr(void) { puts(\"uart\"); }\n");
    case.write(
        "stats.c",
        "extern void uart_isr(void) __attribute__((weak));\nint have_uart(void) { return uart_isr != 0; }\n",
    );
    case.gcc(&["-O1", "-c", "main.c", "uart.c", "stats.c"]);
    case.write("vectors.ld", "PROVIDE(uart_isr = default_isr);\nirq_handler = uart_isr;\n");
    for lto in [false, true] {
        case.gcc(&["-O1", if lto { "-flto" } else { "-fno-lto" }, "-c", "stats.c"]);
        for inputs in [
            vec!["main.o", "vectors.ld", "uart.o", "stats.o"],
            vec!["main.o", "vectors.ld", "stats.o", "uart.o"],
            vec!["main.o", "stats.o", "vectors.ld", "uart.o"],
            vec!["main.o", "vectors.ld", "uart.o"],
        ] {
            let mut args = vec!["-flto"];
            args.extend(inputs);
            let reference = case.run("ref", &args);
            assert!(reference.is_ok(), "{reference:?}");
            assert_eq!(case.run("bald", &args), reference, "{lto}: {args:?}");
        }
    }
}

/// GNU ld's `DEFINED` is false for a name only a shared library defines, so
/// the PROVIDE (active, as `main` references `log_sink`) takes its default:
/// GNU ld 2.44 defines `log_sink` as `stderr_sink` and prints `stderr`.
#[test]
fn gnu_self_defined_provide_after_a_library_and_an_object_takes_its_default() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "main.c",
        "#include <stdio.h>\nextern void log_sink(void);\nint main(void) { puts(\"main\"); log_sink(); return 0; }\n",
    );
    case.write("sinks.c", "#include <stdio.h>\nvoid stderr_sink(void) { puts(\"stderr\"); }\n");
    case.write("sink.c", "#include <stdio.h>\nvoid log_sink(void) { puts(\"shared\"); }\n");
    case.gcc(&["-O1", "-c", "main.c", "sinks.c"]);
    case.gcc(&["-O1", "-fPIC", "-shared", "sink.c", "-o", "libsink.so", "-Wl,-soname,libsink.so"]);
    case.write("defaults.ld", "PROVIDE(log_sink = DEFINED(log_sink) ? log_sink : stderr_sink);\n");
    case.write(
        "insert.ld",
        "SECTIONS { PROVIDE(log_sink = DEFINED(log_sink) ? log_sink : stderr_sink); } INSERT AFTER .text;\n",
    );
    for inputs in [
        vec!["main.o", "libsink.so", "sinks.o", "defaults.ld"],
        vec!["main.o", "sinks.o", "libsink.so", "defaults.ld"],
        vec!["defaults.ld", "main.o", "libsink.so", "sinks.o"],
        vec!["main.o", "libsink.so", "sinks.o", "-Wl,-T,insert.ld"],
    ] {
        let mut args = inputs;
        args.push("-Wl,-rpath,$ORIGIN");
        assert_eq!(case.run("ref", &args).as_deref(), Ok("main\nstderr\n"), "GNU ld 2.44: {args:?}");
        assert_eq!(case.run("bald", &args).as_deref(), Ok("main\nstderr\n"), "{args:?}");
    }
    // A preceding regular definition is still visible and suppresses the default.
    case.write("native.c", "#include <stdio.h>\nvoid log_sink(void) { puts(\"native\"); }\n");
    case.gcc(&["-O1", "-c", "native.c"]);
    let args = ["main.o", "libsink.so", "sinks.o", "native.o", "defaults.ld", "-Wl,-rpath,$ORIGIN"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("main\nnative\n"));
    assert_eq!(case.run("bald", &args).as_deref(), Ok("main\nnative\n"));
}

/// GNU ld executes command-line and script assignments in their order
/// against the default script with both insertions applied; GNU ld 2.44
/// links the program and defines `__stack_size` as 0x4000.
#[test]
fn gnu_assignment_between_two_insert_scripts_is_kept() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "main.c",
        "#include <stdio.h>\nextern char __stack_size[];\n\
         int main(void) { printf(\"%#lx\\n\", (unsigned long)__stack_size); return 0; }\n",
    );
    case.gcc(&["-O1", "-c", "main.c"]);
    case.write("hooks.ld", "SECTIONS\n{\n  .init_hooks : { KEEP(*(.init_hooks)) }\n}\nINSERT AFTER .text;\n");
    case.write("cfg.ld", "SECTIONS\n{\n  .cfg : { KEEP(*(.cfg)) }\n}\nINSERT BEFORE .data;\n");
    case.write("value.ld", "__stack_size = 0x4000;\n");
    case.write("default.ld", "__stack_size = DEFINED(__stack_size) ? __stack_size : 0x4000;\n");
    case.write("extra.ld", "SECTIONS { .extra : { *(.extra) } } INSERT AFTER .text;\n");
    case.write("payload.s", ".section .init_hooks,\"a\"\n.long 1\n.section .cfg,\"a\"\n.long 2\n");
    case.gcc(&["-c", "payload.s", "-o", "payload.o"]);
    for lto in [false, true] {
        case.gcc(&["-O1", if lto { "-flto" } else { "-fno-lto" }, "-c", "main.c"]);
        for assignment in
            ["-Wl,--defsym=__stack_size=0x4000", "-Wl,--defsym=__stack_size=0x2000+0x2000", "value.ld", "default.ld"]
        {
            for middle in [false, true] {
                let mut args = vec!["-flto", "-no-pie", "main.o", "payload.o", "-Wl,-T,hooks.ld", assignment];
                if middle {
                    args.push("-Wl,-T,extra.ld");
                }
                args.push("-Wl,-T,cfg.ld");
                assert_eq!(case.run("ref", &args).as_deref(), Ok("0x4000\n"), "GNU ld 2.44: {args:?}");
                assert_eq!(case.run("bald", &args).as_deref(), Ok("0x4000\n"), "{lto}: {args:?}");
            }
        }
    }
}

/// GNU ld 2.44 links at once and the program prints `fast`.
#[test]
fn gnu_provide_guarded_by_a_defined_assignment_links_without_hanging() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "main.c",
        "#include <stdio.h>\nvoid board_init(void);\nvoid fast_init(void) { puts(\"fast\"); }\n\
         void generic_init(void) { puts(\"generic\"); }\nint main(void) { board_init(); return 0; }\n",
    );
    case.gcc(&["-O1", "-c", "main.c"]);
    case.write("board.ld", "PROVIDE(board_init = DEFINED(fast_mode) ? fast_init : generic_init);\n");
    let args = ["main.o", "-Wl,--defsym=fast_mode=1", "board.ld"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("fast\n"), "GNU ld 2.44");
    // Run bald in its own process group so a hung link can be killed whole.
    let mut child = Command::new("gcc")
        .arg(format!("-B{}/", case.dir.join("bald").display()))
        .args(args)
        .args(["-o", "bald.out"])
        .current_dir(&case.dir)
        .env("BALD_CACHE", "0")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if start.elapsed() > std::time::Duration::from_secs(60) {
            let _ = Command::new("kill").args(["-KILL", "--", &format!("-{}", child.id())]).status();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    assert!(status.is_some(), "bald did not finish the link within 60 s (GNU ld 2.44 links at once)");
    let run = Command::new(case.dir.join("bald.out")).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&run.stdout), "fast\n", "fast_mode is defined, so board_init is fast_init");
}

#[test]
fn gnu_guarded_defaults_keep_command_order_and_only_selected_archive_branch() {
    let Some(case) = Case::new() else { return };
    case.write("caller.c", "extern void board_init(void); int main(void) { board_init(); return 0; }\n");
    case.write("fast.c", "#include <stdio.h>\n__attribute__((constructor)) static void init(void){puts(\"ctor fast\");} void fast_init(void){puts(\"fast\");}\n");
    case.write("slow.c", "#include <stdio.h>\n__attribute__((constructor)) static void init(void){puts(\"ctor generic\");} void generic_init(void){puts(\"generic\");}\n");
    let provide = "PROVIDE(board_init = DEFINED(fast_mode) && !DEFINED(absent) ? fast_init : generic_init);";
    for lto in [false, true] {
        case.gcc(&["-O1", if lto { "-flto" } else { "-fno-lto" }, "-c", "caller.c"]);
        case.gcc(&["-O1", "-fno-lto", "-c", "fast.c", "slow.c"]);
        ok(Command::new("ar").args(["rcs", "fast.a", "fast.o"]).current_dir(&case.dir), "archive fast");
        ok(Command::new("ar").args(["rcs", "slow.a", "slow.o"]).current_dir(&case.dir), "archive generic");
        for (script, cli, expected) in [
            (provide.to_owned(), vec!["-Wl,--defsym=fast_mode=1"], "ctor fast\nfast\n"),
            (format!("fast_mode = 1; {provide}"), vec![], "ctor fast\nfast\n"),
            (format!("fast_mode = 0; {provide}"), vec![], "ctor fast\nfast\n"),
            (format!("{provide} fast_mode = 1;"), vec![], "ctor generic\ngeneric\n"),
            (format!("PROVIDE(fast_mode = 1); {provide}"), vec![], "ctor generic\ngeneric\n"),
            (provide.to_owned(), vec![], "ctor generic\ngeneric\n"),
        ] {
            case.write("choose.ld", &script);
            let mut args = vec!["-flto", "-Wl,--gc-sections", "caller.o"];
            args.extend(cli);
            args.extend(["choose.ld", "-Wl,--start-group", "fast.a", "slow.a", "-Wl,--end-group"]);
            assert_eq!(case.run("ref", &args).as_deref(), Ok(expected), "GNU {lto}: {script}");
            assert_eq!(case.run("bald", &args).as_deref(), Ok(expected), "{lto}: {script}");
        }
    }
}
