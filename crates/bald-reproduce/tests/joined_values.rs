use std::path::{Path, PathBuf};

/// The response file of a reproduction tar written for `argv`, whose reads
/// were `read` (paths relative to `dir`, the working directory).
fn response(dir: &Path, read: &[&str], argv: &[&str]) -> Vec<String> {
    response_for(dir, read, argv, false)
}

fn response_for(dir: &Path, read: &[&str], argv: &[&str], elf: bool) -> Vec<String> {
    response_mode(dir, read, argv, elf, argv.iter().any(|a| bald_response::names_lld_link_output(a.as_bytes())))
}

fn response_mode(dir: &Path, read: &[&str], argv: &[&str], elf: bool, pe: bool) -> Vec<String> {
    // The working directory is the process's: one test at a time.
    static CWD: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _cwd = CWD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let tar = dir.join("r.tar");
    let transaction = bald_output_io::OutputTransaction::default();
    let reads: Vec<PathBuf> = read.iter().map(PathBuf::from).collect();
    let previous = std::env::current_dir().unwrap();
    std::env::set_current_dir(dir).unwrap();
    let written = bald_reproduce::write(
        &tar,
        Path::new("out"),
        &reads,
        std::iter::empty(),
        argv,
        "test",
        &transaction,
        None,
        elf,
        pe,
        &[],
        |file, error| panic!("{}: {error}", file.display()),
    );
    std::env::set_current_dir(previous).unwrap();
    written.unwrap();
    transaction.commit().unwrap();
    let bytes = std::fs::read(&tar).unwrap();
    // The first member is r/response.txt.
    assert!(bytes.starts_with(b"r/response.txt\0"));
    let size = usize::from_str_radix(std::str::from_utf8(&bytes[124..135]).unwrap(), 8).unwrap();
    let text = std::str::from_utf8(&bytes[512..512 + size]).unwrap();
    text.lines().map(|line| line.trim_matches('"').to_owned()).collect()
}

/// A file named in an option's joined value, `-Tlink.ld` or lld-link's
/// `/def:x.def`, points at its copy in the tar as a separate value does, and
/// lld-link's `/libpath:` directory is rewritten as `-L` is.
#[test]
fn joined_values_name_the_copies_in_the_tar() {
    let dir = std::env::temp_dir().join(format!("bald-repro-joined-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("lib")).unwrap();
    for file in ["link.ld", "x.def"] {
        std::fs::write(dir.join(file), b"").unwrap();
    }
    let root = std::fs::canonicalize(&dir).unwrap();
    // As lld stores it: from the root, with a Windows drive `C:` as `C`.
    #[cfg(windows)]
    let root = {
        let absolute = std::path::absolute(&dir).unwrap().display().to_string().replace('\\', "/");
        let (drive, rest) = absolute.split_once(':').unwrap();
        std::path::PathBuf::from(format!("{drive}{rest}"))
    };
    let stored = |name: &str| format!("{}/{name}", root.display().to_string().trim_start_matches('/'));

    let gnu = response(&dir, &["link.ld"], &["-o", "out", "-Tlink.ld"]);
    assert_eq!(gnu, ["-o", "out", &format!("-T{}", stored("link.ld"))]);

    let link = response(&dir, &["x.def"], &["/out:out", "/def:x.def", "/LIBPATH:lib", "/entry:main"]);
    assert_eq!(
        link,
        ["/out:out", &format!("/def:{}", stored("x.def")), &format!("/LIBPATH:{}", stored("lib")), "/entry:main",]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// An ELF reproduction keeps only the file name of the output, joined to
/// `-o` or not, as ld.lld 23 does: the replay must not write the original
/// link's output.
#[test]
fn an_elf_reproduction_writes_its_output_beside_the_response_file() {
    let dir = std::env::temp_dir().join(format!("bald-repro-output-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for argv in [["-o/abs/dir/out", "-Map=/abs/dir/out.map"], ["--output=/abs/dir/out", "-Map=/abs/dir/out.map"]] {
        let elf = response_for(&dir, &[], &argv, true);
        let output = if argv[0].starts_with("-o") { "-oout" } else { "--output=out" };
        assert_eq!(elf, ["--chroot", ".", output, "-Map=out.map"]);
    }
    let separate = response_for(&dir, &[], &["-o", "/abs/dir/out"], true);
    assert_eq!(separate, ["--chroot", ".", "-o", "out"]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// GNU `-R FILE` reads FILE's symbols (--just-symbols): the replay finds
/// its copy, while `-R DIR` stays an rpath.
#[test]
fn just_symbols_files_named_by_dash_r_point_at_their_copies() {
    let dir = std::env::temp_dir().join(format!("bald-repro-just-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("syms.o"), b"").unwrap();
    let root = std::fs::canonicalize(&dir).unwrap();
    let stored = format!("{}/syms.o", root.display().to_string().trim_start_matches('/'));
    let elf = response_for(&dir, &["syms.o"], &["-R", "syms.o", "-Rsyms.o", "-R", "/run/lib"], true);
    assert_eq!(elf, ["--chroot", ".", "-R", stored.as_str(), &format!("-R{stored}"), "-R", "/run/lib"]);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn pe_and_macho_replay_outputs_are_local_to_the_capture() {
    let dir = std::env::temp_dir().join(format!("bald-repro-reports-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let reports = response_for(
        &dir,
        &[],
        &[
            "/OUT:/abs/dir/image.exe",
            "/pDb:/abs/dir/debug.pdb",
            "/IMPLIB:/abs/dir/audit.lib",
            "/map:/abs/dir/image.map",
            "/manifestfile:/abs/dir/audit.manifest",
        ],
        false,
    );
    assert_eq!(
        reports,
        ["/OUT:image.exe", "/pDb:debug.pdb", "/IMPLIB:audit.lib", "/map:image.map", "/manifestfile:audit.manifest"]
    );
    let reports = response_for(
        &dir,
        &[],
        &["-o", "/abs/dir/image", "-map", "/abs/dir/image.map", "-install_name", "/runtime/identity"],
        false,
    );
    assert_eq!(reports, ["-o", "image", "-map", "image.map", "-install_name", "/runtime/identity"]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn selected_pe_frontend_relocates_reports_with_default_output() {
    let dir = std::env::temp_dir().join(format!("bald-repro-default-pe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let actual = response_mode(
        &dir,
        &[],
        &["/pdb:/old/debug.pdb", "/map:/old/report.map", "/implib:/old/import.lib", "/manifestfile:/old/app.manifest"],
        false,
        true,
    );
    assert_eq!(
        actual,
        ["/out:out", "/pdb:debug.pdb", "/map:report.map", "/implib:import.lib", "/manifestfile:app.manifest"]
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn macho_sdk_and_framework_search_paths_use_the_archived_directories() {
    let dir = std::env::temp_dir().join(format!("bald-repro-macho-search-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("sdk/usr/lib")).unwrap();
    std::fs::create_dir_all(dir.join("fw/Foo.framework")).unwrap();
    for file in ["sdk/usr/lib/libSystem.tbd", "fw/Foo.framework/Foo.tbd"] {
        std::fs::write(dir.join(file), b"").unwrap();
    }
    let root = std::fs::canonicalize(&dir).unwrap();
    let stored = root.display().to_string().trim_start_matches('/').to_owned();
    for joined in [false, true] {
        let args = if joined { vec!["-syslibroot", "sdk", "-Ffw"] } else { vec!["-syslibroot", "sdk", "-F", "fw"] };
        let actual = response_for(&dir, &["sdk/usr/lib/libSystem.tbd", "fw/Foo.framework/Foo.tbd"], &args, false);
        let mut expected = vec!["-syslibroot".to_owned(), format!("{stored}/sdk")];
        if joined {
            expected.push(format!("-F{stored}/fw"));
        } else {
            expected.extend(["-F".to_owned(), format!("{stored}/fw")]);
        }
        assert_eq!(actual, expected);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn framework_rewriting_preserves_elf_filters_and_coff_fixed_options() {
    let dir = std::env::temp_dir().join(format!("bald-repro-driver-scope-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("filter.so"), b"").unwrap();
    let elf = response_for(&dir, &["filter.so"], &["-F", "filter.so", "-Ffilter.so", "--filter=filter.so"], true);
    assert_eq!(elf, ["--chroot", ".", "-F", "filter.so", "-Ffilter.so", "--filter=filter.so"]);
    assert_eq!(response_mode(&dir, &[], &["/out:out", "-FIXED"], false, true), ["/out:out", "-FIXED"]);
    std::fs::remove_dir_all(dir).unwrap();
}
