//! GCC's plugin runs `lto-wrapper`, which runs the compiler driver that
//! `COLLECT_GCC` names (`gcc` by default) with `COLLECT_GCC_OPTIONS`; the
//! driver runs `lto1` and the assembler for each partition. The output is a
//! function of those programs, `lto1`'s libraries, the driver's `specs` and
//! the environment variables that steer them, which this records. The
//! listings of the directories the programs are found in catch a program
//! placed earlier in them.
#[cfg(unix)]
use crate::{listing, note_miss, runtime, tool};
use bald_env::Var;
use bald_input_load::InputContext;
use std::path::{Path, PathBuf};

/// The plugin options GCC's driver passes: `lto-wrapper`'s path (returned),
/// the resolution file bald reads, the libraries linked after LTO and the
/// output-kind hints. Anything else declines.
pub fn classify(options: &[String]) -> Option<Option<&str>> {
    let mut wrapper = None;
    for option in options {
        if option.ends_with("lto-wrapper") {
            wrapper = Some(option.as_str());
        } else if !(option.starts_with("-fresolution=")
            || option.starts_with("-pass-through=")
            || matches!(option.as_str(), "-linker-output-known" | "-linker-output-auto-nolto-rel"))
        {
            return None;
        }
    }
    Some(wrapper)
}

/// Environment variables the driver, `lto-wrapper` and `lto1` read that
/// can change the code; `MAKEFLAGS`, which names a new jobserver each time,
/// only changes how many partitions compile at once.
const ENVIRONMENT: &[Var] = &[
    Var::Path,
    Var::CollectGcc,
    Var::CollectGccOptions,
    Var::CollectLtoWrapper,
    Var::CompilerPath,
    Var::GccExecPrefix,
    Var::LibraryPath,
    Var::GccCompareDebug,
];

#[cfg(unix)]
pub fn record(context: &InputContext<'_>, plugin: &Path, wrapper: Option<&str>) -> Option<()> {
    let cache = context.cache_recorder();
    note_miss(cache, Path::new(&bald_input_cache_notes::environment::snapshot(ENVIRONMENT)));
    let options = match bald_env::get(bald_env::Var::CollectGccOptions) {
        Some(value) => split(value.to_str()?)?,
        None => Vec::new(),
    };
    // Options that bring in files or code of their own.
    if options.iter().any(|option| {
        option.starts_with('@')
            || option.starts_with("-specs")
            || option.starts_with("-fplugin")
            || option == "-wrapper"
    }) {
        return None;
    }
    let prefixes = prefixes(&options)?;
    // lto-wrapper, as the plugin host finds it.
    let wrapper = match wrapper {
        Some(path) => Some(PathBuf::from(path)).filter(|path| path.is_file())?,
        None => plugin
            .parent()
            .map(|dir| dir.join("lto-wrapper"))
            .filter(|path| path.is_file())
            .or_else(bald_gcc_lto_discovery::default_lto_wrapper)?,
    };
    tool(context, &wrapper).then_some(())?;
    let path: Vec<PathBuf> = bald_env::get(bald_env::Var::Path).map(|path| std::env::split_paths(&path).collect())?;
    let compiler_path: Vec<PathBuf> =
        bald_env::get(bald_env::Var::CompilerPath).map_or_else(Vec::new, |path| std::env::split_paths(&path).collect());
    for dir in prefixes.iter().chain(&compiler_path).chain(&path) {
        listing(context, dir)?;
    }
    // The driver lto-wrapper runs, `gcc` as bald's wrapper proxy defaults it.
    let driver = bald_env::get(bald_env::Var::CollectGcc).map_or_else(|| PathBuf::from("gcc"), PathBuf::from);
    let driver = resolve(&driver, &path)?;
    tool(context, &driver).then_some(())?;
    // The default plugin and lto-wrapper come from the `gcc` or `cc` on PATH.
    for name in ["gcc", "cc"] {
        if let Some(found) = resolve(Path::new(name), &path) {
            tool(context, &found);
        }
    }
    let ask = |question: &str| -> Option<PathBuf> {
        let mut command = std::process::Command::new(&driver);
        for prefix in &prefixes {
            command.arg("-B").arg(prefix);
        }
        let output = command.arg(question).stderr(std::process::Stdio::null()).output().ok()?;
        output.status.success().then(|| PathBuf::from(String::from_utf8_lossy(&output.stdout).trim()))
    };
    for program in ["lto1", "as"] {
        let found = resolve(&ask(&format!("-print-prog-name={program}"))?, &path)?;
        tool(context, &found).then_some(())?;
        if program == "lto1" {
            let data = std::fs::read(&found).ok()?;
            // glibc's own libraries do not change what the compiler emits.
            runtime(context, &found, &data, |name| !is_glibc(name))?;
        }
    }
    // A specs file the driver reads; with none it prints the bare name.
    if let Some(specs) = ask("-print-file-name=specs").filter(|specs| specs.is_absolute()) {
        tool(context, &specs);
    }
    Some(())
}

#[cfg(not(unix))]
pub fn record(_: &InputContext<'_>, _: &Path, _: Option<&str>) -> Option<()> {
    None
}

/// GCC 15's cache of compiled partitions, `-flto-incremental`, for an
/// incremental link whose options name none: added to the options the
/// `lto-wrapper` proxy hands on, so an edit recompiles only the partitions
/// it changed. GCC before 15 rejects the option, so both the driver and the
/// `lto-wrapper` that parses the options must be 15 or newer.
pub fn incremental_cache(
    cache: bald_input_cache_state::CacheRead<'_>,
    wrapper: &mut bald_gcc_lto_route::GccLtoWrapper,
) -> std::io::Result<()> {
    let Some(current) = wrapper.collect_gcc_options() else {
        return Ok(());
    };
    if !bald_input_cache_state::incremental_enabled(cache) || current.contains("-flto-incremental") {
        return Ok(());
    }
    #[cfg(unix)]
    if !(wrapper_major(wrapper.real_wrapper()).is_some_and(|major| major >= 15)
        && driver_major().is_some_and(|major| major >= 15))
    {
        return Ok(());
    }
    // lto-wrapper's makefile names cached partitions by this path, so it
    // must not depend on the directory make runs in.
    let chosen = bald_lto_cache_dir::beside_as(true, cache.cache_path(), ".gcc-lto")
        .and_then(|directory| std::path::absolute(directory).ok());
    match chosen {
        Some(directory) => wrapper.use_incremental_cache(directory),
        None => Ok(()),
    }
}

/// GCC installs `lto-wrapper` in a directory named for its version.
fn wrapper_major(wrapper: &Path) -> Option<u32> {
    leading_major(wrapper.parent()?.file_name()?.to_str()?)
}

/// The version of the driver `lto-wrapper` runs, as bald's proxy names it.
fn driver_major() -> Option<u32> {
    let driver = bald_env::get(bald_env::Var::CollectGcc).map_or_else(|| PathBuf::from("gcc"), PathBuf::from);
    let path: Vec<PathBuf> = bald_env::get(bald_env::Var::Path).map(|path| std::env::split_paths(&path).collect())?;
    let output = std::process::Command::new(resolve(&driver, &path)?)
        .arg("-dumpversion")
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    leading_major(String::from_utf8_lossy(&output.stdout).trim()).filter(|_| output.status.success())
}

fn leading_major(text: &str) -> Option<u32> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    text[..digits].parse().ok()
}

fn is_glibc(name: &[u8]) -> bool {
    [&b"libc.so"[..], b"ld-linux", b"libm.so", b"libdl.so", b"libpthread.so", b"librt.so"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// A program as `execvp` finds it: a path as given, a bare name on `PATH`.
fn resolve(program: &Path, path: &[PathBuf]) -> Option<PathBuf> {
    if program.components().count() > 1 {
        return Some(program.to_path_buf()).filter(|program| program.is_file());
    }
    path.iter().map(|dir| dir.join(program)).find(|candidate| candidate.is_file())
}

/// The `-B` prefixes among the driver's options, which it searches first.
fn prefixes(options: &[String]) -> Option<Vec<PathBuf>> {
    let mut prefixes = Vec::new();
    let mut options = options.iter();
    while let Some(option) = options.next() {
        if option == "-B" {
            prefixes.push(PathBuf::from(options.next()?));
        } else if let Some(prefix) = option.strip_prefix("-B") {
            prefixes.push(PathBuf::from(prefix));
        }
    }
    Some(prefixes)
}

/// `COLLECT_GCC_OPTIONS` as the driver writes it: each option in single
/// quotes, a quote inside one as `'\''`, separated by spaces.
fn split(options: &str) -> Option<Vec<String>> {
    let mut split = Vec::new();
    let mut current: Option<String> = None;
    let mut chars = options.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' => split.extend(current.take()),
            '\'' => {
                let token = current.get_or_insert_with(String::new);
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => token.push(c),
                    }
                }
            }
            '\\' => current.get_or_insert_with(String::new).push(chars.next()?),
            c => current.get_or_insert_with(String::new).push(c),
        }
    }
    split.extend(current);
    Some(split)
}

#[cfg(test)]
mod tests {
    use super::{classify, prefixes, split};

    #[test]
    fn driver_options_split_as_gcc_quotes_them() {
        let options = split("'-O2' '-flto' '-B' '/opt/my bin' '-DQ=it'\\''s' '-Bdir' '-o' 'app'").unwrap();
        assert_eq!(options, ["-O2", "-flto", "-B", "/opt/my bin", "-DQ=it's", "-Bdir", "-o", "app"]);
        let found = prefixes(&options).unwrap();
        assert_eq!(found, [std::path::PathBuf::from("/opt/my bin"), std::path::PathBuf::from("dir")]);
        assert_eq!(split("'unterminated"), None);
    }

    #[test]
    fn versions_read_from_the_wrapper_directory_and_driver() {
        let wrapper = std::path::Path::new("/usr/libexec/gcc/x86_64-linux-gnu/15/lto-wrapper");
        assert_eq!(super::wrapper_major(wrapper), Some(15));
        assert_eq!(
            super::wrapper_major(std::path::Path::new("/opt/gcc/libexec/gcc/x86_64-pc-linux-gnu/15.2.0/lto-wrapper")),
            Some(15)
        );
        assert_eq!(super::wrapper_major(std::path::Path::new("/opt/lto-wrapper")), None);
        assert_eq!(super::leading_major("14"), Some(14));
        assert_eq!(super::leading_major("13.3.0"), Some(13));
    }

    #[test]
    fn gcc_driver_plugin_options_are_accepted_and_others_decline() {
        let options: Vec<String> = [
            "/usr/libexec/gcc/x86_64-linux-gnu/13/lto-wrapper",
            "-fresolution=/tmp/cc2dlbWS.res",
            "-pass-through=-lgcc",
            "-linker-output-known",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(classify(&options), Some(Some("/usr/libexec/gcc/x86_64-linux-gnu/13/lto-wrapper")));
        assert_eq!(classify(&["-fresolution=x.res".to_owned()]), Some(None));
        assert_eq!(classify(&["-debug".to_owned()]), None);
        assert_eq!(classify(&["-save-temps".to_owned()]), None);
    }
}
