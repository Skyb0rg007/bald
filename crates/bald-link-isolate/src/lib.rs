use bald_error::ResultExt as _;
use bald_error_core::{ErrorKind, Result};
use bald_link_api::LinkOptions;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::process::{Command, Stdio};

mod child;

/// Run one library link: in a separate Bald executable when `options` asks
/// for one, otherwise `embedded`, given `argv` as the command line passes it.
/// Arguments that are not UTF-8 use the command line's typed transport;
/// ordinary arguments are borrowed as they are.
pub fn run(argv: &[&OsStr], options: &LinkOptions, embedded: impl FnOnce(&[&str]) -> Result<()>) -> Result<()> {
    run_without_env(argv, options, &[], embedded)
}

/// Run a library link with the named variables removed from an isolated child.
pub fn run_without_env(
    argv: &[&OsStr],
    options: &LinkOptions,
    removed_env: &[&str],
    embedded: impl FnOnce(&[&str]) -> Result<()>,
) -> Result<()> {
    if options.isolated_linker().is_some() {
        return link(argv, options, removed_env);
    }
    if let Some(text) = argv.iter().map(|arg| arg.to_str()).collect::<Option<Vec<&str>>>() {
        return embedded(&text);
    }
    native(argv, embedded)
}

#[cold]
fn native(argv: &[&OsStr], embedded: impl FnOnce(&[&str]) -> Result<()>) -> Result<()> {
    let text = bald_native_argv::transport(argv.iter().map(|&arg| arg.to_owned()).collect())
        .map_err(|message| bald_error::message(ErrorKind::InvalidInvocation, message))?;
    embedded(&text.iter().map(String::as_str).collect::<Vec<&str>>())
}

fn link(args: &[&OsStr], options: &LinkOptions, removed_env: &[&str]) -> Result<()> {
    let path = options.isolated_linker().ok_or_else(|| {
        bald_error::message(ErrorKind::UnsupportedFeature, "isolated linking needs a Bald executable")
    })?;
    let mut command = Command::new(path);
    for name in removed_env {
        command.env_remove(name);
    }
    if let Some(program) = options.program() {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.arg0(program);
        }
        #[cfg(not(unix))]
        if std::path::Path::new(program).file_name() != path.file_name() {
            return Err(bald_error::message(
                ErrorKind::UnsupportedFeature,
                "isolated linker program conventions must match its executable name on this platform",
            ));
        }
    }
    let mut arguments: Vec<OsString> = args.iter().map(|&arg| arg.to_owned()).collect();
    if let Some(maximum) = options.max_threads() {
        // A thread option and its value are UTF-8; others read as no option.
        let text: Vec<&str> = args.iter().map(|arg| arg.to_str().unwrap_or("")).collect();
        let maximum = requested_threads(&text).unwrap_or(maximum.get()).min(maximum.get()).max(1);
        // Insert before a positional-only tail, retaining literal input names.
        let end = arguments.iter().position(|arg| arg == "--").unwrap_or(arguments.len());
        arguments.insert(end, format!("--threads={maximum}").into());
    }
    let output = command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .output()
        .with_kind(ErrorKind::Environment)?;
    if !output.status.success() {
        return Err(child::failure(path, output.status, &output.stderr));
    }
    std::io::stderr().lock().write_all(&output.stderr).with_kind(ErrorKind::Environment)
}

fn requested_threads(args: &[&str]) -> Option<usize> {
    let count = |value: &str| {
        value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .map_or_else(|| value.parse(), |hex| usize::from_str_radix(hex, 16))
            .ok()
    };
    let mut args = args.iter().copied().take_while(|arg| *arg != "--").peekable();
    let mut requested = None;
    while let Some(arg) = args.next() {
        if arg == "--no-threads" {
            requested = Some(1);
            continue;
        }
        if arg == "--threads" {
            // GNU-style bare --threads clears an earlier limit.
            requested = args.peek().and_then(|value| count(value));
            if requested.is_some() {
                args.next();
            }
            continue;
        }
        let value = if matches!(arg, "-threads" | "--thread-count" | "-thread_count") {
            args.next()
        } else {
            arg.strip_prefix("--threads=")
                .or_else(|| arg.strip_prefix("-threads="))
                .or_else(|| arg.strip_prefix("--thread-count="))
                .or_else(|| {
                    arg.split_once(':')
                        .filter(|(flag, _)| flag.eq_ignore_ascii_case("/threads"))
                        .map(|(_, value)| value)
                })
        };
        if let Some(value) = value {
            requested = count(value);
        }
    }
    requested
}

#[cfg(test)]
mod tests {
    use super::requested_threads;

    #[test]
    fn isolation_preserves_smaller_requests_in_each_driver_syntax() {
        for args in [
            vec!["--threads=1"],
            vec!["--threads", "1"],
            vec!["--threads", "0x1"],
            vec!["--no-threads"],
            vec!["/THREADS:1"],
            vec!["-thread_count", "1"],
            vec!["--thread-count=0x1"],
        ] {
            assert_eq!(requested_threads(&args), Some(1), "{args:?}");
        }
        assert_eq!(requested_threads(&["--threads=8", "--no-threads"]), Some(1));
        assert_eq!(requested_threads(&["--threads=1", "--threads"]), None);
        assert_eq!(requested_threads(&["--", "--threads=1"]), None);
    }
}
