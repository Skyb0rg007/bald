//! The error an isolated link's child process reported.
//!
//! The child prints its error as the CLI does, `name: error[code]: message`,
//! where the message may span lines and a `name: note: ...` line may follow.
//! Codes are stable, so the parent reads the kind back from the code.

use bald_error_core::{Error, ErrorKind};
use std::io::Write;
use std::path::Path;
use std::process::ExitStatus;

const COLOR_START: &[u8] = b"\x1b[1;31m";
const COLOR_END: &[u8] = b"\x1b[0m";

/// Print the child's diagnostics, as an in-process link prints them, and
/// return its error.
#[cold]
pub(crate) fn failure(path: &Path, status: ExitStatus, stderr: &[u8]) -> Error {
    if let Some(report) = reported(stderr) {
        let mut out = std::io::stderr().lock();
        let _ = out.write_all(&stderr[..report.start]);
        let _ = out.write_all(&stderr[report.note..]);
        return bald_error::message_bytes(report.kind, "", report.message);
    }
    // The CLI prints no summary only when --fatal-warnings failed the link.
    if status.code() == Some(1) && !stderr.is_empty() {
        let _ = std::io::stderr().lock().write_all(stderr);
        return bald_error::fatal_warnings();
    }
    // Rust exits with 101 after a panic, which is a Bald bug.
    let kind = if status.code() == Some(101) { ErrorKind::InternalInvariant } else { ErrorKind::Environment };
    let stderr = String::from_utf8_lossy(stderr);
    bald_error::message(kind, format!("isolated linker {} failed ({status}): {stderr}", path.display()))
}

#[derive(Debug, PartialEq)]
struct Report<'a> {
    kind: ErrorKind,
    /// Where the error line starts.
    start: usize,
    /// Where a trailing note starts, or the end of stderr.
    note: usize,
    message: &'a [u8],
}

fn reported(stderr: &[u8]) -> Option<Report<'_>> {
    let mut found = None;
    let mut start = 0;
    while start < stderr.len() {
        let end = stderr[start..].iter().position(|&byte| byte == b'\n').map_or(stderr.len(), |at| start + at + 1);
        if let Some((name, kind, message_start)) = error_line(&stderr[start..end]) {
            found = Some((name, kind, start, start + message_start));
        }
        start = end;
    }
    let (name, kind, start, message_start) = found?;
    let mut note_prefix = name.to_vec();
    note_prefix.extend_from_slice(b": ");
    let note = (message_start..stderr.len())
        .filter(|&at| stderr[at - 1] == b'\n')
        .find(|&at| stderr[at..].starts_with(&note_prefix) && is_note(&stderr[at + note_prefix.len()..]))
        .unwrap_or(stderr.len());
    let message = stderr[message_start..note].strip_suffix(b"\n").unwrap_or(&stderr[message_start..note]);
    Some(Report { kind, start, note, message })
}

/// For `name: error[code]: message`, the name, the kind and where the message
/// starts. Diagnostics the link printed as it went say `error:` without a code.
fn error_line(line: &[u8]) -> Option<(&[u8], ErrorKind, usize)> {
    let colon = line.iter().position(|&byte| byte == b':')?;
    let name = &line[..colon];
    if name.is_empty() || name.contains(&b' ') {
        return None;
    }
    let rest = line[colon..].strip_prefix(b": ")?;
    let colored = rest.starts_with(COLOR_START);
    let rest = if colored { &rest[COLOR_START.len()..] } else { rest };
    let rest = rest.strip_prefix(b"error[")?;
    let close = rest.iter().position(|&byte| byte == b']')?;
    let kind = kind(&rest[..close])?;
    let mut after = rest[close + 1..].strip_prefix(b":")?;
    if colored {
        after = after.strip_prefix(COLOR_END)?;
    }
    after = after.strip_prefix(b" ")?;
    Some((name, kind, line.len() - after.len()))
}

fn is_note(rest: &[u8]) -> bool {
    rest.strip_prefix(b"\x1b[1;36m").unwrap_or(rest).starts_with(b"note:")
}

fn kind(code: &[u8]) -> Option<ErrorKind> {
    Some(match code {
        b"invalid-invocation" => ErrorKind::InvalidInvocation,
        b"invalid-input" => ErrorKind::InvalidInput,
        b"symbol-resolution" => ErrorKind::SymbolResolution,
        b"fatal-warnings" => ErrorKind::FatalWarnings,
        b"unsupported-feature" => ErrorKind::UnsupportedFeature,
        b"environment" => ErrorKind::Environment,
        b"internal-invariant" => ErrorKind::InternalInvariant,
        b"cancelled" => ErrorKind::Cancelled,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{kind, reported};
    use bald_error_core::ErrorKind;

    #[test]
    fn every_code_reads_back_as_its_kind() {
        for each in [
            ErrorKind::InvalidInvocation,
            ErrorKind::InvalidInput,
            ErrorKind::SymbolResolution,
            ErrorKind::FatalWarnings,
            ErrorKind::UnsupportedFeature,
            ErrorKind::Environment,
            ErrorKind::InternalInvariant,
            ErrorKind::Cancelled,
        ] {
            assert_eq!(kind(each.code().as_bytes()), Some(each));
        }
        assert_eq!(kind(b"error"), None);
    }

    #[test]
    fn the_last_error_line_is_the_report() {
        let stderr = b"bald: warning: w\nbald: error: x\nbald: error[symbol-resolution]: undefined symbol: f\n>>> referenced by a.o\nbald: note: see --help\n";
        let report = reported(stderr).unwrap();
        assert_eq!(report.kind, ErrorKind::SymbolResolution);
        assert_eq!(report.message, b"undefined symbol: f\n>>> referenced by a.o");
        assert_eq!(&stderr[..report.start], b"bald: warning: w\nbald: error: x\n");
        assert_eq!(&stderr[report.note..], b"bald: note: see --help\n");
    }

    #[test]
    fn colored_reports_and_other_frontend_names() {
        let stderr = b"ld64.lld: \x1b[1;31merror[invalid-input]:\x1b[0m a.o: bad\n";
        let report = reported(stderr).unwrap();
        assert_eq!(
            (report.kind, report.start, report.note, report.message),
            (ErrorKind::InvalidInput, 0, stderr.len(), &b"a.o: bad"[..])
        );
    }

    #[test]
    fn text_that_only_looks_like_a_report_is_not_one() {
        assert_eq!(reported(b"bald: error: no code\n"), None);
        assert_eq!(reported(b"bald: error[no-such-kind]: x\n"), None);
        assert_eq!(reported(b"a b: error[environment]: x\n"), None);
        assert_eq!(reported(b"  error[environment]: x\n"), None);
    }
}
