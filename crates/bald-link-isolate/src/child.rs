use bald_error_core::{ErrorKind, Result};
use std::path::Path;
use std::process::ExitStatus;

pub(crate) fn result(linker: &Path, status: ExitStatus, path: &Path) -> Result<()> {
    if let Ok(bytes) = std::fs::read(path)
        && let Some((code, message)) = decode(&bytes)
    {
        if status.success() {
            if code == b"ok" && message.is_empty() {
                return Ok(());
            }
        } else if let Some(kind) = kind(code) {
            return Err(bald_error::message_bytes(kind, "", message));
        }
    }
    // Rust uses 101 for an uncaught panic.
    let kind = if status.code() == Some(101) { ErrorKind::InternalInvariant } else { ErrorKind::Environment };
    Err(bald_error::message(
        kind,
        format!("isolated linker {} exited ({status}) without a valid result", linker.display()),
    ))
}

fn decode(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let payload = bytes.strip_prefix(bald_env::isolated::RESULT_HEADER)?;
    let separator = payload.iter().position(|&byte| byte == 0)?;
    let (length, message) = payload[separator + 1..].split_first_chunk::<8>()?;
    (u64::from_le_bytes(*length) == message.len() as u64).then_some((&payload[..separator], message))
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
    use super::{decode, kind};
    use bald_error_core::ErrorKind;

    #[test]
    fn every_error_kind_round_trips_with_raw_message_bytes() {
        for expected in [
            ErrorKind::InvalidInvocation,
            ErrorKind::InvalidInput,
            ErrorKind::SymbolResolution,
            ErrorKind::FatalWarnings,
            ErrorKind::UnsupportedFeature,
            ErrorKind::Environment,
            ErrorKind::InternalInvariant,
            ErrorKind::Cancelled,
        ] {
            let bytes =
                [bald_env::isolated::RESULT_HEADER, expected.code().as_bytes(), b"\0", &3u64.to_le_bytes(), b"a\n\xff"]
                    .concat();
            let (code, message) = decode(&bytes).unwrap();
            assert_eq!(kind(code), Some(expected));
            assert_eq!(message, b"a\n\xff");
            assert!(decode(&bytes[..bytes.len() - 1]).is_none());
        }
        assert!(decode(b"bald: error[invalid-input]:").is_none());
        assert!(decode(b"bald-link-result\0ok").is_none());
    }
}
