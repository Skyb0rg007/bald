//! Build-ID option values and last-option diagnostic policy.
#![forbid(clippy::pub_use)]
use anyhow::Result;
use bald_args_elf::BuildId;
use bald_error::implementation::message as msg;

/// Parse `--build-id=<style>` and whether GNU must warn and omit the note.
pub fn parse_build_id(style: &str, lld: bool) -> Result<(Option<BuildId>, bool)> {
    let value = match style {
        "none" => None,
        "md5" => Some(BuildId::Hash(16)),
        "uuid" => {
            let mut bytes = Box::new([0; 16]);
            getrandom::fill(&mut bytes[..]).map_err(|e| msg(format!("--build-id=uuid: {e}")))?;
            Some(BuildId::Uuid(bytes))
        }
        s if s.starts_with("0x") => {
            let hex = &s[2..];
            let stripped;
            let hex = if !lld && hex.contains(['-', ':']) {
                let mut digits = String::with_capacity(hex.len());
                for byte in hex.bytes() {
                    if matches!(byte, b'-' | b':') {
                        if !digits.len().is_multiple_of(2) {
                            return Ok((None, true));
                        }
                    } else {
                        digits.push(char::from(byte));
                    }
                }
                stripped = digits;
                stripped.as_str()
            } else {
                hex
            };
            if (!lld && (hex.is_empty() || !hex.len().is_multiple_of(2)))
                || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                if !lld {
                    return Ok((None, true));
                }
                return Err(msg(format!(
                    "--build-id={s}: expected an even-length hex string"
                )));
            }
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..(i + 2).min(hex.len())], 16).unwrap())
                .collect();
            Some(BuildId::Hex(bytes))
        }
        // lld's lengths: its `tree` is sha1, and `fast` an 8-byte hash.
        "sha1" | "tree" => Some(BuildId::Hash(20)),
        "fast" => Some(BuildId::Hash(8)),
        // As mold: a real SHA-256 of the output.
        "sha256" => Some(BuildId::Hash(32)),
        _ if !lld => return Ok((None, true)),
        other => return Err(msg(format!("unknown --build-id style: {other}"))),
    };
    Ok((value, false))
}
/// Select a style now, diagnosing a rejected style only if no later one replaces it.
pub fn set_build_id(layout: &mut bald_args_state::ElfLayoutState, style: &str, lld: bool) {
    match parse_build_id(style, lld) {
        Ok((value, ignored)) => {
            layout.build_id = value;
            layout.build_id_ignored = ignored;
            layout.build_id_error = None;
        }
        Err(error) => {
            layout.build_id = None;
            layout.build_id_ignored = false;
            layout.build_id_error = Some(error);
        }
    }
}
