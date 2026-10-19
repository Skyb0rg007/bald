/// An unsigned integer as LLVM's `getAsInteger` with radix 0 reads one:
/// decimal, `0x` hex, `0b` binary, or octal after `0o` or a leading `0`.
fn llvm_integer(text: &str) -> Option<u64> {
    let (digits, radix) = if let Some(hex) = text.strip_prefix("0x").or(text.strip_prefix("0X")) {
        (hex, 16)
    } else if let Some(binary) = text.strip_prefix("0b").or(text.strip_prefix("0B")) {
        (binary, 2)
    } else if let Some(octal) = text.strip_prefix("0o") {
        (octal, 8)
    } else if text.len() > 1 && text.starts_with('0') {
        (&text[1..], 8)
    } else {
        (text, 10)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

/// Validate entries from LLVM's `parseCachePruningPolicy`.
/// Callers choose whether empty entries in their option spelling are ignored.
pub fn check<'a>(entries: impl IntoIterator<Item = &'a str>) -> std::result::Result<(), String> {
    let integer = |text: &str| {
        llvm_integer(text)
            .map(|_| ())
            .ok_or(format!("'{text}' not an integer"))
    };
    for pair in entries {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "prune_interval" | "prune_after" => {
                let Some(last) = value.chars().last() else {
                    return Err("Duration must not be empty".into());
                };
                integer(&value[..value.len() - last.len_utf8()])?;
                if !matches!(last, 's' | 'm' | 'h') {
                    return Err(format!("'{value}' must end with one of 's', 'm' or 'h'"));
                }
            }
            "cache_size" => {
                let Some(size) = value.strip_suffix('%') else {
                    return Err(format!("'{value}' must be a percentage"));
                };
                integer(size)?;
                if llvm_integer(size).is_some_and(|size| size > 100) {
                    return Err(format!("'{size}' must be between 0 and 100"));
                }
            }
            "cache_size_bytes" => integer(
                value
                    .strip_suffix(['k', 'K', 'm', 'M', 'g', 'G'])
                    .unwrap_or(value),
            )?,
            "cache_size_files" => integer(value)?,
            _ => return Err(format!("Unknown key: '{key}'")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check;

    #[test]
    fn integer_values_follow_llvm_radix_and_overflow_rules() {
        for value in [
            "0",
            "017",
            "0xFF",
            "0Xff",
            "0b11",
            "0B11",
            "0o17",
            "18446744073709551615",
        ] {
            let entry = format!("cache_size_files={value}");
            assert!(check([entry.as_str()]).is_ok(), "{entry}");
        }
        for value in [
            "",
            "0x",
            "0b",
            "08",
            "-1",
            "+1",
            "1_0",
            "18446744073709551616",
            "é",
        ] {
            let entry = format!("cache_size_files={value}");
            assert_eq!(
                check([entry.as_str()]).unwrap_err(),
                format!("'{value}' not an integer")
            );
        }
    }
}
