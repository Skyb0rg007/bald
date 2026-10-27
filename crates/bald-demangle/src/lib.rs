//! Frontend symbol identities: GNU's bfd_demangle and LLVM's demangle dispatch.
mod dlang;

/// GNU strips target-label prefixes, then tries Rust before Itanium.
pub fn gnu(name: &[u8]) -> Option<String> {
    if name.starts_with(b"_Z") && !legacy_rust(name) {
        return bald_itanium_demangle::demangle(name);
    }
    let prefix = name
        .iter()
        .take_while(|&&b| matches!(b, b'.' | b'$'))
        .count();
    let input = &name[prefix..];
    let legacy = legacy_rust(input);
    let result = if input.starts_with(b"_R") || legacy {
        rust(input)
    } else {
        None
    }
    .or_else(|| bald_itanium_demangle::demangle(input))?;
    Some(prefixed(&name[..prefix], result))
}

/// LLVM tries non-Microsoft names, retries after one underscore, then MSVC.
pub fn llvm(name: &[u8]) -> Option<String> {
    if name.starts_with(b"_Z") {
        return bald_itanium_demangle::demangle_llvm(name);
    }
    non_microsoft(name, true)
        .or_else(|| non_microsoft(name.strip_prefix(b"_")?, false))
        .or_else(|| {
            if !name.starts_with(b"?") && !name.starts_with(b".?") {
                return None;
            }
            String::from_utf8(bald_msvc_demangle::demangle(name)?).ok()
        })
}

/// Append an LLVM name while reusing Microsoft's parser scratch storage.
pub fn llvm_into(name: &[u8], msvc: &mut bald_msvc_demangle::Demangler, out: &mut Vec<u8>) -> bool {
    if let Some(text) =
        non_microsoft(name, true).or_else(|| non_microsoft(name.strip_prefix(b"_")?, false))
    {
        out.extend_from_slice(text.as_bytes());
        true
    } else {
        (name.starts_with(b"?") || name.starts_with(b".?")) && msvc.demangle(name, out)
    }
}

#[inline]
fn legacy_rust(input: &[u8]) -> bool {
    input.starts_with(b"_ZN")
        && input.len() >= 20
        && input[input.len() - 20..].starts_with(b"17h")
        && input[input.len() - 17..input.len() - 1]
            .iter()
            .all(u8::is_ascii_hexdigit)
}

fn rust(name: &[u8]) -> Option<String> {
    rustc_demangle::try_demangle(std::str::from_utf8(name).ok()?)
        .ok()
        .map(|name| format!("{name:#}"))
}

fn prefixed(prefix: &[u8], text: String) -> String {
    if prefix.is_empty() {
        text
    } else {
        format!("{}{text}", String::from_utf8_lossy(prefix))
    }
}

fn non_microsoft(mut name: &[u8], leading_dot: bool) -> Option<String> {
    let dot = leading_dot && name.starts_with(b".");
    if dot {
        name = &name[1..];
    }
    let result = if name.starts_with(b"_R") {
        rust(name)
    } else if name.starts_with(b"_D") {
        dlang::demangle(name)
    } else {
        itanium(name)
    }?;
    Some(prefixed(if dot { b"." } else { b"" }, result))
}

fn itanium(mut name: &[u8]) -> Option<String> {
    let alloc = name.starts_with(b"__alloc_token_");
    if alloc {
        name = &name[14..];
        let digits = name.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits != 0 && name.get(digits) == Some(&b'_') {
            name = &name[digits + 1..];
        }
    }
    let underscores = name.iter().take_while(|&&b| b == b'_').count();
    if !(1..=4).contains(&underscores) || name.get(underscores) != Some(&b'Z') {
        return None;
    }
    let normalized = &name[underscores - 1..];
    if underscores <= 2 {
        let mut text = bald_itanium_demangle::demangle_llvm(normalized)?;
        if alloc {
            text.push_str(" (.alloc_token)");
        }
        return Some(text);
    }
    // Blocks carry an encoding and an optional decimal discriminator. LLVM
    // ignores any dot suffix after the invocation discriminator.
    let at = normalized.windows(13).position(|s| s == b"_block_invoke")?;
    let suffix = &normalized[at + 13..];
    let suffix = suffix.split(|&b| b == b'.').next()?;
    let digits = suffix.strip_prefix(b"_").unwrap_or(suffix);
    if (!suffix.is_empty() && digits.is_empty()) || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let text = bald_itanium_demangle::demangle_llvm(&normalized[..at])?;
    Some(format!("invocation function for block in {text}"))
}
