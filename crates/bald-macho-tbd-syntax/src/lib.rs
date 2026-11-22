//! Streaming scalar and target handling for TAPI YAML text stubs.

pub mod documents;
pub mod properties;
pub mod schema;

/// A dotted version packed into 16 major, 8 minor and 8 patch bits.
#[inline]
pub fn parse_dotted(v: &str) -> Option<u32> {
    fn component(text: &str) -> Option<u32> {
        if text.is_empty() {
            return None;
        }
        text.bytes().try_fold(0u32, |value, byte| {
            if !byte.is_ascii_digit() {
                return None;
            }
            value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))
        })
    }
    let mut it = v.split('.');
    let major = component(it.next()?)?;
    let minor = it.next().map_or(Some(0), component)?;
    let patch = it.next().map_or(Some(0), component)?;
    if it.next().is_some() || major > 0xffff || minor > 0xff || patch > 0xff {
        return None;
    }
    Some((major << 16) | (minor << 8) | patch)
}

/// The install names that top-level `install-name:` lines after the first
/// give, in order: a fast guess at the libraries a YAML stub inlines, for
/// starting on them before the stub is parsed. Not a parse: a name may be
/// in a document that does not apply, and a quoted multi-line one is missed.
pub fn guess_inlined_install_names(text: &str) -> Vec<&str> {
    (text.match_indices("\ninstall-name:"))
        .skip(1)
        .filter_map(|(at, key)| {
            let value = &text[at + key.len()..];
            let value = tbd_unquote(&value[..value.find(['\n', '\r']).unwrap_or(value.len())]);
            (!value.is_empty()).then_some(value)
        })
        .collect()
}

#[inline]
pub fn tbd_unquote(value: &str) -> &str {
    unquote(tbd_trim(value))
}

#[inline]
fn tbd_trim(value: &str) -> &str {
    // SDK symbol lists overwhelmingly have ASCII delimiters. Keep Unicode
    // trimming semantics for non-ASCII edges without decoding every ASCII name.
    let value = value.trim_ascii();
    if value.as_bytes().first().is_some_and(|b| !b.is_ascii()) || value.as_bytes().last().is_some_and(|b| !b.is_ascii())
    {
        value.trim()
    } else {
        value
    }
}

/// Version syntax permits YAML separation, never Unicode scalar content trimming.
#[inline]
pub fn parse_version(value: &str) -> Option<u32> {
    parse_dotted(unquote(value.trim_matches([' ', '\t'])))
}

#[inline]
fn unquote(value: &str) -> &str {
    value
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .or_else(|| value.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')))
        .unwrap_or(value)
}

/// A quoted YAML scalar's delimiter.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Quote {
    Single,
    Double,
}

impl Quote {
    /// Inside the scalar, at `bytes[at]`: the offset past it, and whether it
    /// closed the scalar. A backslash in a double-quoted scalar escapes the
    /// next byte; a doubled single quote stands for one.
    fn step(self, bytes: &[u8], at: usize) -> (usize, bool) {
        match (self, bytes[at]) {
            (Self::Double, b'\\') => ((at + 2).min(bytes.len()), false),
            (Self::Double, b'"') => (at + 1, true),
            (Self::Single, b'\'') if bytes.get(at + 1) == Some(&b'\'') => (at + 2, false),
            (Self::Single, b'\'') => (at + 1, true),
            (Self::Single | Self::Double, _) => (at + 1, false),
        }
    }
}

/// Where a YAML scan is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lexical {
    Plain,
    /// From a `#` to the end of its line.
    Comment,
    Quoted(Quote),
}

// Scan delimiters outside quoted YAML scalars. A doubled single quote and
// backslash-escaped double quote stay inside their scalar.
fn tbd_delimiters(text: &str, records: bool) -> impl Iterator<Item = usize> + '_ {
    let bytes = text.as_bytes();
    let carriage_returns = records && memchr::memchr(b'\r', bytes).is_some();
    let mut offset = 0;
    let mut lexical = Lexical::Plain;
    let mut depth = 0usize;
    let mut structure_at = None;
    std::iter::from_fn(move || {
        while offset < bytes.len() {
            let tail = &bytes[offset..];
            let next = if lexical == Lexical::Comment {
                memchr::memchr2(b'\n', b'\r', tail)
            } else if lexical == Lexical::Quoted(Quote::Double) {
                memchr::memchr2(b'"', b'\\', tail)
            } else if lexical == Lexical::Quoted(Quote::Single) {
                memchr::memchr(b'\'', tail)
            } else if records {
                // Retain the next structural byte across scalar delimiters
                // so repeated quotes or hashes never rescan the suffix.
                let at = match structure_at {
                    Some(at) if at >= offset => at,
                    _ => {
                        let next = memchr::memchr3(b'[', b']', b'\n', tail).unwrap_or(tail.len());
                        let next =
                            if carriage_returns { memchr::memchr(b'\r', &tail[..next]).unwrap_or(next) } else { next };
                        let at = offset + next;
                        structure_at = Some(at);
                        at
                    }
                };
                let end = (at + 1).min(bytes.len()) - offset;
                memchr::memchr3(b'\'', b'"', b'#', &tail[..end]).or_else(|| (at < bytes.len()).then_some(at - offset))
            } else {
                memchr::memchr3(b',', b'\'', b'"', tail)
            };
            let Some(next) = next else {
                offset = bytes.len();
                return None;
            };
            offset += next;
            let at = offset;
            let byte = bytes[offset];
            offset += 1;
            match lexical {
                Lexical::Comment if byte != b'\n' && byte != b'\r' => continue,
                Lexical::Quoted(quote) => {
                    let closed;
                    (offset, closed) = quote.step(bytes, at);
                    if closed {
                        lexical = Lexical::Plain;
                    }
                    continue;
                }
                Lexical::Comment | Lexical::Plain => {}
            }
            match byte {
                b'\'' => lexical = Lexical::Quoted(Quote::Single),
                b'"' => lexical = Lexical::Quoted(Quote::Double),
                b'#' if records && (at == 0 || bytes[at - 1].is_ascii_whitespace()) => {
                    lexical = Lexical::Comment;
                    return Some(at);
                }
                b'[' if records => depth += 1,
                b']' if records => depth = depth.saturating_sub(1),
                b'\n' | b'\r' if records => {
                    lexical = Lexical::Plain;
                    if byte == b'\r' && bytes.get(offset) == Some(&b'\n') {
                        offset += 1;
                    }
                    if depth == 0 {
                        return Some(at);
                    }
                }
                b',' if !records => return Some(at),
                _ => {}
            }
        }
        None
    })
}

#[inline]
pub fn tbd_list(value: &str) -> impl Iterator<Item = &str> {
    let inner = value.trim().strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).unwrap_or(value);
    let mut delimiters = tbd_delimiters(inner, false);
    let unquoted = memchr::memchr2(b'\'', b'"', inner.as_bytes()).is_none();
    let mut start = 0;
    let mut done = false;
    std::iter::from_fn(move || {
        if done {
            return None;
        }
        let end = if unquoted {
            memchr::memchr(b',', &inner.as_bytes()[start..]).map(|at| start + at)
        } else {
            delimiters.next()
        }
        .unwrap_or_else(|| {
            done = true;
            inner.len()
        });
        let item = if unquoted { tbd_trim(&inner[start..end]) } else { tbd_unquote(&inner[start..end]) };
        start = end + 1;
        Some(item)
    })
    .filter(|item| !item.is_empty())
}

fn raw_records(text: &str) -> impl Iterator<Item = std::borrow::Cow<'_, str>> {
    let mut delimiters = tbd_delimiters(text, true);
    let mut start = 0;
    let mut done = false;
    let mut filtered: Option<String> = None;
    std::iter::from_fn(move || {
        if done {
            return None;
        }
        loop {
            let end = delimiters.next().unwrap_or_else(|| {
                done = true;
                text.len()
            });
            if text.as_bytes().get(end) == Some(&b'#') {
                filtered.get_or_insert_with(String::new).push_str(&text[start..end]);
                // Keep the newline as whitespace between multiline list items.
                start = end + memchr::memchr2(b'\n', b'\r', &text.as_bytes()[end..]).unwrap_or(text.len() - end);
                continue;
            }
            let record = match filtered.take() {
                Some(mut record) => {
                    record.push_str(&text[start..end]);
                    std::borrow::Cow::Owned(record)
                }
                None => std::borrow::Cow::Borrowed(&text[start..end]),
            };
            start = end + 1;
            if text.as_bytes().get(end) == Some(&b'\r') && text.as_bytes().get(start) == Some(&b'\n') {
                start += 1;
            }
            return Some(record);
        }
    })
}

/// Collapse scalar block sequences into the same records as flow sequences.
/// Ordinary SDK flow lists remain borrowed, without building a YAML tree.
fn block_records(text: &str) -> impl Iterator<Item = std::borrow::Cow<'_, str>> {
    let mut raw = raw_records(text).peekable();
    std::iter::from_fn(move || {
        let first = raw.next()?;
        if !first.trim_end().ends_with(':') {
            return Some(first);
        }
        let indent = first.len() - first.trim_start().len();
        let scalar = |line: &str| {
            let trimmed = line.trim_start();
            if line.len() - trimmed.len() < indent {
                return false;
            }
            trimmed
                .strip_prefix("- ")
                .is_some_and(|body| body.starts_with(['\'', '"']) || (!body.contains(": ") && !body.ends_with(':')))
        };
        // Empty/comment records between a key and its block are harmless.
        while raw.peek().is_some_and(|line| line.trim().is_empty()) {
            raw.next();
        }
        if !raw.peek().is_some_and(|line| scalar(line)) {
            return Some(first);
        }
        let mut record = first.trim_end().to_owned();
        record.push_str(" [ ");
        while raw.peek().is_some_and(|line| scalar(line)) {
            let line = raw.next().unwrap();
            record.push_str(line.trim_start().strip_prefix("- ").unwrap().trim_end());
            record.push_str(", ");
            while raw.peek().is_some_and(|line| line.trim().is_empty()) {
                raw.next();
            }
        }
        record.push(']');
        Some(std::borrow::Cow::Owned(record))
    })
}

/// A qualified target also checks the platform. Legacy bare architecture
/// lists are paired with their document's separate `platform` field.
pub fn matches_target(requested: &str, candidate: &str) -> bool {
    let (arch, platform) = requested.split_once('-').unwrap_or((requested, ""));
    let (other_arch, other_platform) = candidate.split_once('-').unwrap_or((candidate, ""));
    let cpu = |arch| match arch {
        "arm64e" | "arm64e.x1" => "arm64",
        "x86_64h" => "x86_64",
        other => other,
    };
    (cpu(arch) == cpu(other_arch)) && (platform.is_empty() || other_platform.is_empty() || platform == other_platform)
}

/// Read target metadata before the other keys of a YAML export entry.
/// Canonical SDK entries start with `targets`/`archs` and pass through
/// without buffering. Other valid key orders take the small fallback.
pub fn tbd_records(text: &str) -> impl Iterator<Item = std::borrow::Cow<'_, str>> {
    let mut raw = block_records(text).peekable();
    let mut pending = std::collections::VecDeque::new();
    std::iter::from_fn(move || {
        if let Some(record) = pending.pop_front() {
            return Some(record);
        }
        let first = raw.next()?;
        let trimmed = first.trim_start();
        let metadata = |s: &str| s.starts_with("targets:") || s.starts_with("archs:");
        let Some(_) = trimmed.strip_prefix("- ").filter(|body| !metadata(body)) else {
            return Some(first);
        };
        let indent = first.len() - trimmed.len();
        let mut entry = vec![first];
        while raw.peek().is_some_and(|line| line.trim().is_empty() || line.len() - line.trim_start().len() > indent) {
            entry.push(raw.next().unwrap());
        }
        if let Some(at) = entry.iter().position(|line| metadata(line.trim_start())) {
            let target = entry.remove(at);
            pending.push_back(std::borrow::Cow::Owned(format!("{}- {}", " ".repeat(indent), target.trim_start())));
            entry[0] = std::borrow::Cow::Owned(format!(
                "{}  {}",
                " ".repeat(indent),
                entry[0].trim_start().strip_prefix("- ").unwrap()
            ));
        }
        pending.extend(entry);
        pending.pop_front()
    })
}

pub fn platform_name(platform: u32) -> &'static str {
    match platform {
        1 => "macos",
        2 => "ios",
        3 => "tvos",
        4 => "watchos",
        5 => "bridgeos",
        6 => "maccatalyst",
        7 => "ios-simulator",
        8 => "tvos-simulator",
        9 => "watchos-simulator",
        10 => "driverkit",
        11 => "xros",
        12 => "xros-simulator",
        _ => "unknown",
    }
}

/// Older TAPI documents use a platform field, with historical aliases.
pub fn matches_platform(requested: &str, candidate: &str) -> bool {
    requested == candidate
        || matches!((requested, candidate), ("macos", "macosx" | "zippered") | ("maccatalyst", "iosmac" | "zippered"))
}

/// Legacy device platforms describe simulator libraries only on Intel CPUs.
pub fn matches_legacy_platform(requested: &str, candidate: &str) -> bool {
    let Some((cpu, platform)) = requested.split_once('-') else { return true };
    let candidate = if matches!(cpu, "i386" | "x86_64" | "x86_64h") {
        match candidate {
            "ios" => "ios-simulator",
            "tvos" => "tvos-simulator",
            "watchos" => "watchos-simulator",
            other => other,
        }
    } else {
        candidate
    };
    matches_platform(platform, candidate)
}

/// An Objective-C name from a stub's objc lists, without the underscore tbd
/// v2 attached (`_NSObject`). Later versions write names bare, so a leading
/// underscore there is part of the name, as in Swift's `_TtCs12_SwiftObject`.
pub fn objc_name(name: &str, tbd_version: u32) -> &str {
    if tbd_version <= 2 { name.strip_prefix('_').unwrap_or(name) } else { name }
}
