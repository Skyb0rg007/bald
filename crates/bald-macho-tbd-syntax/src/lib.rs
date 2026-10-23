//! Streaming scalar and target handling for TAPI YAML text stubs.

#[inline]
pub fn tbd_unquote(value: &str) -> &str {
    // SDK symbol lists overwhelmingly have ASCII delimiters. Keep Unicode
    // trimming semantics for non-ASCII edges without decoding every ASCII name.
    let value = value.trim_ascii();
    let value = if value.as_bytes().first().is_some_and(|b| !b.is_ascii())
        || value.as_bytes().last().is_some_and(|b| !b.is_ascii())
    {
        value.trim()
    } else {
        value
    };
    value
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .or_else(|| {
            value
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
        })
        .unwrap_or(value)
}

// Scan delimiters outside quoted YAML scalars. A doubled single quote and
// backslash-escaped double quote stay inside their scalar.
fn tbd_delimiters(text: &str, records: bool) -> impl Iterator<Item = usize> + '_ {
    let bytes = text.as_bytes();
    let mut offset = 0;
    let mut quote = 0;
    let mut depth = 0usize;
    let mut comment = false;
    let mut structure_at = None;
    std::iter::from_fn(move || {
        while offset < bytes.len() {
            let tail = &bytes[offset..];
            let next = if comment {
                memchr::memchr(b'\n', tail)
            } else if quote == b'"' {
                memchr::memchr2(b'"', b'\\', tail)
            } else if quote == b'\'' {
                memchr::memchr(b'\'', tail)
            } else if records {
                // Retain the next structural byte across scalar delimiters
                // so repeated quotes or hashes never rescan the suffix.
                let at = match structure_at {
                    Some(at) if at >= offset => at,
                    _ => {
                        let at =
                            offset + memchr::memchr3(b'[', b']', b'\n', tail).unwrap_or(tail.len());
                        structure_at = Some(at);
                        at
                    }
                };
                let end = (at + 1).min(bytes.len()) - offset;
                memchr::memchr3(b'\'', b'"', b'#', &tail[..end])
                    .or_else(|| (at < bytes.len()).then_some(at - offset))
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
            if comment && byte != b'\n' {
                continue;
            }
            if quote != 0 {
                if quote == b'"' && byte == b'\\' {
                    offset = (offset + 1).min(bytes.len());
                } else if byte == quote {
                    if quote == b'\'' && bytes.get(offset) == Some(&quote) {
                        offset += 1;
                    } else {
                        quote = 0;
                    }
                }
                continue;
            }
            match byte {
                b'\'' | b'"' => quote = byte,
                b'#' if records && (at == 0 || bytes[at - 1].is_ascii_whitespace()) => {
                    comment = true;
                    return Some(at);
                }
                b'[' if records => depth += 1,
                b']' if records => depth = depth.saturating_sub(1),
                b'\n' if records => {
                    comment = false;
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
    let inner = value
        .trim()
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(value);
    let mut delimiters = tbd_delimiters(inner, false);
    let unquoted = memchr::memchr2(b'\'', b'"', inner.as_bytes()).is_none();
    let mut plain = inner.split(',');
    let mut start = 0;
    let mut done = false;
    std::iter::from_fn(move || {
        if unquoted {
            return plain.next().map(tbd_unquote);
        }
        if done {
            return None;
        }
        let end = delimiters.next().unwrap_or_else(|| {
            done = true;
            inner.len()
        });
        let item = tbd_unquote(&inner[start..end]);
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
                filtered
                    .get_or_insert_with(String::new)
                    .push_str(&text[start..end]);
                // Keep the newline as whitespace between multiline list items.
                start = end
                    + memchr::memchr(b'\n', &text.as_bytes()[end..]).unwrap_or(text.len() - end);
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
            trimmed.strip_prefix("- ").is_some_and(|body| {
                body.starts_with(['\'', '"']) || (!body.contains(": ") && !body.ends_with(':'))
            })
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
    (arch == other_arch || (arch == "arm64" && other_arch == "arm64e"))
        && (platform.is_empty() || other_platform.is_empty() || platform == other_platform)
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
        while raw.peek().is_some_and(|line| {
            line.trim().is_empty() || line.len() - line.trim_start().len() > indent
        }) {
            entry.push(raw.next().unwrap());
        }
        if let Some(at) = entry.iter().position(|line| metadata(line.trim_start())) {
            let target = entry.remove(at);
            pending.push_back(std::borrow::Cow::Owned(format!(
                "{}- {}",
                " ".repeat(indent),
                target.trim_start()
            )));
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
    let requested = requested.strip_suffix("-simulator").unwrap_or(requested);
    requested == candidate
        || matches!(
            (requested, candidate),
            ("macos", "macosx" | "zippered") | ("maccatalyst", "iosmac" | "zippered")
        )
}
