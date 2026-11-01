pub mod opening;
use anyhow::{Context, Result};
pub mod memory;
use bald_args_values::{fnv1a, parse_remap_bytes, parse_remap_bytes_for};
use std::path::{Path, PathBuf};
pub mod named;

/// ld.lld's reading of `--retain-symbols-file`: a version script exporting
/// the listed names and localizing every other symbol.
pub fn retain_symbols_version_script(names: &[Vec<u8>]) -> String {
    let quoted = names
        .iter()
        .map(|n| format!("\"{}\";", String::from_utf8_lossy(n)));
    format!("{{ global: {} local: *; }};", quoted.collect::<String>())
}

/// Read LLD line-based symbol/section lists, or GNU retain-file tokens.
pub fn read_symbol_list(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
    aux_hash: &mut u64,
    gnu_tokens: bool,
) -> Result<Vec<Vec<u8>>> {
    aux_files.push(path.into());
    let text = std::fs::read(bald_chroot::resolve(root, Path::new(path)))
        .with_context(|| format!("reading symbol list {path}"))?;
    // The null-link fast path must relink when the content changes.
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(&text);
    let space = |b: &u8| b.is_ascii_whitespace() || *b == 0x0b;
    if gnu_tokens {
        return Ok(text
            .split(space)
            .filter(|name| !name.is_empty())
            .map(<[u8]>::to_vec)
            .collect());
    }
    Ok(text
        .split(|&b| b == b'\n')
        .map(|line| {
            line.iter()
                .position(|b| !space(b))
                .map_or(&line[..0], |start| {
                    let end = line.iter().rposition(|b| !space(b)).unwrap();
                    &line[start..=end]
                })
        })
        .filter(|name| !name.is_empty() && !name.starts_with(b"#"))
        .map(<[u8]>::to_vec)
        .collect())
}

pub fn read_remap_file(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
    rules: &mut Vec<(Vec<u8>, PathBuf)>,
    aux_hash: &mut u64,
) -> Result<()> {
    read_remap_file_for(aux_files, root, path, rules, aux_hash, true)
}

fn read_remap_file_for(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
    rules: &mut Vec<(Vec<u8>, PathBuf)>,
    aux_hash: &mut u64,
    lld: bool,
) -> Result<()> {
    aux_files.push(path.into());
    let text = std::fs::read(bald_chroot::resolve(root, Path::new(path)))
        .with_context(|| format!("cannot read {path}"))?;
    *aux_hash = aux_hash.rotate_left(7) ^ fnv1a(&text);
    for line in text.split(|b| *b == b'\n') {
        if !lld {
            if let Some(rule) = gnu_remap(line)? {
                rules.push(rule);
            }
            continue;
        }
        // LLD trims ASCII separators and recognizes only whole-line comments.
        // Hashes and Unicode whitespace within a rule are filename bytes.
        let space = |b: &u8| b.is_ascii_whitespace() || *b == 0x0b;
        let start = line.iter().position(|b| !space(b)).unwrap_or(line.len());
        let end = line
            .iter()
            .rposition(|b| !space(b))
            .map_or(start, |i| i + 1);
        let line = &line[start..end];
        if !line.is_empty() && !line.starts_with(b"#") {
            rules.push(parse_remap_bytes(line)?);
        }
    }
    Ok(())
}

// GNU's file grammar reads two words separated by whitespace or a single
// equals. Further words are ignored; unlike direct rules, filenames cannot
// contain those separators. In particular a second equals yields an empty name.
fn gnu_remap(line: &[u8]) -> Result<Option<(Vec<u8>, PathBuf)>> {
    let space = |b: &u8| b.is_ascii_whitespace();
    let Some(start) = line.iter().position(|b| !space(b)) else {
        return Ok(None);
    };
    let line = &line[start..];
    if line.starts_with(b"#") {
        return Ok(None);
    }
    let separator = |b: &u8| space(b) || *b == b'=';
    let at = line
        .iter()
        .position(|b| separator(b) || *b == b'#')
        .filter(|&at| line[at] != b'#')
        .with_context(|| {
            format!(
                "malformed remap file entry: {:?}",
                String::from_utf8_lossy(line)
            )
        })?;
    let rest = &line[at + 1..];
    let start = rest
        .iter()
        .position(|b| !space(b))
        .filter(|&start| rest[start] != b'#')
        .with_context(|| {
            format!(
                "malformed remap file entry: {:?}",
                String::from_utf8_lossy(line)
            )
        })?;
    let rest = &rest[start..];
    let to = &rest[..rest
        .iter()
        .position(|b| separator(b) || *b == b'#')
        .unwrap_or(rest.len())];
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(to))
    };
    #[cfg(not(unix))]
    let path = PathBuf::from(std::str::from_utf8(to)?);
    Ok(Some((line[..at].to_vec(), path)))
}

/// Store source positions only on opt-in remapping rules.
pub fn push_remap_rule(
    rules: &mut Vec<(Vec<u8>, PathBuf, usize)>,
    text: &str,
    (position, lld): (usize, bool),
) -> Result<()> {
    let (pattern, path) = parse_remap_bytes_for(text.as_bytes(), lld)?;
    rules.push((pattern, path, position));
    Ok(())
}
pub fn read_positioned_remap_file(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
    rules: &mut Vec<(Vec<u8>, PathBuf, usize)>,
    aux_hash: &mut u64,
    (position, lld): (usize, bool),
) -> Result<()> {
    let mut parsed = Vec::new();
    read_remap_file_for(aux_files, root, path, &mut parsed, aux_hash, lld)?;
    rules.extend(
        parsed
            .into_iter()
            .map(|(pattern, path)| (pattern, path, position)),
    );
    Ok(())
}

/// INPUT opening names: GNU uses cwd/-L, LLD first tries its containing script.
pub fn script_input_path(
    root: Option<&Path>,
    script: &Path,
    input: PathBuf,
    dirs: &[PathBuf],
    lld: bool,
) -> PathBuf {
    let exists = |path: &Path| bald_chroot::resolve(root, path).is_file();
    if input.is_absolute() {
        return input;
    }
    if lld {
        let local = bald_script_text::script_parent(script).join(&input);
        if exists(&local) {
            return local;
        }
    }
    std::iter::once(input.clone())
        .chain(dirs.iter().map(|dir| dir.join(&input)))
        .find(|path| exists(path))
        .unwrap_or(input)
}
