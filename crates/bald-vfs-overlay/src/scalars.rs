//! LLVM's VFS schema converts scalar text itself, without YAML implicit typing.
use anyhow::{Context, Result, ensure};
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::{Marker, TScalarStyle};
use yaml_rust2::yaml::YamlLoader;

#[derive(Default)]
struct Scalars {
    loader: YamlLoader,
    documents: usize,
    aliases: bool,
    verbatim_tags: bool,
}

impl MarkedEventReceiver for Scalars {
    #[inline(always)]
    fn on_event(&mut self, mut event: Event, mark: Marker) {
        let tag = match &event {
            Event::Scalar(_, _, _, tag)
            | Event::SequenceStart(_, tag)
            | Event::MappingStart(_, tag) => tag.as_ref(),
            _ => None,
        };
        self.verbatim_tags |= tag.is_some_and(|tag| tag.handle.is_empty() && tag.suffix != "!");
        match &mut event {
            Event::Scalar(_, style, _, _) if *style == TScalarStyle::Plain => {
                *style = TScalarStyle::DoubleQuoted;
            }
            Event::Alias(_) => self.aliases = true,
            Event::DocumentEnd => self.documents += 1,
            _ => {}
        }
        self.loader.on_event(event, mark);
    }
}

pub(super) fn load(text: &str) -> Result<YamlLoader> {
    let mut receiver = Scalars::default();
    // Iterate parser events: Parser::load recursively traverses containers.
    let mut parser = Parser::new(text.chars());
    let mut depth = 0usize;
    loop {
        let (event, mark) = parser.next_token().context("Invalid vfs overlay YAML")?;
        match &event {
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                depth += 1;
                ensure!(
                    depth <= 1024,
                    "Invalid vfs overlay: YAML nesting exceeds 1024 containers"
                );
            }
            Event::SequenceEnd | Event::MappingEnd => depth -= 1,
            Event::StreamEnd => break,
            _ => {}
        }
        let document_end = event == Event::DocumentEnd;
        receiver.on_event(event, mark);
        if document_end {
            break;
        }
    }
    ensure!(
        !receiver.verbatim_tags,
        "Invalid vfs overlay: verbatim YAML tags are unsupported"
    );
    ensure!(
        !receiver.aliases,
        "Invalid vfs overlay: aliases are unsupported"
    );
    // YamlLoader stops publishing documents after a tree-construction error
    // (duplicate keys, invalid aliases). Never accept its partial output.
    ensure!(
        receiver.loader.documents().len() == receiver.documents,
        "Invalid vfs overlay YAML tree"
    );
    Ok(receiver.loader)
}

pub(super) fn version(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    !digits.is_empty() && digits.bytes().all(|b| b == b'0')
}

pub(super) fn before_roots(doc: &yaml_rust2::yaml::Yaml, key: &str) -> bool {
    doc.as_hash()
        .unwrap()
        .keys()
        .take_while(|key| key.as_str() != Some("roots"))
        .any(|field| field.as_str() == Some(key))
}

// LLVM recognizes Windows absolute root styles even on Unix hosts. Keeping
// their spelling separate prevents a cwd-prefixed native lookalike matching.
pub(super) fn foreign_absolute(path: &std::path::Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\'))
        || bytes.starts_with(b"\\\\")
}

// A normalized lookup cannot escape back into an enclosing directory node.
pub(super) fn contained(path: &std::path::Path) -> bool {
    use std::path::Component;
    let name = path.as_os_str().as_encoded_bytes();
    // Ordinary child basenames cannot change directory ownership.
    if !name.iter().any(|b| matches!(b, b'/' | b'\\' | b':')) {
        return name != b"..";
    }
    let mut depth = 0;
    for component in path.components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => return false,
        }
    }
    true
}
