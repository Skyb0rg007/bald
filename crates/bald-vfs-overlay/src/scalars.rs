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
}

impl MarkedEventReceiver for Scalars {
    fn on_event(&mut self, event: Event, mark: Marker) {
        self.aliases |= matches!(event, Event::Alias(_));
        let event = match event {
            Event::Scalar(text, _, anchor, _) => {
                Event::Scalar(text, TScalarStyle::DoubleQuoted, anchor, None)
            }
            Event::DocumentEnd => {
                self.documents += 1;
                Event::DocumentEnd
            }
            other => other,
        };
        self.loader.on_event(event, mark);
    }
}

pub(super) fn load(text: &str) -> Result<YamlLoader> {
    let mut receiver = Scalars::default();
    Parser::new(text.chars())
        .load(&mut receiver, false)
        .context("Invalid vfs overlay YAML")?;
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

// A normalized lookup cannot escape back into an enclosing directory node.
pub(super) fn contained(path: &std::path::Path) -> bool {
    use std::path::Component;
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
