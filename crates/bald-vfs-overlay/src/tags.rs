//! Preserve the raw URI spelling when checking LLVM's verbatim-tag lexer.
use anyhow::{Context, Result, ensure};
use yaml_rust2::scanner::{Scanner, Token, TokenType};

pub(super) fn validate(text: &str) -> Result<()> {
    // Ordinary overlays require no extra tokenization. A quoted literal !< is
    // harmless: only actual tag tokens enter the raw-URI check below.
    if !text.contains("!<") {
        return Ok(());
    }
    let mut scanner = Scanner::new(text.chars());
    let mut content = false;
    let mut depth = 0usize;
    let mut source = text.chars().enumerate();
    for Token(mark, token) in scanner.by_ref() {
        match token {
            TokenType::StreamStart(_)
            | TokenType::VersionDirective(..)
            | TokenType::TagDirective(..) => continue,
            TokenType::DocumentStart if !content => continue,
            TokenType::DocumentStart | TokenType::DocumentEnd | TokenType::StreamEnd => break,
            TokenType::FlowSequenceStart
            | TokenType::FlowMappingStart
            | TokenType::BlockSequenceStart
            | TokenType::BlockMappingStart => {
                depth += 1;
                ensure!(
                    depth <= 1024,
                    "Invalid vfs overlay: YAML nesting exceeds 1024 containers"
                );
            }
            TokenType::FlowSequenceEnd | TokenType::FlowMappingEnd | TokenType::BlockEnd => {
                depth = depth.saturating_sub(1);
            }
            TokenType::Tag(handle, _) if handle.is_empty() => {
                // Token markers count source characters, not UTF-8 bytes. Walk
                // forward once across all tags rather than rescanning prefixes.
                let start = source.find(|(at, _)| *at == mark.index());
                if start.is_some_and(|(_, c)| c == '!')
                    && source.next().is_some_and(|(_, c)| c == '<')
                {
                    // LLVM's scan_ns_uri_char accepts ASCII letters and this
                    // punctuation, but not literal decimal digits. Check raw
                    // escapes too: yaml-rust2 decodes %HH before publishing tags.
                    let valid = source
                        .by_ref()
                        .take_while(|&(_, c)| c != '>')
                        .all(|(_, c)| {
                            c.is_ascii_alphabetic() || "-#;/?:@&=+$,_.!~*'()[]%".contains(c)
                        });
                    ensure!(
                        valid,
                        "Invalid vfs overlay: unsupported verbatim YAML tag URI"
                    );
                }
            }
            _ => {}
        }
        content = true;
    }
    if let Some(error) = scanner.get_error() {
        return Err(error).context("Invalid vfs overlay YAML");
    }
    Ok(())
}
