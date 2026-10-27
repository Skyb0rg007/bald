//! Preserve raw URI spelling and LLVM's lazy root-sequence failure boundary.
use anyhow::{Context, Result, bail, ensure};
use std::borrow::Cow;
use yaml_rust2::scanner::{Marker, Scanner, Token, TokenType};

#[derive(Clone, Copy)]
enum Kind {
    FlowMap,
    BlockMap,
    FlowSeq,
    BlockSeq,
}
impl Kind {
    fn flow(self) -> bool {
        matches!(self, Self::FlowMap | Self::FlowSeq)
    }
    fn sequence(self) -> bool {
        matches!(self, Self::FlowSeq | Self::BlockSeq)
    }
}

pub(super) fn prepare(text: &str) -> Result<Cow<'_, str>> {
    prepare_inner(text, true)
}
#[expect(clippy::wildcard_enum_match_arm)]
fn prepare_inner(text: &str, retry_indent: bool) -> Result<Cow<'_, str>> {
    // A quoted literal !< is harmless: only actual tag tokens enter the check.
    if !text.contains("!<") {
        return Ok(Cow::Borrowed(text));
    }
    let mut scanner = Scanner::new(text.chars());
    let mut content = false;
    let mut source = text.chars().enumerate();
    let mut stack: Vec<(Kind, Marker)> = Vec::new();
    let mut top_flow = false;
    let mut key = false;
    let mut roots_key = false;
    let mut roots_value = false;
    let mut roots_depth = None;
    let mut roots_flow = false;
    let mut roots_begin = 0;
    let mut root_start: Option<(Kind, Marker)> = None;
    let mut root_end = None;
    for Token(mark, token) in scanner.by_ref() {
        let start = match token {
            TokenType::FlowSequenceStart => Some(Kind::FlowSeq),
            TokenType::FlowMappingStart => Some(Kind::FlowMap),
            TokenType::BlockSequenceStart => Some(Kind::BlockSeq),
            TokenType::BlockMappingStart => Some(Kind::BlockMap),
            _ => None,
        };
        if let Some(kind) = start {
            if stack.is_empty() {
                top_flow = kind.flow();
            }
            if roots_depth == Some(stack.len()) {
                root_start = Some((kind, mark));
            }
            if stack.len() == 1 && roots_value && kind.sequence() {
                roots_depth = Some(stack.len() + 1);
                roots_flow = kind.flow();
                roots_begin = mark.index() + usize::from(roots_flow);
                roots_value = false;
            }
            stack.push((kind, mark));
            ensure!(
                stack.len() <= 1024,
                "Invalid vfs overlay: YAML nesting exceeds 1024 containers"
            );
        }
        match token {
            TokenType::StreamStart(_)
            | TokenType::VersionDirective(..)
            | TokenType::TagDirective(..) => continue,
            TokenType::DocumentStart if !content => continue,
            TokenType::DocumentStart | TokenType::DocumentEnd | TokenType::StreamEnd => break,
            TokenType::Key if stack.len() == 1 => key = true,
            TokenType::Scalar(_, ref name) if stack.len() == 1 && key => {
                roots_key = name == "roots";
                key = false;
            }
            TokenType::Value if stack.len() == 1 => roots_value = roots_key,
            TokenType::Scalar(..) | TokenType::Alias(_) if roots_depth == Some(stack.len()) => {
                // A previously published scalar/alias root is already a schema
                // error; a later malformed tag must not erase it from the prefix.
                bail!("Invalid vfs overlay: expected root mapping");
            }
            TokenType::FlowSequenceEnd | TokenType::FlowMappingEnd | TokenType::BlockEnd => {
                if roots_depth == Some(stack.len().saturating_sub(1)) {
                    root_end =
                        Some(mark.index() + usize::from(!matches!(token, TokenType::BlockEnd)));
                    root_start = None;
                }
                if roots_depth == Some(stack.len()) {
                    roots_depth = None;
                }
                stack.pop();
            }
            TokenType::Tag(handle, _) if handle.is_empty() => {
                // Markers count characters. Advance once across all actual tags.
                let start = source.find(|(at, _)| *at == mark.index());
                if start.is_some_and(|(_, c)| c == '!')
                    && source.next().is_some_and(|(_, c)| c == '<')
                {
                    // LLVM's raw URI lexer accepts letters and punctuation,
                    // but not decimal digits, including those inside %HH.
                    let valid = source
                        .by_ref()
                        .take_while(|&(_, c)| c != '>')
                        .all(|(_, c)| {
                            c.is_ascii_alphabetic() || "-#;/?:@&=+$,_.!~*'()[]%".contains(c)
                        });
                    if !valid {
                        let unopened = roots_depth == Some(stack.len()) && root_start.is_none();
                        let same_line_flow = root_start.is_some_and(|(kind, start)| {
                            kind.flow() && start.line() == mark.line()
                        });
                        ensure!(
                            unopened || same_line_flow,
                            "Invalid vfs overlay: unsupported verbatim YAML tag URI"
                        );
                        // LLVM's lazy sequence reader has not published this
                        // same-line flow entry. Only completed roots survive;
                        // neither later roots nor later configuration is read.
                        let end = root_end.unwrap_or(roots_begin);
                        let byte = text
                            .char_indices()
                            .nth(end)
                            .map_or(text.len(), |(at, _)| at);
                        let mut prefix = if roots_flow {
                            // LLVM also permits flow entries at column zero.
                            // Indent continuation lines in the retained flow
                            // value so yaml-rust2 can consume the same prefix.
                            let begin = text
                                .char_indices()
                                .nth(roots_begin)
                                .map_or(text.len(), |(at, _)| at);
                            let mut prefix = text[..begin].to_owned();
                            prefix.push_str(&text[begin..byte].replace('\n', "\n "));
                            prefix
                        } else {
                            text[..byte].to_owned()
                        };
                        if roots_flow {
                            prefix.push(']');
                        } else if root_end.is_none() {
                            prefix.push_str("[]");
                        }
                        if top_flow {
                            prefix.push('}');
                        }
                        prefix.push('\n');
                        return Ok(Cow::Owned(prefix));
                    }
                }
            }
            _ => {}
        }
        content = true;
    }
    if let Some(error) = scanner.get_error() {
        if retry_indent
            && roots_flow
            && roots_depth.is_some()
            && error.info().contains("invalid indentation")
        {
            // LLVM can reach a malformed later tag through unindented flow
            // entries. Retry only this rare lexical pass; use the normalized
            // source solely when it proves a root-prefix truncation boundary.
            let begin = text
                .char_indices()
                .nth(roots_begin)
                .map_or(text.len(), |(at, _)| at);
            let normalized = format!("{}{}", &text[..begin], text[begin..].replace('\n', "\n "));
            if let Cow::Owned(prefix) = prepare_inner(&normalized, false)? {
                return Ok(Cow::Owned(prefix));
            }
        }
        return Err(error).context("Invalid vfs overlay YAML");
    }
    Ok(Cow::Borrowed(text))
}
