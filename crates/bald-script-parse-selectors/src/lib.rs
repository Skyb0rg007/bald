//! Selector group boundaries and exclusion scope, separate from expressions.
use bald_script_file_match::FilePattern;
use bald_script_name::Name;
use bald_script_parse_state::{Parser, Result};
use bald_script_sections::InputSpec;

pub struct SortPattern {
    pub name: Name,
    pub exclude: Vec<FilePattern>,
    pub start: bool,
}

pub fn take_exclusions(exclude: &mut Vec<FilePattern>, lld: bool) -> Vec<FilePattern> {
    if lld {
        exclude.clone()
    } else {
        std::mem::take(exclude)
    }
}

pub fn record_group(spec: &mut InputSpec, start: &mut usize, lld: bool) {
    let end = spec.sections.len();
    if lld && end > *start + 1 {
        spec.file.scopes_mut().add_group(*start, end);
    }
    *start = end;
}

fn is_sort_keyword(word: &str) -> bool {
    matches!(
        word,
        "SORT"
            | "SORT_BY_NAME"
            | "SORT_BY_ALIGNMENT"
            | "SORT_BY_INIT_PRIORITY"
            | "SORT_NONE"
            | "REVERSE"
    )
}

pub fn exclusions(p: &mut Parser<'_>) -> Result<Vec<FilePattern>> {
    p.expect("(")?;
    let mut exclude = Vec::new();
    loop {
        p.skip_ws();
        if p.eat(")") {
            return Ok(exclude);
        }
        if !p.eat(",") {
            let quoted = p.peek() == Some(b'"');
            let bytes = p.wild_bytes()?;
            exclude.push(FilePattern::parse_exclusion(&bytes, p.st.lld, quoted)?);
        }
    }
}

pub fn sort_group(p: &mut Parser<'_>, outer: String) -> Result<SortGroup> {
    let mut chain = vec![outer];
    p.expect("(")?;
    let mut depth = 1usize;
    let mut names = Vec::new();
    let mut exclude = Vec::new();
    let mut closed_inner = false;
    let mut start = true;
    let mut pending_exclusion = false;
    loop {
        p.skip_ws();
        if p.eat(")") {
            depth -= 1;
            if depth == 0 {
                if pending_exclusion {
                    return Err(
                        format!("EXCLUDE_FILE without a pattern after it {}", p.here()).into(),
                    );
                }
                return Ok((chain, names));
            }
            closed_inner = true;
            continue;
        }
        if closed_inner {
            return Err("patterns after a nested sort are not permitted".into());
        }
        if p.eat(",") {
            continue;
        }
        let quoted = p.peek() == Some(b'"');
        let word = p.word_bytes()?;
        if !quoted && word == "EXCLUDE_FILE" {
            if pending_exclusion {
                return Err("EXCLUDE_FILE requires a section pattern".into());
            }
            exclude = exclusions(p)?;
            pending_exclusion = true;
            start = true;
            continue;
        }
        if !quoted
            && is_sort_keyword(std::str::from_utf8(&word).unwrap_or(""))
            && p.peek() == Some(b'(')
        {
            if !names.is_empty() || !exclude.is_empty() || pending_exclusion {
                return Err(format!("`{word}(` after a pattern {}", p.here()).into());
            }
            p.expect("(")?;
            depth += 1;
            chain.push(std::str::from_utf8(&word).unwrap().to_owned());
            continue;
        }
        names.push(SortPattern {
            name: word,
            exclude: take_exclusions(&mut exclude, p.st.lld),
            start,
        });
        start = false;
        pending_exclusion = false;
    }
}

pub type SortGroup = (Vec<String>, Vec<SortPattern>);
