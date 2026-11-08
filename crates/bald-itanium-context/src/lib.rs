//! LLVM template levels, synthetic parameters, and constraint identities.
use bald_itanium_demangle_ast::{Id, Kind, Text, Tree};
#[derive(Default)]
pub struct Context {
    pub levels: Vec<Option<Vec<Id>>>,
    pub lambda: Option<usize>,
    pub incomplete: bool,
    pub forward: bool,
    pub forward_refs: Vec<Id>,
    synthetic: [u32; 3],
}
impl Context {
    pub fn tag(&mut self) {
        self.levels.clear();
        self.levels.push(Some(Vec::new()));
    }
    pub fn push(&mut self, tree: &mut Tree<'_>, mut id: Id) {
        if tree.kind(id) == Kind::TemplateArgList {
            id = tree.add(Kind::ParameterPack, Some(id), None);
        }
        if let Some(Some(params)) = self.levels.first_mut() {
            params.push(id);
        }
    }
    #[expect(clippy::wildcard_enum_match_arm)]
    pub fn synthetic(&mut self, tree: &mut Tree<'_>, kind: Kind, register: bool) -> Id {
        let (slot, prefix) = match kind {
            Kind::TemplateTypeParm => (0, "$T"),
            Kind::TemplateNonTypeParm => (1, "$N"),
            _ => (2, "$TT"),
        };
        let index = self.synthetic[slot];
        self.synthetic[slot] += 1;
        let id = tree.numbered(Kind::SyntheticParam, None, i64::from(index));
        tree.node_mut(id).text = Text::Static(prefix);
        if register && let Some(Some(params)) = self.levels.last_mut() {
            params.push(id);
        }
        id
    }
    pub fn resolve_forward(&self, tree: &mut Tree<'_>, begin: usize) -> Option<()> {
        for &id in &self.forward_refs[begin..] {
            let index = usize::try_from(tree.node(id).num).ok()?;
            let arg = *self.levels.first()?.as_ref()?.get(index)?;
            if arg == id {
                return None;
            }
            *tree.node_mut(id) = *tree.node(arg);
        }
        Some(())
    }
    pub fn resolve(&mut self, tree: &mut Tree<'_>, start: usize, end: usize, level: usize, index: usize) -> Option<Id> {
        if self.incomplete {
            return Some(tree.name_from(start, end - start - 1));
        }
        if self.forward && level == 0 {
            let id = tree.numbered(Kind::TemplateParam, None, index as i64);
            self.forward_refs.push(id);
            return Some(id);
        }
        if let Some(Some(params)) = self.levels.get(level)
            && let Some(&id) = params.get(index)
        {
            return Some(id);
        }
        if self.lambda == Some(level) && level <= self.levels.len() {
            if level == self.levels.len() {
                self.levels.push(None);
            }
            return Some(tree.static_name(Kind::Name, "auto"));
        }
        None
    }
}

/// Decode the numbered substitution after `S`, including its underscore.
pub fn substitution_number(input: &[u8]) -> Option<(usize, usize)> {
    if input.first() == Some(&b'_') {
        return Some((0, 1));
    }
    let mut value = 0usize;
    for (at, &b) in input.iter().enumerate() {
        if b == b'_' {
            return Some((value.checked_add(1)?, at + 1));
        }
        let digit = match b {
            b'0'..=b'9' => b - b'0',
            b'A'..=b'Z' => b - b'A' + 10,
            _ => return None,
        };
        value = value.checked_mul(36)?.checked_add(usize::from(digit))?;
    }
    None
}

/// Decimal grammar number, including libiberty's optional negative sign.
#[inline]
pub fn number(input: &[u8], pos: &mut usize) -> Option<i64> {
    let negative = input.get(*pos) == Some(&b'n');
    *pos += usize::from(negative);
    let mut value = 0i64;
    while let Some(&digit) = input.get(*pos).filter(|c| c.is_ascii_digit()) {
        value = value * 10 + i64::from(digit - b'0');
        *pos += 1;
        if value > i64::from(i32::MAX) {
            return None;
        }
    }
    Some(if negative { -value } else { value })
}
/// A local-name discriminator; LLVM also accepts the old bare digit form.
pub fn discriminator(input: &[u8], pos: &mut usize, llvm: bool) -> Option<()> {
    if llvm && input.get(*pos).is_some_and(u8::is_ascii_digit) {
        while input.get(*pos).is_some_and(u8::is_ascii_digit) {
            *pos += 1;
        }
        return Some(());
    }
    if input.get(*pos) != Some(&b'_') {
        return Some(());
    }
    *pos += 1;
    let double = input.get(*pos) == Some(&b'_');
    *pos += usize::from(double);
    if llvm {
        if !input.get(*pos).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        *pos += 1;
        if !double {
            return Some(());
        }
        while input.get(*pos).is_some_and(u8::is_ascii_digit) {
            *pos += 1;
        }
        if input.get(*pos) != Some(&b'_') {
            return None;
        }
        *pos += 1;
    } else {
        let value = number(input, pos)?;
        if value < 0 {
            return None;
        }
        if double && value >= 10 {
            if input.get(*pos) != Some(&b'_') {
                return None;
            }
            *pos += 1;
        }
    }
    Some(())
}

/// Read a length-prefixed identifier's bytes and canonical anonymous namespace.
#[inline]
pub fn identifier(tree: &mut Tree<'_>, pos: &mut usize, len: usize) -> Option<Id> {
    let start = *pos;
    let Some(name) = tree.input.get(start..start.checked_add(len)?) else {
        *pos = tree.input.len();
        return None;
    };
    *pos += len;
    if len >= 10 && name.starts_with(b"_GLOBAL_") && matches!(name[8], b'.' | b'_' | b'$') && name[9] == b'N' {
        return Some(tree.static_name(Kind::Name, "(anonymous namespace)"));
    }
    Some(tree.name_from(start, len))
}
/// The ABI's underscore-terminated index, biased by one except for `_`.
#[inline]
pub fn compact_number(input: &[u8], pos: &mut usize) -> Option<i64> {
    let value = match input.get(*pos) {
        Some(b'_') => 0,
        Some(b'n') => return None,
        _ => number(input, pos)?.checked_add(1)?,
    };
    if value < 0 || input.get(*pos) != Some(&b'_') {
        return None;
    }
    *pos += 1;
    Some(value)
}

/// LLVM excludes expression-only operator codes from unqualified names.
#[inline]
pub fn nameable_operator(code: [u8; 2]) -> bool {
    !matches!(&code, b"dt" | b"ds" | b"st" | b"sz" | b"at" | b"az" | b"tr" | b"tw" | b"sc" | b"dc" | b"cc" | b"rc")
}
