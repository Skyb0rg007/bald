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
    pub fn resolve(
        &mut self,
        tree: &mut Tree<'_>,
        start: usize,
        end: usize,
        level: usize,
        index: usize,
    ) -> Option<Id> {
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
