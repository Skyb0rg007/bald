//! Freeze whole-group ownership before duplicate checks or LLVM optimization.
use crate::lto::Resolution;
use anyhow::Result;
use bald_llvm_lto_bridge::Compiler;
use hashbrown::{HashMap, HashSet};

pub struct Selection {
    pub symbols: Vec<HashMap<Vec<u8>, Vec<u8>>>,
    pub discarded: Vec<(usize, Vec<u8>)>,
    rejected: Vec<HashSet<Vec<u8>>>,
    pub won: HashSet<String>,
}
impl Selection {
    pub fn empty(modules: usize) -> Self {
        Self {
            symbols: vec![HashMap::new(); modules],
            discarded: vec![],
            rejected: vec![HashSet::new(); modules],
            won: HashSet::new(),
        }
    }
    pub fn lost(&self, module: usize, name: &[u8]) -> bool {
        self.symbols[module]
            .get(name)
            .is_some_and(|group| self.rejected[module].contains(group))
    }
}
pub fn select(
    compiler: &Compiler,
    modules: &[(&str, &[u8])],
    resolution: &Resolution<'_>,
) -> Result<Selection> {
    let groups = compiler.comdats(modules)?;
    let mut owners: HashMap<Vec<u8>, (usize, Option<usize>)> = resolution
        .native_comdats
        .iter()
        .map(|(name, &order)| (name.as_bytes().to_vec(), (order, None)))
        .collect();
    for (module, groups) in groups.iter().enumerate() {
        let order = resolution.input_order[modules[module].0];
        for (name, _) in groups {
            let owner = owners.entry(name.clone()).or_insert((order, Some(module)));
            if order < owner.0 {
                *owner = (order, Some(module));
            }
        }
    }
    let mut selected = Selection {
        symbols: vec![HashMap::new(); modules.len()],
        discarded: vec![],
        rejected: vec![HashSet::new(); modules.len()],
        won: HashSet::new(),
    };
    for (module, groups) in groups.into_iter().enumerate() {
        for (name, members) in groups {
            for member in members {
                selected.symbols[module].insert(member, name.clone());
            }
            if owners[&name].1 != Some(module) {
                selected.rejected[module].insert(name.clone());
                selected.discarded.push((module, name));
            } else if resolution
                .native_comdats
                .contains_key(std::str::from_utf8(&name)?)
            {
                selected.won.insert(String::from_utf8(name)?);
            }
        }
    }
    Ok(selected)
}
