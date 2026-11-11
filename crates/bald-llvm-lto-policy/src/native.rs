//! Native linker policy, independent of LLVM's C++ objects.
use anyhow::{Result, ensure};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

pub struct Group<'a> {
    pub name: Cow<'a, [u8]>,
    pub flags: u32,
}
pub struct Symbol<'a> {
    pub name: Cow<'a, [u8]>,
    pub common_size: u64,
    pub comdat: i64,
    pub flags: u32,
}
pub struct File<'a> {
    pub groups: Vec<Group<'a>>,
    pub symbols: Vec<Symbol<'a>>,
}
impl Symbol<'_> {
    fn undefined(&self) -> bool {
        self.flags & 1 != 0
    }
    fn weak(&self) -> bool {
        self.flags & 2 != 0
    }
    fn common(&self) -> bool {
        self.flags & 4 != 0
    }
}
pub fn plan(
    mode: u32,
    files: &[File<'_>],
    native: &[&[u8]],
    visible: &[&[u8]],
    interposable: &[&[u8]],
    force_multiple: bool,
    mut emit: impl FnMut(u32, usize, &[u8]),
) -> Result<()> {
    ensure!(mode <= 3, "invalid native LTO policy mode");
    let native: BTreeSet<_> = native.iter().copied().collect();
    if mode == 0 {
        let mut groups = BTreeMap::new();
        for file in files {
            for group in &file.groups {
                let entry = groups.entry(group.name.as_ref()).or_insert((0, false));
                entry.0 += 1;
                entry.1 |= group.flags & 1 != 0;
            }
        }
        let selected: BTreeSet<_> = groups
            .into_iter()
            .filter_map(|(name, (count, dependent))| {
                ((count > 1 && dependent) || native.contains(name)).then_some(name)
            })
            .collect();
        for &name in &selected {
            emit(0, 0, name);
        }
        for file in files {
            for symbol in &file.symbols {
                if symbol.flags & 16 != 0
                    && symbol.weak()
                    && !symbol.undefined()
                    && symbol.comdat < 0
                    && native.contains(symbol.name.as_ref())
                {
                    emit(0, 0, &[b"\0".as_slice(), symbol.name.as_ref()].concat());
                }
            }
        }
        // Ordinary ANY groups have one whole-group winner. Remove losers before
        // LLVM can inline a non-ODR body from a discarded group.
        let mut chosen = BTreeSet::new();
        for (i, file) in files.iter().enumerate() {
            for group in &file.groups {
                if !selected.contains(group.name.as_ref()) && !chosen.insert(group.name.as_ref()) {
                    emit(1, i, group.name.as_ref());
                }
            }
        }
        return Ok(());
    }
    let probe = mode == 2;
    let visible: BTreeSet<_> = visible.iter().copied().collect();
    let interposable: BTreeSet<_> = interposable.iter().copied().collect();
    let mut winners: BTreeMap<&[u8], (usize, usize)> = BTreeMap::new();
    let mut comdats = BTreeMap::new();
    for (i, file) in files.iter().enumerate() {
        for (j, symbol) in file.symbols.iter().enumerate() {
            if symbol.undefined() {
                continue;
            }
            if symbol.comdat >= 0 {
                let group = &file.groups[symbol.comdat as usize];
                if !probe && group.flags & 2 != 0 {
                    continue;
                }
                if *comdats.entry(group.name.as_ref()).or_insert(i) != i {
                    continue;
                }
            }
            let Some(&(old_file, old_symbol)) = winners.get(symbol.name.as_ref()) else {
                winners.insert(symbol.name.as_ref(), (i, j));
                continue;
            };
            let old = &files[old_file].symbols[old_symbol];
            if !(old.weak() || old.common() || symbol.weak() || symbol.common()) {
                ensure!(force_multiple, "duplicate LLVM symbol: {}", String::from_utf8_lossy(symbol.name.as_ref()));
                emit(3, i, symbol.name.as_ref());
            }
            if (old.weak() && symbol.weak() && symbol.flags & 16 != 0 && (old.comdat < 0 || symbol.comdat >= 0))
                || (old.weak() && !symbol.weak() && !symbol.common())
                || (old.common() && !symbol.common())
                || (old.common() && symbol.common() && symbol.common_size > old.common_size)
            {
                winners.insert(symbol.name.as_ref(), (i, j));
            }
        }
    }
    for (i, file) in files.iter().enumerate() {
        let bits: Vec<_> = file
            .symbols
            .iter()
            .enumerate()
            .map(|(j, symbol)| {
                let winner = winners.get(symbol.name.as_ref());
                let in_native = native.contains(symbol.name.as_ref());
                // Mach-O selects native weak winners before invoking LLVM. This
                // also covers weak IR aliases emitted as strong private externs.
                let prevailing =
                    !symbol.undefined() && winner == Some(&(i, j)) && !(mode == 3 && symbol.weak() && in_native);
                let selected_group = symbol.comdat >= 0 && file.groups[symbol.comdat as usize].flags & 6 == 4;
                let visible = probe
                    || visible.contains(symbol.name.as_ref())
                    || symbol.flags & 8 != 0
                    || in_native
                    || selected_group;
                // The COFF selector only compared native contributions for groups
                // whose leader collides. Unrelated associates remain interposable.
                let collision = in_native
                    && (probe
                        || symbol.comdat < 0
                        || !native.contains(file.groups[symbol.comdat as usize].name.as_ref()));
                let wrapped = symbol.flags & 16 != 0 && interposable.contains(symbol.name.as_ref());
                let redefined = probe || wrapped;
                let final_definition = !probe
                    && !collision
                    && (wrapped || !interposable.contains(symbol.name.as_ref()))
                    && winner.is_some();
                u8::from(prevailing)
                    | (u8::from(visible) << 1)
                    | (u8::from(final_definition) << 2)
                    | (u8::from(redefined) << 3)
            })
            .collect();
        emit(2, i, &bits);
    }
    Ok(())
}
