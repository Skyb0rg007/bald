//! MSVC /Yc providers and /Yu consumers share a prefix of the object type map.
use super::{
    Context, FIRST, FxHashMap, Index, Map, Result, cstring_end, ensure, is_precompiled_end, parse_record, record_iter,
    u32_at,
};

pub(super) fn uses(raw: &[u8]) -> bool {
    raw.get(6..8) == Some(&0x1509u16.to_le_bytes())
}

#[derive(Clone, Copy)]
struct Provider {
    module: usize,
    count: usize,
    signature: u32,
}
#[derive(Default)]
pub(super) struct Plan {
    providers: Vec<Provider>,
    imports: FxHashMap<usize, (Provider, usize)>,
    /// Consumers whose provider is absent or of another build: as link.exe
    /// (LNK4206), they are linked as if they had no debug information.
    unusable: FxHashMap<usize, String>,
}
fn basename(name: &str) -> &str {
    // Archive members are named archive.lib(member.obj).
    name.trim_end_matches(')').rsplit(['/', '\\', '(']).next().unwrap_or(name)
}
impl Plan {
    pub fn new(modules: &[bald_pdb_model::TypeSource<'_>]) -> Result<Self> {
        let mut plan = Self::default();
        if !modules.iter().any(|m| uses(m.types)) {
            return Ok(plan);
        }
        let mut signatures = FxHashMap::default();
        for (module, source) in modules.iter().enumerate() {
            if source.types.is_empty() || uses(source.types) {
                continue;
            }
            ensure!(u32_at(source.types, 0)? == 4, "unsupported CodeView type signature");
            let mut found = false;
            for (count, record) in record_iter(&source.types[4..]).enumerate() {
                let record = record?;
                if !is_precompiled_end(record) {
                    continue;
                }
                ensure!(!found, "{}: multiple LF_ENDPRECOMP records", source.name);
                found = true;
                ensure!(record.len() == 8, "{}: invalid LF_ENDPRECOMP record", source.name);
                let signature = u32_at(record, 4)?;
                if signature != 0 {
                    ensure!(
                        signatures.insert(signature, plan.providers.len()).is_none(),
                        "duplicate PCH signature {signature:#x}"
                    );
                }
                // Shared types must not depend on records private to the provider.
                let limit = FIRST.checked_add(u32::try_from(count)?).context("too many precompiled CodeView types")?;
                let mut refs = Vec::new();
                for record in record_iter(&source.types[4..]).take(count) {
                    refs.clear();
                    let record = parse_record(record?, &mut refs)?;
                    for reference in &refs {
                        ensure!(
                            u32_at(record.bytes, reference.at as usize)? < limit,
                            "{}: PCH prefix references a private type",
                            source.name
                        );
                    }
                }
                plan.providers.push(Provider { module, count, signature });
            }
        }
        for (index, source) in modules.iter().enumerate().filter(|(_, m)| uses(m.types)) {
            let import = record_iter(&source.types[4..]).next().context("missing LF_PRECOMP")??;
            ensure!(u32_at(import, 4)? == FIRST, "{}: unsupported PCH start type index", source.name);
            let count = u32_at(import, 8)? as usize;
            let signature = u32_at(import, 12)?;
            let end = cstring_end(import, 16)?;
            let path = std::str::from_utf8(&import[16..end - 1]).context("invalid PCH object name")?;
            let provider = if let Some(&index) = signatures.get(&signature) {
                plan.providers[index]
            } else {
                // Older records can lack a signature. Only then can a unique
                // filename identify the provider after relocation.
                let mut matches = plan
                    .providers
                    .iter()
                    .filter(|p| basename(modules[p.module].name).eq_ignore_ascii_case(basename(path)));
                let Some(&p) = matches.next() else {
                    plan.unusable.insert(index, format!("no matching PCH object `{path}`"));
                    continue;
                };
                ensure!(matches.next().is_none(), "{}: ambiguous PCH object `{path}`", source.name);
                if signature != 0 && p.signature != 0 {
                    plan.unusable.insert(
                        index,
                        format!("PCH signature mismatch for `{path}`: expected {signature:#x}, got {:#x}", p.signature),
                    );
                    continue;
                }
                p
            };
            ensure!(provider.count == count, "{}: PCH type count mismatch for `{path}`", source.name);
            plan.imports.insert(index, (provider, import.len()));
        }
        Ok(plan)
    }
    /// Why a PCH consumer is linked without its debug information.
    pub fn unusable(&self, index: usize) -> Option<&str> {
        self.unusable.get(&index).map(String::as_str)
    }
    pub fn order(&self, count: usize) -> impl Iterator<Item = usize> + '_ {
        let providers: rustc_hash::FxHashSet<_> = self.providers.iter().map(|p| p.module).collect();
        self.providers.iter().map(|p| p.module).chain((0..count).filter(move |i| !providers.contains(i)))
    }
    pub fn input<'a, 'm>(&self, index: usize, raw: &'a [u8], maps: &'m [Map]) -> Result<(&'a [u8], &'m [Index])> {
        if let Some((provider, skip)) = self.imports.get(&index) {
            let prefix = maps[provider.module].records.get(..provider.count).context("missing PCH type map")?;
            Ok((&raw[4 + skip..], prefix))
        } else {
            Ok((&raw[4..], &[]))
        }
    }
}
