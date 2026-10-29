//! Resolve optional wrapped import roots after every default library is indexed.
use anyhow::Result;
use bald_coff_archive::{Member, ShortImport, parse_short_import};
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL};
use bald_input_load::InputContext;
use bald_pe_extract_types::{ExtractionCache, ParsedCoff};
use rustc_hash::FxHashSet;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Default)]
pub struct Roots {
    decided: FxHashSet<Vec<u8>>,
}
struct Pending {
    commands: Vec<String>,
    imports: Vec<ShortImport>,
    restart: bool,
}
impl Pending {
    /// Short imports have no transitive object references. Attach the selected
    /// provider and alias to the final inputs without replaying extraction.
    fn append<'a>(
        mut self,
        context: &InputContext<'a>,
        objects: &mut Vec<ParsedCoff<'a>>,
        imports: &mut Vec<ShortImport>,
        paths: &mut Vec<PathBuf>,
        datas: &mut Vec<&'a [u8]>,
    ) -> Result<bool> {
        let bytes = if self.commands.is_empty() {
            None
        } else {
            let bytes =
                bald_pe_driver_directives::object(objects[0].header.machine, &self.commands)?;
            Some(context.storage().retain(bytes).as_slice())
        };
        if !self.restart {
            for import in &mut self.imports {
                import.library =
                    bald_input_file_name::of_path(&paths[import.member.0]).into_owned();
            }
            imports.extend(self.imports);
            if let Some(bytes) = bytes {
                objects.push(Arc::new(bald_coff::CoffObject::parse(
                    "<wrap imports>",
                    bytes,
                )?));
            }
        }
        if let Some(bytes) = bytes {
            paths.push("<wrap imports>".into());
            datas.push(bytes);
        }
        Ok(self.restart)
    }
}
impl Roots {
    pub fn apply<'a>(
        &mut self,
        context: &InputContext<'a>,
        (objects, imports): (&mut Vec<ParsedCoff<'a>>, &mut Vec<ShortImport>),
        (paths, datas): (&mut Vec<PathBuf>, &mut Vec<&'a [u8]>),
        cache: &ExtractionCache<'_>,
        (wrap, i386, native_only): (&[String], bool, bool),
    ) -> Result<bool> {
        let Some(pending) = self.discover(objects, imports, cache, wrap, i386, native_only)? else {
            return Ok(false);
        };
        pending.append(context, objects, imports, paths, datas)
    }
    fn discover(
        &mut self,
        objects: &[ParsedCoff<'_>],
        imports: &[ShortImport],
        cache: &ExtractionCache<'_>,
        wrap: &[String],
        i386: bool,
        native_only: bool,
    ) -> Result<Option<Pending>> {
        if wrap.is_empty() {
            return Ok(None);
        }
        let prefix = if i386 { "_" } else { "" };
        let mut pending = Pending {
            commands: Vec::new(),
            imports: Vec::new(),
            restart: false,
        };
        for name in wrap {
            let target = format!("{prefix}__wrap_{name}");
            let slot = format!("__imp_{target}");
            if self.decided.contains(slot.as_bytes())
                || imports
                    .iter()
                    .any(|import| import.name == target.as_bytes())
            {
                continue;
            }
            let mut referenced = false;
            let mut defined = false;
            let mut bare_seen = false;
            for object in objects {
                for symbol in &object.symbols {
                    if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                        bare_seen |= symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
                            && object.symbol_name(symbol) == target.as_bytes();
                        continue;
                    }
                    let spelling = object.symbol_name(symbol);
                    let definition = symbol.section_number != 0 || symbol.value != 0;
                    if spelling == slot.as_bytes() {
                        referenced |= !definition;
                        defined |= definition;
                    } else if spelling == target.as_bytes() {
                        bare_seen = true;
                        defined |= definition;
                    }
                }
            }
            if !referenced || defined {
                continue;
            }
            self.decided.insert(slot.as_bytes().to_vec());
            if cache
                .names
                .lookup(target.as_bytes())
                .and_then(|id| cache.definers.get(id))
                .is_some_and(Option::is_some)
            {
                // A native wrapper's archive provides its body, not an IAT slot.
                pending.commands.push(format!("/include:{target}"));
                pending.restart = true;
            } else {
                let original = format!("__imp_{prefix}{name}");
                let original_name = format!("{prefix}{name}");
                let selected = imports
                    .iter()
                    .any(|import| import.name == original_name.as_bytes());
                let provider = cache
                    .names
                    .lookup(original.as_bytes())
                    .and_then(|id| cache.definers.get(id))
                    .and_then(Option::as_ref)
                    .and_then(|&(input, offset)| {
                        let archive = cache.archives.get(&input)?;
                        let index = archive
                            .members
                            .binary_search_by_key(&offset, |(offset, _)| *offset)
                            .ok()?;
                        if let Member::Import(bytes) = archive.members[index].1 {
                            Some((input, offset, bytes))
                        } else {
                            None
                        }
                    });
                if !selected && let Some((input, offset, bytes)) = provider {
                    let mut import = parse_short_import(bytes)?;
                    import.member = (input, offset);
                    let slot_only = native_only
                        && !bare_seen
                        && cache.names.lookup(target.as_bytes()).is_none()
                        && !bald_coff::alternate_names(objects.iter().map(Arc::as_ref))?
                            .iter()
                            .any(|&(from, to)| {
                                from == target.as_bytes() || to == target.as_bytes()
                            });
                    if slot_only {
                        // No bare wrapper demand exists in the closed native
                        // graph. Alias only its IAT name; the DLL lookup keeps
                        // the original import name, ordinal and provider.
                        import.name = target.as_bytes().into();
                        pending.imports.push(import);
                        continue;
                    }
                    pending.imports.push(import);
                }
                // A short import has no ordinary foo thunk. GNU-format members
                // do: that thunk creates a strong __wrap_foo demand, so LLD
                // refuses a missing wrapper rather than falling back.
                if selected || provider.is_some() {
                    pending
                        .commands
                        .push(format!("/alternatename:{slot}={original}"));
                }
            }
        }
        Ok((!pending.commands.is_empty() || !pending.imports.is_empty()).then_some(pending))
    }
}
