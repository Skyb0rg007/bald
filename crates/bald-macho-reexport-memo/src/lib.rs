//! Re-exported stubs located and parsed once per link.
//!
//! An umbrella stub such as libSystem re-exports dozens of libraries, libm is
//! the same umbrella under another name, and a link resolves its dylibs in an
//! early pass and a main one. Each would otherwise probe the search paths for,
//! canonicalize and parse the same stubs again. A [`Memo`] lives for one link:
//! its entries are only valid while the search context and filesystem are.
//!
//! Every entry keeps the probes that missed, in order, so a caller can record
//! exactly what a fresh search would have recorded.
#![forbid(unsafe_code)]

use bald_input_cache_state::CacheRecorder;
use bald_macho_dylib::MachoDylib;
use rustc_hash::FxHashMap;
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// What a dylib search depends on besides the install name. Only absolute
/// install names are memoized: `@rpath` and friends depend on the library
/// that re-exports them.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Context {
    pub syslibroot: Vec<PathBuf>,
    pub library_paths: Vec<PathBuf>,
    pub framework_paths: Vec<PathBuf>,
    pub no_default_search: bool,
    /// The stub parse's architecture filter and metadata-only mode.
    pub arch: Option<String>,
    pub metadata_only: bool,
}

/// A re-exported install name's stub: where the search found it, its
/// canonical identity, and its parse with the bytes that were parsed.
pub struct Located {
    pub misses: Vec<PathBuf>,
    pub stub: PathBuf,
    pub identity: PathBuf,
    pub parsed: Option<(MachoDylib, Vec<u8>)>,
    /// The stub opened for mapping, when the input loader opens early.
    pub file: Option<std::fs::File>,
}

/// Where a search outside the stub finds a library it inlines, if it does.
pub struct External {
    pub misses: Vec<PathBuf>,
    pub found: Option<PathBuf>,
}

type Table<T> = Mutex<FxHashMap<(Context, String), Arc<OnceLock<Option<Arc<T>>>>>>;

/// What an input stub's parse depends on: its path, the mapping of its
/// bytes, which lives for the link, and the parse's mode.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Input {
    pub path: PathBuf,
    pub bytes: (usize, usize),
    pub arch: Option<String>,
    pub metadata_only: bool,
}

/// One stub file, however it was reached: its canonical path and size,
/// and the parse's mode. A command-line stub and a re-export can name the
/// same file, as `Foundation.tbd` and `Versions/C/Foundation.tbd` do.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Stub {
    pub identity: PathBuf,
    pub len: usize,
    pub arch: Option<String>,
    pub metadata_only: bool,
}

#[derive(Default)]
pub struct Memo {
    located: Table<Located>,
    external: Table<External>,
    inputs: Mutex<FxHashMap<Input, MachoDylib>>,
    stubs: Mutex<FxHashMap<Stub, Arc<OnceLock<Option<MachoDylib>>>>>,
    walks: Mutex<FxHashMap<Input, Box<dyn std::any::Any + Send>>>,
}

impl Memo {
    /// The stub `install_name` resolves to, located once per context. `None`
    /// when the search found nothing; callers then search themselves.
    pub fn located(
        &self,
        context: &Context,
        install_name: &str,
        locate: impl FnOnce() -> Option<Located>,
    ) -> Option<Arc<Located>> {
        once(&self.located, context, install_name, locate)
    }

    /// An input stub's parse. The early pass keeps a copy, which the main
    /// pass takes, so a link parses each input stub once. A failed parse is
    /// not kept.
    pub fn input<E>(
        &self,
        input: Input,
        keep: bool,
        parse: impl FnOnce() -> Result<MachoDylib, E>,
    ) -> Result<MachoDylib, E> {
        let kept = self.inputs.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&input);
        if let Some(parsed) = kept {
            return Ok(parsed);
        }
        let parsed = parse()?;
        if keep {
            self.inputs.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(input, parsed.clone());
        }
        Ok(parsed)
    }

    /// A stub file's parse, once for every path that reaches it. A caller
    /// that finds the parse under way waits for it, so `parse` must not
    /// wait on this memo. A failed parse is not shared: each caller parses
    /// again and reports its own error.
    pub fn stub<E>(&self, stub: Stub, parse: impl Fn() -> Result<MachoDylib, E>) -> Result<MachoDylib, E> {
        let cell =
            self.stubs.lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(stub).or_default().clone();
        let mut failed = None;
        let parsed = cell.get_or_init(|| parse().map_err(|error| failed = Some(error)).ok());
        match (parsed, failed) {
            (Some(parsed), _) => Ok(parsed.clone()),
            (None, Some(error)) => Err(error),
            (None, None) => parse(),
        }
    }

    /// Keep an input's walk, its stub and what it re-exports, for the main
    /// pass, which walks the same input alike.
    pub fn keep_walk<T: Send + 'static>(&self, input: Input, walk: T) {
        self.walks.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(input, Box::new(walk));
    }

    /// Take the walk the early pass kept for `input`.
    pub fn take_walk<T: 'static>(&self, input: &Input) -> Option<T> {
        let kept = self.walks.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(input)?;
        kept.downcast().ok().map(|walk| *walk)
    }

    /// Whether `install_name` exists outside the stub that inlines it.
    pub fn external(&self, context: &Context, install_name: &str, search: impl FnOnce() -> External) -> Arc<External> {
        once(&self.external, context, install_name, || Some(search())).expect("an external search always answers")
    }
}

/// Run a search whose probes only note what they miss, for a memo entry to
/// replay later: the search's result and its misses in order.
pub fn noting<T>(search: impl FnOnce(&dyn Fn(&Path) -> bool) -> T) -> (T, Vec<PathBuf>) {
    let misses = std::cell::RefCell::new(Vec::new());
    let found = search(&|path: &Path| {
        let found = path.exists();
        if !found {
            misses.borrow_mut().push(path.to_owned());
        }
        found
    });
    (found, misses.into_inner())
}

/// Record a memoized search's misses as its probes would have: in the input
/// cache, and in `-dependency_info`'s missing list when one is kept.
pub fn replay(cache: CacheRecorder<'_>, missing: Option<&Mutex<Vec<PathBuf>>>, misses: &[PathBuf]) {
    bald_input_cache_state::note_misses(cache, misses);
    if let Some(missing) = missing {
        missing.lock().unwrap_or_else(std::sync::PoisonError::into_inner).extend(misses.iter().cloned());
    }
}

/// Compute an entry at most once; a concurrent caller for the same key waits
/// for the first instead of repeating its search.
fn once<T>(
    table: &Table<T>,
    context: &Context,
    install_name: &str,
    compute: impl FnOnce() -> Option<T>,
) -> Option<Arc<T>> {
    let cell = {
        let mut table = table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(table.entry((context.clone(), install_name.to_owned())).or_default())
    };
    cell.get_or_init(|| compute().map(Arc::new)).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> Context {
        Context {
            syslibroot: vec![PathBuf::from("/sdk")],
            library_paths: Vec::new(),
            framework_paths: Vec::new(),
            no_default_search: false,
            arch: Some("arm64-macos".to_owned()),
            metadata_only: false,
        }
    }

    #[test]
    fn a_search_runs_once_per_context_and_name() {
        let memo = Memo::default();
        let runs = std::cell::Cell::new(0);
        let search = || {
            runs.set(runs.get() + 1);
            External { misses: vec![PathBuf::from("/sdk/missing.tbd")], found: Some(PathBuf::from("/sdk/libA.tbd")) }
        };
        assert!(memo.external(&context(), "/usr/lib/libA.dylib", search).found.is_some());
        assert!(memo.external(&context(), "/usr/lib/libA.dylib", search).found.is_some());
        assert_eq!(runs.get(), 1);
        let other = Context { no_default_search: true, ..context() };
        memo.external(&other, "/usr/lib/libA.dylib", search);
        memo.external(&context(), "/usr/lib/libB.dylib", search);
        assert_eq!(runs.get(), 3);
    }

    #[test]
    fn the_main_pass_takes_the_early_passes_input_parse() {
        let memo = Memo::default();
        let input = Input {
            path: PathBuf::from("/sdk/libSystem.tbd"),
            bytes: (0x1000, 64),
            arch: Some("arm64".to_owned()),
            metadata_only: false,
        };
        let runs = std::cell::Cell::new(0);
        let parse = || -> Result<MachoDylib, ()> {
            runs.set(runs.get() + 1);
            Ok(MachoDylib::default())
        };
        assert!(memo.input::<()>(input.clone(), false, || Err(())).is_err());
        memo.input(input.clone(), true, parse).unwrap();
        memo.input(Input { metadata_only: true, ..input.clone() }, false, parse).unwrap();
        assert_eq!(runs.get(), 2);
        memo.input(input.clone(), false, parse).unwrap();
        assert_eq!(runs.get(), 2);
        memo.input(input, false, parse).unwrap();
        assert_eq!(runs.get(), 3);
    }

    #[test]
    fn a_stub_file_parses_once_and_failures_are_not_shared() {
        let memo = Memo::default();
        let stub = Stub {
            identity: PathBuf::from("/sdk/Foundation.tbd"),
            len: 64,
            arch: Some("arm64-macos".to_owned()),
            metadata_only: false,
        };
        let runs = std::cell::Cell::new(0);
        let parse = || -> Result<MachoDylib, ()> {
            runs.set(runs.get() + 1);
            Ok(MachoDylib { install_name: "/Foundation".into(), ..MachoDylib::default() })
        };
        assert_eq!(memo.stub(stub.clone(), parse).unwrap().install_name, "/Foundation");
        assert_eq!(memo.stub(stub.clone(), parse).unwrap().install_name, "/Foundation");
        assert_eq!(runs.get(), 1);
        let failed = Stub { len: 65, ..stub };
        let fail = || -> Result<MachoDylib, usize> {
            runs.set(runs.get() + 1);
            Err(runs.get())
        };
        assert_eq!(memo.stub(failed.clone(), fail).err(), Some(2));
        assert_eq!(memo.stub(failed, fail).err(), Some(3));
    }

    #[test]
    fn a_kept_walk_is_taken_once_and_only_as_its_type() {
        let memo = Memo::default();
        let input =
            Input { path: PathBuf::from("/sdk/libSystem.tbd"), bytes: (0x1000, 64), arch: None, metadata_only: false };
        memo.keep_walk(input.clone(), (7u32, true));
        assert_eq!(memo.take_walk::<(u32, bool)>(&Input { metadata_only: true, ..input.clone() }), None);
        assert_eq!(memo.take_walk::<(u32, bool)>(&input), Some((7, true)));
        assert_eq!(memo.take_walk::<(u32, bool)>(&input), None);
        memo.keep_walk(input.clone(), 7u32);
        assert_eq!(memo.take_walk::<u64>(&input), None);
    }

    #[test]
    fn an_unlocated_name_is_remembered_as_unlocated() {
        let memo = Memo::default();
        let runs = std::cell::Cell::new(0);
        let locate = || {
            runs.set(runs.get() + 1);
            None
        };
        assert!(memo.located(&context(), "/usr/lib/libA.dylib", locate).is_none());
        assert!(memo.located(&context(), "/usr/lib/libA.dylib", locate).is_none());
        assert_eq!(runs.get(), 1);
    }
}
