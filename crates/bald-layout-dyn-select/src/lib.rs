mod metadata;
mod selection;

use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_input_types::{DsoId, FileRef, GlobalId};
use bald_resolve_types::Resolution;

/// How an imported global is referenced, one bit per kind.
#[derive(Default, Clone, Copy)]
#[repr(transparent)]
pub struct RefFlags(pub u8);

impl RefFlags {
    pub const DIRECT: u8 = 1;
    pub const GOT: u8 = 2;
    pub const TLS: u8 = 4;
    pub const PLT_CALL: u8 = 8;
    pub const ABS_REF: u8 = 16;
    pub const SIZE: u8 = 32;
    pub const TEXT_WORD: u8 = 64;
    pub const NOTEXT_DIRECT: u8 = 128;

    pub fn set(&mut self, bit: u8) {
        self.0 |= bit;
    }

    fn any(self) -> bool {
        self.0 != 0
    }

    pub fn direct(self) -> bool {
        self.0 & Self::DIRECT != 0
    }

    pub fn got(self) -> bool {
        self.0 & Self::GOT != 0
    }

    pub fn tls(self) -> bool {
        self.0 & Self::TLS != 0
    }

    pub fn plt_call(self) -> bool {
        self.0 & Self::PLT_CALL != 0
    }

    pub fn abs_ref(self) -> bool {
        self.0 & Self::ABS_REF != 0
    }

    pub fn size(self) -> bool {
        self.0 & Self::SIZE != 0
    }

    pub fn size_only(self) -> bool {
        self.0 == Self::SIZE
    }

    /// A table of flags built with atomic bit updates.
    pub fn from_atomic(flags: Vec<std::sync::atomic::AtomicU8>) -> Vec<Self> {
        let mut flags = std::mem::ManuallyDrop::new(flags);
        // SAFETY: AtomicU8 has the size and alignment of u8, and RefFlags
        // is a transparent u8; the vector's allocation moves over whole.
        unsafe {
            Vec::from_raw_parts(
                flags.as_mut_ptr().cast::<Self>(),
                flags.len(),
                flags.capacity(),
            )
        }
    }
}

/// How each imported global is referenced. Ordinary links import a few
/// thousand globals; a large shared library (TensorFlow: 380k of 711k
/// references) gets a table indexed by global, filled in parallel.
pub enum ImportFlags {
    Sparse(FxHashMap<GlobalId, RefFlags>),
    /// Every global's flags; a global no reference names has none set.
    Dense(Vec<RefFlags>),
}

impl Default for ImportFlags {
    fn default() -> Self {
        Self::Sparse(FxHashMap::default())
    }
}

impl ImportFlags {
    pub fn contains_key(&self, global: &GlobalId) -> bool {
        match self {
            Self::Sparse(flags) => flags.contains_key(global),
            Self::Dense(flags) => flags.get(global.index()).is_some_and(|flags| flags.any()),
        }
    }
}

impl std::ops::Index<&GlobalId> for ImportFlags {
    type Output = RefFlags;

    fn index(&self, global: &GlobalId) -> &RefFlags {
        match self {
            Self::Sparse(flags) => &flags[global],
            Self::Dense(flags) => {
                let flags = &flags[global.index()];
                assert!(flags.any(), "global {} is not imported", global.index());
                flags
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EffectiveDynamic {
    pub source: bald_resolve_types::DynamicSource,
    pub sym_type: u8,
    pub size: u64,
}

const _: [(); 16] = [(); std::mem::size_of::<EffectiveDynamic>()];

pub struct DynamicSelection {
    pub used_dsos: FxHashSet<DsoId>,
    pub dso_identities: Vec<DsoId>,
    /// Direct loader scope in resolution order, with duplicate identities removed.
    pub retained_dsos: Vec<DsoId>,
    pub participating_naked: Vec<GlobalId>,
    pub effective_dynamic: FxHashMap<GlobalId, EffectiveDynamic>,
}

#[derive(Clone, Copy)]
pub struct InputOrder<'a> {
    pub positional: bool,
    pub file_positions: &'a [usize],
    pub dso_positions: &'a [usize],
}

#[derive(Clone, Copy)]
pub struct UnresolvedPolicy {
    pub shared: bool,
    pub no_undefined: bool,
    pub unresolved: bald_args_elf::Unresolved,
    pub allow_shlib_undefined: bool,
}

#[derive(Clone, Copy)]
pub struct SelectionOptions<'a> {
    pub order: InputOrder<'a>,
    pub unresolved: UnresolvedPolicy,
    /// Run as ld.lld: only the link's own references make an --as-needed
    /// library needed, never a shared library's.
    pub lld: bool,
}

pub fn select_dynamic_inputs<'link>(
    files: &[FileRef<'link>],
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    options: SelectionOptions<'_>,
    import_flags: &ImportFlags,
    import_order: &[GlobalId],
    naked_dynamic_imports: &[GlobalId],
) -> Result<DynamicSelection> {
    let (used_dsos, dso_identities) = selection::select_needed(
        files,
        dsos,
        resolution,
        options,
        import_flags,
        import_order,
        naked_dynamic_imports,
    )?;
    let loader_scope = bald_layout_dyn_loader::loader_scope(
        dsos,
        resolution,
        options.unresolved.shared,
        naked_dynamic_imports,
        &used_dsos,
        &dso_identities,
    );
    let effective_dynamic = metadata::effective_dynamic(
        files,
        dsos,
        resolution,
        import_order,
        naked_dynamic_imports,
        &loader_scope.retained_dsos,
        options,
    );
    Ok(DynamicSelection {
        used_dsos,
        dso_identities,
        retained_dsos: loader_scope.retained_dsos,
        participating_naked: loader_scope.participating_naked,
        effective_dynamic,
    })
}
