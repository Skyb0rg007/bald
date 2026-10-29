//! Function-relative fields whose values must follow CODE reflow.
use anyhow::{Context as _, Result, ensure};
use bald_error::implementation::integer_context as int_context;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    pub at: u64,
    pub body: u64,
    pub addend: i64,
    /// Initial mapped addend; refreshed when the target body is rewritten.
    pub delta: i64,
    pub previous_delta: i64,
    pub width: u8,
}
impl Reference {
    pub fn words(&self) -> [u64; 5] {
        [
            self.at,
            self.body,
            self.addend as u64,
            self.delta as u64,
            u64::from(self.width),
        ]
    }
    pub fn from_words([at, body, addend, delta, width]: [u64; 5]) -> Option<Self> {
        (matches!(width, 4 | 8) || (width == 0 && at == u64::MAX)).then_some(Self {
            at,
            body,
            addend: addend as i64,
            delta: delta as i64,
            previous_delta: delta as i64,
            width: width as u8,
        })
    }
    pub fn capture(
        image: &[u8],
        base: u64,
        at: u64,
        body: u64,
        addend: i64,
        width: u8,
    ) -> Option<Self> {
        let bytes = image.get(at as usize..(at as usize).checked_add(usize::from(width))?)?;
        let value = match width {
            4 => u64::from(u32::from_le_bytes(bytes.try_into().ok()?)),
            8 => u64::from_le_bytes(bytes.try_into().ok()?),
            _ => return None,
        };
        let delta = i64::try_from(i128::from(value) - i128::from(body.checked_sub(base)?)).ok()?;
        Some(Self {
            at,
            body,
            addend,
            delta,
            previous_delta: delta,
            width,
        })
    }
    pub fn value(&self, body: u64, base: u64) -> Result<Vec<u8>> {
        let value = i128::from(body.checked_sub(base).context("function precedes CODE")?)
            + i128::from(self.delta);
        let value = u64::try_from(value).map_err(|e| int_context(e, "function offset overflow"))?;
        ensure!(
            self.width == 8 || value <= u64::from(u32::MAX),
            "32-bit function offset overflow"
        );
        Ok(value.to_le_bytes()[..usize::from(self.width)].to_vec())
    }
}

/// Bind input function symbols to their retained CODE body ordinal.
pub fn binder<'ctx, 'data>(
    objects: &'ctx [bald_wasm_object::object::Object<'data>],
    oi: usize,
    bodies: &'ctx std::collections::HashMap<(usize, usize), u32>,
    resolve: impl Fn((usize, usize)) -> (usize, usize) + 'ctx,
) -> impl Fn(&bald_wasm_object::object::Reloc) -> Option<Binding> + 'ctx {
    move |r| {
        let (target, si) = resolve((oi, r.index()));
        let object = &objects[target];
        let ci = object.symbols[si]
            .index
            .checked_sub(object.imports.len() as u32)?;
        bodies.get(&(target, ci as usize)).map(|&body| Binding {
            body,
            addend: r.addend,
            delta: None,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Binding {
    pub body: u32,
    pub addend: i64,
    pub delta: Option<i64>,
}
impl Binding {
    pub fn capture(
        self,
        image: &[u8],
        base: u64,
        at: Option<u64>,
        body: u64,
        width: u8,
    ) -> Option<Reference> {
        if let Some(delta) = self.delta {
            return Some(Reference {
                at: u64::MAX,
                body,
                addend: self.addend,
                delta,
                previous_delta: delta,
                width: 0,
            });
        }
        Reference::capture(image, base, at?, body, self.addend, width)
    }
}

pub fn binder_partial<'ctx, 'data>(
    objects: &'ctx [bald_wasm_object::object::Object<'data>],
    oi: usize,
    bodies: &'ctx std::collections::HashMap<(usize, usize), u32>,
    locations: &'ctx hashbrown::HashMap<(usize, usize), bald_wasm_compress::compress::Location>,
    resolve: impl Fn((usize, usize)) -> (usize, usize) + 'ctx,
) -> impl Fn(&bald_wasm_object::object::Reloc) -> Option<Binding> + 'ctx {
    move |r| {
        let (oi, si) = resolve((oi, r.index()));
        let object = &objects[oi];
        let ci = object.symbols[si]
            .index
            .checked_sub(object.imports.len() as u32)? as usize;
        let delta = if r.addend < 0 {
            r.addend
        } else {
            i64::try_from(locations.get(&(oi, ci))?.address(r.addend).ok()?).ok()?
        };
        Some(Binding {
            body: *bodies.get(&(oi, ci))?,
            addend: r.addend,
            delta: Some(delta),
        })
    }
}
