//! Retain successful script expression results with the environment reads
//! they actually consumed. Untaken branches introduce no dependencies.
use bald_relink_reuse::{Key, Session};
use bald_script_env::{Env, SectionRef};
use bald_script_env_methods::{Query, observe};
use bald_script_expr::Expr;
use bald_script_expr::eval::SymbolSection;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cell::{Cell, RefCell};
#[derive(Serialize, Deserialize)]
struct Read {
    effects: usize,
    method: u8,
    name: Option<bald_script_name::Name>,
    section: Option<SectionRef>,
    value: Value,
}
#[derive(Serialize, Deserialize)]
enum Effect {
    Headers,
    Relro(u64, u64, u64),
    Data(u64, u64),
}
#[derive(Serialize, Deserialize)]
struct Record {
    reads: Vec<Read>,
    effects: Vec<Effect>,
    result: (u64, SymbolSection),
}
struct Trace<'a> {
    env: &'a dyn Env,
    reads: RefCell<Vec<Read>>,
    effects: RefCell<Vec<Effect>>,
    reusable: Cell<bool>,
}
impl Trace<'_> {
    fn read<T: Serialize>(
        &self,
        query: Query,
        name: Option<&[u8]>,
        section: Option<&SectionRef>,
        value: T,
    ) -> T {
        match serde_json::to_value(&value) {
            Ok(encoded) => self.reads.borrow_mut().push(Read {
                effects: self.effects.borrow().len(),
                method: query.id(),
                name: name.map(Into::into),
                section: section.cloned(),
                value: encoded,
            }),
            Err(_) => self.reusable.set(false),
        }
        value
    }
}
impl Env for Trace<'_> {
    fn assignment_name(&self) -> Option<&[u8]> { self.reusable.set(false); self.env.assignment_name() }
    fn lld(&self) -> bool {
        self.read(Query::Lld, None, None, self.env.lld())
    }
    fn dot(&self) -> u64 {
        self.read(Query::Dot, None, None, self.env.dot())
    }
    fn dot_section(&self) -> Option<SectionRef> {
        self.read(Query::DotSection, None, None, self.env.dot_section())
    }
    fn dot_provenance(&self) -> (Option<SectionRef>, bool) {
        self.read(Query::DotProvenance, None, None, self.env.dot_provenance())
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        self.read(Query::Symbol, Some(name), None, self.env.symbol(name))
    }
    fn symbol_provenance(
        &self,
        name: &[u8],
    ) -> (Option<SectionRef>, bald_script_env::SymbolOrigin) {
        self.read(
            Query::SymbolProvenance,
            Some(name),
            None,
            self.env.symbol_provenance(name),
        )
    }
    fn symbol_from_dot(&self, name: &[u8]) -> bool {
        self.read(
            Query::SymbolFromDot,
            Some(name),
            None,
            self.env.symbol_from_dot(name),
        )
    }
    fn symbol_section(&self, name: &[u8]) -> Option<SectionRef> {
        self.read(
            Query::SymbolSection,
            Some(name),
            None,
            self.env.symbol_section(name),
        )
    }
    fn sane_expr(&self) -> bool {
        self.read(Query::SaneExpr, None, None, self.env.sane_expr())
    }
    fn defined(&self, name: &[u8]) -> bool {
        self.read(Query::Defined, Some(name), None, self.env.defined(name))
    }
    fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
        self.read(Query::Section, Some(name), None, self.env.section(name))
    }
    fn section_identity(&self, name: &[u8]) -> SectionRef {
        self.read(
            Query::SectionIdentity,
            Some(name),
            None,
            self.env.section_identity(name),
        )
    }
    fn section_ref(&self, section: &SectionRef) -> Option<(u64, u64)> {
        self.read(
            Query::SectionRef,
            None,
            Some(section),
            self.env.section_ref(section),
        )
    }
    fn section_exists(&self, name: &[u8]) -> bool {
        self.read(
            Query::SectionExists,
            Some(name),
            None,
            self.env.section_exists(name),
        )
    }
    fn section_has_at(&self, name: &[u8]) -> bool {
        self.read(
            Query::SectionHasAt,
            Some(name),
            None,
            self.env.section_has_at(name),
        )
    }
    fn section_vma_processed(&self, name: &[u8]) -> bool {
        self.read(
            Query::SectionVmaProcessed,
            Some(name),
            None,
            self.env.section_vma_processed(name),
        )
    }
    fn section_lma(&self, name: &[u8]) -> Option<u64> {
        self.read(
            Query::SectionLma,
            Some(name),
            None,
            self.env.section_lma(name),
        )
    }
    fn region(&self, name: &[u8]) -> Option<(u64, u64)> {
        self.read(Query::Region, Some(name), None, self.env.region(name))
    }
    fn region_origin(&self, name: &[u8]) -> Option<u64> {
        self.read(
            Query::RegionOrigin,
            Some(name),
            None,
            self.env.region_origin(name),
        )
    }
    fn region_length(&self, name: &[u8]) -> Option<u64> {
        self.read(
            Query::RegionLength,
            Some(name),
            None,
            self.env.region_length(name),
        )
    }
    fn data_segment_page_size(&self) -> u64 {
        self.read(
            Query::DataSegmentPageSize,
            None,
            None,
            self.env.data_segment_page_size(),
        )
    }
    fn relro_adjustment(&self) -> Option<bald_script_relro_types::RelroAdjustment> {
        self.read(
            Query::RelroAdjustment,
            None,
            None,
            self.env.relro_adjustment(),
        )
    }
    fn defers(&self, name: &[u8]) -> bool {
        self.read(Query::Defers, Some(name), None, self.env.defers(name))
    }
    fn headers_size(&self) -> u64 {
        self.read(Query::HeadersSize, None, None, self.env.headers_size())
    }
    fn max_page_size(&self) -> u64 {
        self.read(Query::MaxPageSize, None, None, self.env.max_page_size())
    }
    fn common_page_size(&self) -> u64 {
        self.read(
            Query::CommonPageSize,
            None,
            None,
            self.env.common_page_size(),
        )
    }
    fn segment_start(&self, name: &str) -> Option<u64> {
        self.read(
            Query::SegmentStart,
            Some(name.as_bytes()),
            None,
            self.env.segment_start(name),
        )
    }
    fn section_align(&self, name: &[u8]) -> Option<u64> {
        self.read(
            Query::SectionAlign,
            Some(name),
            None,
            self.env.section_align(name),
        )
    }
    fn relro_enabled(&self) -> bool {
        self.read(Query::RelroEnabled, None, None, self.env.relro_enabled())
    }
    fn note_relro_end(&self, raw: u64, rounded: u64, prefix_end: u64) {
        self.env.note_relro_end(raw, rounded, prefix_end);
        self.effects
            .borrow_mut()
            .push(Effect::Relro(raw, rounded, prefix_end));
    }
    fn note_headers_read(&self) {
        self.env.note_headers_read();
        self.effects.borrow_mut().push(Effect::Headers);
    }
    fn note_data_segment(&self, address: u64, page: u64) {
        self.env.note_data_segment(address, page);
        self.effects.borrow_mut().push(Effect::Data(address, page));
    }
    fn note_assert(&self, message: &[u8]) -> bool {
        // Assertions belong to the current pass and its diagnostics.
        self.reusable.set(false);
        self.env.note_assert(message)
    }
    fn effect_checkpoint(&self) -> Option<Box<dyn FnOnce() + '_>> {
        // Restoring the inner environment would not rewind `effects`; the
        // caller of the trace owns the only transaction.
        None
    }
}
/// Replay a recorded read through the reader shared with the conformance test.
fn matches(read: &Read, env: &dyn Env) -> Option<bool> {
    let value = observe(
        env,
        Query::from_id(read.method)?,
        read.name.as_deref(),
        read.section.as_ref(),
    )?;
    Some(value == read.value)
}
pub fn eval_in_section(
    expression: &Expr,
    env: &dyn Env,
    section: Option<&SectionRef>,
    session: Option<&Session>,
) -> bald_error::Result<(u64, SymbolSection)> {
    let Some(session) = session else {
        return bald_script_expr::eval::eval_in_section(expression, env, section);
    };
    let mut key = Key::default();
    key.bytes(b"script-expression-v14");
    key.bytes(format!("{expression:?}").as_bytes());
    key.bytes(format!("{section:?}").as_bytes());
    key.word(env.dot());
    key.word(env.headers_size());
    key.word(env.max_page_size());
    key.word(env.common_page_size());
    let key = key.finish();
    if let Some(bytes) = session.probe_plan("script-expressions", key)
        && let Ok(record) = serde_json::from_slice::<Record>(&bytes)
        && validate(&record, env)
    {
        for effect in &record.effects {
            apply(effect, env);
        }
        session.accept_plan("script-expressions", key, bytes);
        return Ok(record.result);
    }
    let trace = Trace {
        env,
        reads: RefCell::default(),
        effects: RefCell::default(),
        reusable: Cell::new(true),
    };
    let result = bald_script_expr::eval::eval_in_section(expression, &trace, section)?;
    if trace.reusable.get()
        && (trace.reads.borrow().iter().all(|r| r.effects == 0)
            || env.effect_checkpoint().is_some())
    {
        let record = Record {
            reads: trace.reads.into_inner(),
            effects: trace.effects.into_inner(),
            result: result.clone(),
        };
        if let Ok(bytes) = serde_json::to_vec(&record) {
            session.record(key, &bytes);
        }
    }
    Ok(result)
}

fn apply(effect: &Effect, env: &dyn Env) {
    match *effect {
        Effect::Headers => env.note_headers_read(),
        Effect::Relro(raw, rounded, prefix_end) => env.note_relro_end(raw, rounded, prefix_end),
        Effect::Data(address, page) => env.note_data_segment(address, page),
    }
}
fn validate(record: &Record, env: &dyn Env) -> bool {
    let stateful = record.reads.iter().any(|r| r.effects != 0);
    let restore = if stateful {
        let Some(restore) = env.effect_checkpoint() else {
            return false;
        };
        Some(restore)
    } else {
        None
    };
    let mut at = 0;
    let valid = record.reads.iter().all(|read| {
        if read.effects < at || read.effects > record.effects.len() {
            return false;
        }
        for effect in &record.effects[at..read.effects] {
            apply(effect, env);
        }
        at = read.effects;
        matches(read, env) == Some(true)
    });
    if let Some(restore) = restore {
        restore();
    }
    valid
}
#[cfg(test)]
mod tests;

/// GNU dot assignments have a distinct VMA-processing phase. Other values
/// retain the ordinary dependency-traced expression reuse path.
#[inline]
pub fn eval_assignment(
    e: &Expr,
    env: &dyn Env,
    section: Option<&SectionRef>,
    reuse: Option<&bald_relink_reuse::Session>,
    dot: bool,
) -> bald_error::Result<(u64, SymbolSection)> {
    if dot && !env.lld() {
        bald_script_expr::eval::eval_dot(e, env, section)
    } else {
        eval_in_section(e, env, section, reuse)
    }
}
