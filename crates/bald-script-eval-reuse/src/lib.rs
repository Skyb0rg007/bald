//! Retain successful script expression results with the environment reads
//! they actually consumed. Untaken branches introduce no dependencies.
use bald_relink_reuse::{Key, Session};
use bald_script_expr::eval::SymbolSection;
use bald_script_expr::{Env, Expr, SectionRef};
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
        method: u8,
        name: Option<&[u8]>,
        section: Option<&SectionRef>,
        value: T,
    ) -> T {
        match serde_json::to_value(&value) {
            Ok(encoded) => self.reads.borrow_mut().push(Read {
                effects: self.effects.borrow().len(),
                method,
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
    fn lld(&self) -> bool {
        self.read(20, None, None, self.env.lld())
    }
    fn dot(&self) -> u64 {
        self.read(0, None, None, self.env.dot())
    }
    fn dot_section(&self) -> Option<SectionRef> {
        self.read(21, None, None, self.env.dot_section())
    }
    fn dot_provenance(&self) -> (Option<SectionRef>, bool) {
        self.read(26, None, None, self.env.dot_provenance())
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        self.read(1, Some(name), None, self.env.symbol(name))
    }
    fn symbol_provenance(
        &self,
        name: &[u8],
    ) -> (Option<SectionRef>, bald_script_expr::SymbolOrigin) {
        self.read(25, Some(name), None, self.env.symbol_provenance(name))
    }
    fn symbol_from_dot(&self, name: &[u8]) -> bool {
        self.read(24, Some(name), None, self.env.symbol_from_dot(name))
    }
    fn symbol_section(&self, name: &[u8]) -> Option<SectionRef> {
        self.read(2, Some(name), None, self.env.symbol_section(name))
    }
    fn sane_expr(&self) -> bool {
        self.read(3, None, None, self.env.sane_expr())
    }
    fn defined(&self, name: &[u8]) -> bool {
        self.read(4, Some(name), None, self.env.defined(name))
    }
    fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
        self.read(5, Some(name), None, self.env.section(name))
    }
    fn section_identity(&self, name: &[u8]) -> SectionRef {
        self.read(6, Some(name), None, self.env.section_identity(name))
    }
    fn section_ref(&self, section: &SectionRef) -> Option<(u64, u64)> {
        self.read(7, None, Some(section), self.env.section_ref(section))
    }
    fn section_exists(&self, name: &[u8]) -> bool {
        self.read(8, Some(name), None, self.env.section_exists(name))
    }
    fn section_lma(&self, name: &[u8]) -> Option<u64> {
        self.read(9, Some(name), None, self.env.section_lma(name))
    }
    fn region(&self, name: &[u8]) -> Option<(u64, u64)> {
        self.read(10, Some(name), None, self.env.region(name))
    }
    fn region_origin(&self, name: &[u8]) -> Option<u64> {
        self.read(22, Some(name), None, self.env.region_origin(name))
    }
    fn region_length(&self, name: &[u8]) -> Option<u64> {
        self.read(23, Some(name), None, self.env.region_length(name))
    }
    fn data_segment_page_size(&self) -> u64 {
        self.read(11, None, None, self.env.data_segment_page_size())
    }
    fn relro_adjustment(&self) -> Option<bald_script_relro_types::RelroAdjustment> {
        self.read(12, None, None, self.env.relro_adjustment())
    }
    fn defers(&self, name: &[u8]) -> bool {
        self.read(13, Some(name), None, self.env.defers(name))
    }
    fn headers_size(&self) -> u64 {
        self.read(14, None, None, self.env.headers_size())
    }
    fn max_page_size(&self) -> u64 {
        self.read(15, None, None, self.env.max_page_size())
    }
    fn common_page_size(&self) -> u64 {
        self.read(16, None, None, self.env.common_page_size())
    }
    fn segment_start(&self, name: &str) -> Option<u64> {
        self.read(
            17,
            Some(name.as_bytes()),
            None,
            self.env.segment_start(name),
        )
    }
    fn section_align(&self, name: &[u8]) -> Option<u64> {
        self.read(18, Some(name), None, self.env.section_align(name))
    }
    fn relro_enabled(&self) -> bool {
        self.read(19, None, None, self.env.relro_enabled())
    }
    fn note_relro_end(&self, raw: u64, rounded: u64, prefix_end: u64) {
        self.env.note_relro_end(raw, rounded, prefix_end);
        self.effects
            .borrow_mut()
            .push(Effect::Relro(raw, rounded, prefix_end));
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
}
fn matches(read: &Read, env: &dyn Env) -> Option<bool> {
    let value = match read.method {
        0 => serde_json::to_value(env.dot()).ok()?,
        1 => serde_json::to_value(env.symbol(read.name.as_deref()?)).ok()?,
        2 => serde_json::to_value(env.symbol_section(read.name.as_deref()?)).ok()?,
        3 => serde_json::to_value(env.sane_expr()).ok()?,
        4 => serde_json::to_value(env.defined(read.name.as_deref()?)).ok()?,
        5 => serde_json::to_value(env.section(read.name.as_deref()?)).ok()?,
        6 => serde_json::to_value(env.section_identity(read.name.as_deref()?)).ok()?,
        7 => serde_json::to_value(env.section_ref(read.section.as_ref()?)).ok()?,
        8 => serde_json::to_value(env.section_exists(read.name.as_deref()?)).ok()?,
        9 => serde_json::to_value(env.section_lma(read.name.as_deref()?)).ok()?,
        10 => serde_json::to_value(env.region(read.name.as_deref()?)).ok()?,
        11 => serde_json::to_value(env.data_segment_page_size()).ok()?,
        12 => serde_json::to_value(env.relro_adjustment()).ok()?,
        13 => serde_json::to_value(env.defers(read.name.as_deref()?)).ok()?,
        14 => serde_json::to_value(env.headers_size()).ok()?,
        15 => serde_json::to_value(env.max_page_size()).ok()?,
        16 => serde_json::to_value(env.common_page_size()).ok()?,
        17 => serde_json::to_value(
            env.segment_start(std::str::from_utf8(read.name.as_deref()?).ok()?),
        )
        .ok()?,
        18 => serde_json::to_value(env.section_align(read.name.as_deref()?)).ok()?,
        19 => serde_json::to_value(env.relro_enabled()).ok()?,
        20 => serde_json::to_value(env.lld()).ok()?,
        21 => serde_json::to_value(env.dot_section()).ok()?,
        22 => serde_json::to_value(env.region_origin(read.name.as_deref()?)).ok()?,
        23 => serde_json::to_value(env.region_length(read.name.as_deref()?)).ok()?,
        24 => serde_json::to_value(env.symbol_from_dot(read.name.as_deref()?)).ok()?,
        25 => serde_json::to_value(env.symbol_provenance(read.name.as_deref()?)).ok()?,
        26 => serde_json::to_value(env.dot_provenance()).ok()?,
        _ => return None,
    };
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
    key.bytes(b"script-expression-v13");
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
