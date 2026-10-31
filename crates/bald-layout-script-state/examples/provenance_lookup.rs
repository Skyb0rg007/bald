use bald_layout_script_empty::EmptySections;
use bald_layout_script_state::LayoutEnv;
use bald_script_env::SectionRef;
use bald_script_expr::Expr;
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;
use std::cell::Cell;

fn main() {
    let mut script = Sections::default();
    script.lld = true;
    let mut values = FxHashMap::default();
    let mut sections = FxHashMap::default();
    let mut expressions = Vec::new();
    for index in 0..1000 {
        let name = format!("alias{index}");
        values.insert(name.as_bytes().to_vec(), index as u64);
        let section = if index % 3 == 0 {
            SymbolSection::BodyDot(SectionRef::Output(0))
        } else {
            SymbolSection::Section(SectionRef::Output(0))
        };
        sections.insert(name.as_bytes().to_vec(), section);
        expressions.push(Expr::Sym(name.into()));
    }
    let environment = LayoutEnv {
        relocatable: false,
        assignment: None,
        defined_at: None,
        sc: &script,
        dot: 0,
        dot_section: None,
        syms: &values,
        sym_sections: &sections,
        previous: None,
        asserts: None,
        body: &FxHashMap::default(),
        outsecs: &[],
        placed: &[],
        regions: &[],
        prev: &FxHashMap::default(),
        objsyms: &FxHashMap::default(),
        relro_end: &Cell::new(None),
        dataseg: &Cell::new(None),
        headers_used: &std::cell::Cell::new(false),
        prev_relro_len: None,
        headers_size: 0,
        page: 0x1000,
        empty: &EmptySections::default(),
    };
    let mut sum = 0;
    for _ in 0..100 {
        for expression in std::hint::black_box(&expressions) {
            let (value, section) = bald_script_expr::eval::eval_in_section(
                std::hint::black_box(expression),
                &environment,
                None,
            )
            .unwrap();
            sum += value;
            std::hint::black_box(section);
        }
    }
    println!("{sum}");
}
