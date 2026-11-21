//! A generated C program: a hub that checksums every function and global,
//! and units (one object each) that define them. Edits change this model;
//! the sources are rendered from it, so an edit that is undone renders the
//! very same text again.

use crate::rng::Rng;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Vis {
    Default,
    Hidden,
    Protected,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Data,
    Rodata,
    Bss,
    Tls,
}

#[derive(Clone, Debug)]
pub struct Func {
    pub(crate) name: String,
    pub(crate) base: u32,
    /// (template, constant) pairs; see [`op`].
    pub(crate) ops: Vec<(u8, u32)>,
    pub(crate) weak: bool,
    pub(crate) vis: Vis,
    /// A function this one calls while its depth argument is positive.
    pub(crate) calls: Option<String>,
    /// A global whose first element this one adds in.
    pub(crate) uses: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Global {
    pub name: String,
    pub kind: Kind,
    pub values: Vec<u32>,
    pub(crate) weak: bool,
    pub(crate) vis: Vis,
}

#[derive(Clone, Debug)]
pub struct Unit {
    pub id: u32,
    pub(crate) funcs: Vec<Func>,
    pub globals: Vec<Global>,
    /// Linked as an archive member rather than a loose object.
    pub archived: bool,
    /// Named on the command line through a symlink to a versioned object.
    pub symlinked: bool,
    /// Index into [`Dialect::opt_levels`].
    pub opt: usize,
    /// `-ffunction-sections -fdata-sections`.
    pub sections: bool,
}

/// What a target's C compiler and linker accept.
#[derive(Clone, Debug)]
pub struct Dialect {
    pub tls: bool,
    pub weak: bool,
    pub visibilities: &'static [Vis],
    pub opt_levels: &'static [&'static str],
    /// Text after the hub's `fuzz_check`: the program's entry, which prints
    /// or returns its result.
    pub hub_tail: &'static str,
    /// A function every generated function calls (a stack walk).
    pub call_hook: Option<&'static str>,
    /// A section named by an identifier, where every third unit keeps a
    /// word for each of its functions, which the function reads: a table
    /// the hub walks from `__start_` to `__stop_`, whose members a
    /// collecting link keeps by what reaches them.
    pub table: Option<&'static str>,
    /// Functions of the C library (`int f(void)`) that some generated
    /// functions call, and some uncalled companions of theirs: a link that
    /// collects unused sections imports each only for code it keeps.
    pub imports: &'static [&'static str],
    /// ELF constructs a re-placing patch treats apart: a function that
    /// is one return while it has an even number of operations, too short
    /// to leave a jump where it was when it grows; a table of addresses
    /// beside a global, which the loader relocates and then protects and
    /// which grows with it; and a tentative definition, which selects an
    /// archive's member as any definition does.
    pub elf: bool,
}

#[derive(Clone, Debug)]
pub struct Program {
    pub units: Vec<Unit>,
    pub(crate) next_id: u32,
}

/// Render one body operation.
fn op(template: u8, k: u32) -> String {
    match template % 5 {
        0 => format!("a += {k}u;"),
        1 => format!("a ^= {k}u;"),
        2 => format!("a = a * {}u;", k | 1),
        3 => format!("a = (a << {0}) | (a >> {1});", k % 31 + 1, 31 - k % 31),
        _ => format!("a -= x ^ {k}u;"),
    }
}

fn attrs(weak: bool, vis: Vis) -> String {
    let mut text = String::new();
    if weak {
        text.push_str("__attribute__((weak)) ");
    }
    match vis {
        Vis::Default => {}
        Vis::Hidden => text.push_str("__attribute__((visibility(\"hidden\"))) "),
        Vis::Protected => text.push_str("__attribute__((visibility(\"protected\"))) "),
    }
    text
}

fn declaration(global: &Global) -> String {
    let (qualifier, length) = match global.kind {
        Kind::Rodata => ("extern const", global.values.len()),
        Kind::Tls => ("extern __thread", global.values.len()),
        Kind::Data | Kind::Bss => ("extern", global.values.len()),
    };
    format!("{qualifier} unsigned {}[{length}];\n", global.name)
}

/// Whether `func` has a short companion the hub calls.
fn has_tiny(func: &Func) -> bool {
    !func.weak && func.base.is_multiple_of(4)
}

/// Whether a unit hands out `func`'s address through a local name of it,
/// which the hub compares with the address the name has: a function that
/// moves must have one address, however it is reached.
fn has_address(func: &Func) -> bool {
    func.base % 3 == 1
}

/// Whether `func` has a second global name (as a constructor has two).
fn has_twin(func: &Func) -> bool {
    !func.weak && func.base % 4 == 3
}

/// Whether `func` ends in a switch the compiler makes a jump table of.
fn has_switch(func: &Func) -> bool {
    func.base % 3 == 2
}

/// Whether `global` has a table of its address the hub reads.
fn has_table(global: &Global) -> bool {
    !global.weak && global.kind != Kind::Tls && global.values.len().is_multiple_of(2)
}

/// Whether `global` is defined tentatively.
fn tentative(global: &Global) -> bool {
    global.kind == Kind::Bss && !global.weak && global.vis == Vis::Default && global.values.len().is_multiple_of(3)
}

fn definition(global: &Global, dialect: &Dialect) -> String {
    let attrs = attrs(global.weak, global.vis);
    let attrs = if dialect.elf && tentative(global) { "__attribute__((common)) ".to_string() } else { attrs };
    let length = global.values.len();
    let init = || {
        let values: Vec<String> = global.values.iter().map(|v| format!("{v}u")).collect();
        format!(" = {{{}}}", values.join(", "))
    };
    match global.kind {
        Kind::Data => format!("{attrs}unsigned {}[{length}]{};\n", global.name, init()),
        Kind::Rodata => format!("{attrs}const unsigned {}[{length}]{};\n", global.name, init()),
        Kind::Bss => format!("{attrs}unsigned {}[{length}];\n", global.name),
        Kind::Tls => format!("{attrs}__thread unsigned {}[{length}]{};\n", global.name, init()),
    }
}

impl Program {
    /// A fresh program of a few units.
    pub fn generate(rng: &mut Rng, dialect: &Dialect) -> Program {
        let mut program = Program { units: Vec::new(), next_id: 0 };
        for _ in 0..rng.range(2, 5) {
            program.add_unit(rng, dialect);
        }
        program
    }

    pub(crate) fn new_name(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}{}", self.next_id)
    }

    pub(crate) fn random_kind(rng: &mut Rng, dialect: &Dialect) -> Kind {
        let kinds = [Kind::Data, Kind::Rodata, Kind::Bss, Kind::Tls];
        let count = if dialect.tls { 4 } else { 3 };
        kinds[rng.below(count)]
    }

    pub(crate) fn random_func(&mut self, rng: &mut Rng) -> Func {
        let name = self.new_name("fuzz_f");
        let calls = self.func_names();
        let globals = self.global_names();
        Func {
            name,
            base: rng.range(1, 100),
            ops: (0..rng.range(1, 6)).map(|_| (rng.below(5) as u8, rng.range(1, 100))).collect(),
            weak: false,
            vis: Vis::Default,
            calls: (!calls.is_empty() && rng.chance(60)).then(|| rng.pick(&calls).clone()),
            uses: (!globals.is_empty() && rng.chance(40)).then(|| rng.pick(&globals).clone()),
        }
    }

    pub(crate) fn random_global(&mut self, rng: &mut Rng, dialect: &Dialect) -> Global {
        Global {
            name: self.new_name("fuzz_g"),
            kind: Self::random_kind(rng, dialect),
            values: (0..rng.range(1, 9)).map(|_| rng.range(1, 1000)).collect(),
            weak: false,
            vis: Vis::Default,
        }
    }

    pub(crate) fn add_unit(&mut self, rng: &mut Rng, dialect: &Dialect) {
        self.next_id += 1;
        let mut unit = Unit {
            id: self.next_id,
            funcs: Vec::new(),
            globals: Vec::new(),
            archived: rng.chance(25),
            symlinked: rng.chance(15),
            opt: rng.below(dialect.opt_levels.len()),
            sections: rng.chance(50),
        };
        for _ in 0..rng.range(0, 3) {
            let mut global = self.random_global(rng, dialect);
            global.weak = dialect.weak && rng.chance(15);
            unit.globals.push(global);
        }
        // Calls and uses may name this unit's own definitions too.
        self.units.push(unit);
        let index = self.units.len() - 1;
        for _ in 0..rng.range(1, 4) {
            let mut func = self.random_func(rng);
            func.weak = dialect.weak && rng.chance(20);
            func.vis = *rng.pick(dialect.visibilities);
            self.units[index].funcs.push(func);
        }
    }

    /// Every defined function name, once each, sorted.
    pub fn func_names(&self) -> Vec<String> {
        let mut names: Vec<String> =
            self.units.iter().flat_map(|unit| unit.funcs.iter().map(|func| func.name.clone())).collect();
        names.sort();
        names.dedup();
        names
    }

    pub(crate) fn global_names(&self) -> Vec<String> {
        let mut names: Vec<String> =
            self.units.iter().flat_map(|unit| unit.globals.iter().map(|global| global.name.clone())).collect();
        names.sort();
        names
    }

    pub(crate) fn global(&self, name: &str) -> Option<&Global> {
        self.units.iter().flat_map(|unit| unit.globals.iter()).find(|global| global.name == name)
    }

    fn func_definitions(&self) -> impl Iterator<Item = &Func> {
        self.units.iter().flat_map(|unit| unit.funcs.iter())
    }

    /// Whether a strong definition of `name` exists anywhere.
    pub(crate) fn has_strong(&self, name: &str) -> bool {
        self.func_definitions().any(|f| f.name == name && !f.weak)
    }

    /// Drop references to functions and globals that no longer exist.
    pub fn prune(&mut self) {
        let funcs = self.func_names();
        let globals = self.global_names();
        for func in self.units.iter_mut().flat_map(|unit| unit.funcs.iter_mut()) {
            if func.calls.as_ref().is_some_and(|name| !funcs.contains(name)) {
                func.calls = None;
            }
            if func.uses.as_ref().is_some_and(|name| !globals.contains(name)) {
                func.uses = None;
            }
        }
    }

    pub fn unit_source(&self, unit: &Unit, dialect: &Dialect) -> String {
        let mut text = format!("/* unit {} */\n", unit.id);
        let own: Vec<&str> = unit.funcs.iter().map(|f| f.name.as_str()).collect();
        let mut extern_funcs: Vec<&str> =
            unit.funcs.iter().filter_map(|f| f.calls.as_deref()).filter(|name| !own.contains(name)).collect();
        extern_funcs.sort();
        extern_funcs.dedup();
        for name in extern_funcs {
            text.push_str(&format!("unsigned {name}(unsigned, int);\n"));
        }
        let mut used: Vec<&str> = unit.funcs.iter().filter_map(|f| f.uses.as_deref()).collect();
        used.sort();
        used.dedup();
        for name in used {
            if !unit.globals.iter().any(|g| g.name == name)
                && let Some(global) = self.global(name)
            {
                text.push_str(&declaration(global));
            }
        }
        if let Some(hook) = dialect.call_hook {
            text.push_str(&format!("unsigned {hook}(void);\n"));
        }
        for global in &unit.globals {
            text.push_str(&definition(global, dialect));
            if dialect.elf && has_table(global) {
                let (name, length) = (&global.name, global.values.len());
                text.push_str(&format!("const void *const fuzz_at_{name}[{length}] = {{ {name}, {name} }};\n"));
            }
        }
        if dialect.elf {
            text.push_str("extern volatile unsigned fuzz_tiny_sink;\n");
        }
        for func in unit.funcs.iter().filter(|func| dialect.elf && has_tiny(func)) {
            let body =
                if func.ops.len() % 2 == 0 { String::new() } else { format!(" fuzz_tiny_sink += {}u; ", func.base) };
            let attributes = "__attribute__((noinline, nocf_check))";
            text.push_str(&format!("{attributes} void fuzz_tiny_{}(void) {{{body}}}\n", func.name));
        }
        let table = dialect.table.filter(|_| unit.id.is_multiple_of(3));
        for (index, func) in unit.funcs.iter().enumerate() {
            if let Some(table) = table {
                let member = format!("static volatile unsigned fuzz_member_{index}");
                text.push_str(&format!("{member} __attribute__((section(\"{table}\"))) = {}u;\n", func.base));
            }
        }
        for func in &unit.funcs {
            // Forward declarations let a unit's functions call each other.
            text.push_str(&format!("unsigned {}(unsigned, int);\n", func.name));
        }
        for name in dialect.imports {
            text.push_str(&format!("int {name}(void);\n"));
        }
        // Chosen by a function's base, which an edit changes: the call it
        // makes itself, and the one its companion makes, which the function
        // calls only while it has an odd number of operations.
        let import = |func: &Func, every: u32| {
            let pick = dialect.imports.get((func.base / every) as usize % dialect.imports.len().max(1));
            pick.filter(|_| func.base.is_multiple_of(every))
        };
        for (index, func) in unit.funcs.iter().enumerate() {
            let idle = format!("fuzz_idle_{}_{index}", unit.id);
            if let Some(callee) = import(func, 3) {
                let returns = format!("{{ return (unsigned){callee}(); }}");
                text.push_str(&format!("__attribute__((noinline)) unsigned {idle}(void) {returns}\n"));
            }
            text.push_str(&format!(
                "{}__attribute__((noinline)) unsigned {}(unsigned x, int d) {{\n  unsigned a = x + {}u;\n",
                attrs(func.weak, func.vis),
                func.name,
                func.base
            ));
            for &(template, k) in &func.ops {
                text.push_str(&format!("  {}\n", op(template, k)));
            }
            if let Some(callee) = &func.calls {
                text.push_str(&format!("  if (d > 0) a += {callee}(a, d - 1);\n"));
            }
            if let Some(global) = &func.uses {
                text.push_str(&format!("  a += {global}[0];\n"));
            }
            if let Some(hook) = dialect.call_hook {
                text.push_str(&format!("  a += {hook}();\n"));
            }
            if table.is_some() {
                text.push_str(&format!("  a += fuzz_member_{index};\n"));
            }
            if let Some(callee) = import(func, 7) {
                text.push_str(&format!("  a += (unsigned)({callee}() < 0);\n"));
            }
            if import(func, 3).is_some() && func.ops.len() % 2 == 1 {
                text.push_str(&format!("  a += {idle}() * 0u;\n"));
            }
            if dialect.elf && has_switch(func) {
                // Each case another kind of statement: a table of jumps,
                // not one of values.
                let k = func.base;
                text.push_str(&format!(
                    "  switch (a & 7u) {{\n  case 0: a += {k}u; break;\n  case 1: a ^= {k}u; break;\n  \
                     case 2: a = a * {}u; break;\n  case 3: a -= x; break;\n  case 4: a = (a << 3) | (a >> 29); break;\n  \
                     case 5: a += x * 3u; break;\n  case 6: a = ~a; break;\n  default: a -= {k}u; break;\n  }}\n",
                    k | 1
                ));
            }
            if dialect.elf {
                // A copy of the unit kept in a second archive tells itself
                // from this one: the program's result says which a link took.
                text.push_str("#ifdef FUZZ_DUP\n  a += 1u;\n#endif\n");
            }
            text.push_str("  return a;\n}\n");
            let (id, name) = (unit.id, &func.name);
            if dialect.elf && has_address(func) {
                let kind = "unsigned (unsigned, int)";
                text.push_str(&format!(
                    "static __typeof__({kind}) fuzz_inner_{id}_{name} __attribute__((alias(\"{name}\")));\n"
                ));
                // Through code, or through a word the loader relocates.
                let held = if func.base % 2 == 0 {
                    format!("static __typeof__({kind}) *volatile const held = fuzz_inner_{id}_{name}; return held;")
                } else {
                    format!("return fuzz_inner_{id}_{name};")
                };
                text.push_str(&format!(
                    "__attribute__((noinline)) __typeof__({kind}) *fuzz_addr_{id}_{name}(void) {{ {held} }}\n"
                ));
            }
            if dialect.elf && has_twin(func) {
                text.push_str(&format!(
                    "__typeof__(unsigned (unsigned, int)) fuzz_twin_{id}_{name} __attribute__((alias(\"{name}\")));\n"
                ));
            }
        }
        text
    }

    /// The hub: `fuzz_check` folds every function's result and every
    /// global's elements into one value.
    pub fn hub_source(&self, dialect: &Dialect) -> String {
        let mut text = String::from("/* hub */\n");
        let funcs = self.func_names();
        // What only an archive's member defines, of every other one with
        // no thread-local data, the hub refers to weakly: a link takes the
        // member only while a unit calls or reads something of it, which
        // an edit gives and takes away.
        let optional = |unit: &&Unit| {
            dialect.elf && unit.archived && unit.id % 2 == 1 && unit.globals.iter().all(|g| g.kind != Kind::Tls)
        };
        let required: std::collections::HashSet<&str> = (self.units.iter().filter(|unit| !optional(unit)))
            .flat_map(|unit| {
                unit.funcs.iter().map(|f| f.name.as_str()).chain(unit.globals.iter().map(|g| g.name.as_str()))
            })
            .collect();
        let weak = |name: &str| if required.contains(name) { "" } else { " __attribute__((weak))" };
        let guard =
            |name: &str, symbol: &str| if required.contains(name) { String::new() } else { format!("if ({symbol}) ") };
        for name in &funcs {
            text.push_str(&format!("unsigned {name}(unsigned, int){};\n", weak(name)));
        }
        let globals: Vec<&Global> = self.units.iter().flat_map(|u| u.globals.iter()).collect();
        for global in &globals {
            let declared = declaration(global);
            text.push_str(&format!("{}{};\n", declared.trim_end_matches(";\n"), weak(&global.name)));
        }
        if let Some(table) = dialect.table {
            let bound = |end: &str| format!("extern volatile unsigned __{end}_{table}[] __attribute__((weak));\n");
            text.push_str(&(bound("start") + &bound("stop")));
        }
        let tiny: Vec<&Func> =
            (self.units.iter().flat_map(|unit| &unit.funcs)).filter(|func| dialect.elf && has_tiny(func)).collect();
        let tables: Vec<&Global> = globals.iter().copied().filter(|global| dialect.elf && has_table(global)).collect();
        for func in &tiny {
            text.push_str(&format!("void fuzz_tiny_{}(void){};\n", func.name, weak(&func.name)));
        }
        for global in &tables {
            text.push_str(&format!("extern const void *const fuzz_at_{}[]{};\n", global.name, weak(&global.name)));
        }
        if dialect.elf {
            text.push_str("volatile unsigned fuzz_tiny_sink;\n");
        }
        // Each unit's own names for its functions: told by the unit, which
        // may hold a copy another unit's overrides.
        let mut checks = String::new();
        for unit in self.units.iter().filter(|_| dialect.elf) {
            let (weak, id) = (if optional(&unit) { " __attribute__((weak))" } else { "" }, unit.id);
            let guard = |symbol: &str| if optional(&unit) { format!("if ({symbol}) ") } else { String::new() };
            for func in &unit.funcs {
                let name = &func.name;
                if has_address(func) {
                    let get = format!("fuzz_addr_{id}_{name}");
                    text.push_str(&format!("__typeof__(unsigned (unsigned, int)) *{get}(void){weak};\n"));
                    checks.push_str(&format!("  {}h = h * 31u + ({get}() == {name});\n", guard(&get)));
                }
                if has_twin(func) {
                    let twin = format!("fuzz_twin_{id}_{name}");
                    text.push_str(&format!("unsigned {twin}(unsigned, int){weak};\n"));
                    checks.push_str(&format!("  {}h = h * 31u + {twin}(h, 1) + ({twin} == {name});\n", guard(&twin)));
                }
            }
        }
        text.push_str("unsigned fuzz_check(void) {\n  unsigned h = 1;\n");
        for name in &funcs {
            text.push_str(&format!("  {}h = h * 31u + {name}(h, 2);\n", guard(name, name)));
        }
        for func in &tiny {
            let tiny = format!("fuzz_tiny_{}", func.name);
            text.push_str(&format!("  {}{tiny}();\n  h = h * 31u + fuzz_tiny_sink;\n", guard(&func.name, &tiny)));
        }
        for global in &tables {
            let (name, last) = (&global.name, global.values.len() - 1);
            let table = format!("fuzz_at_{name}");
            text.push_str(&format!(
                "  {}h = h * 31u + *(const unsigned *){table}[0] + ({table}[{last}] != 0);\n",
                guard(name, &table)
            ));
        }
        for global in &globals {
            for index in 0..global.values.len() {
                let name = &global.name;
                text.push_str(&format!("  {}h = h * 31u + {name}[{index}];\n", guard(name, name)));
            }
        }
        text.push_str(&checks);
        if let Some(table) = dialect.table {
            let walk = format!("for (volatile unsigned *m = __start_{table}; m < __stop_{table}; m++)");
            text.push_str(&format!("  {walk} h = h * 31u + *m;\n"));
        }
        text.push_str("  return h;\n}\n");
        text.push_str(dialect.hub_tail);
        text
    }
}
