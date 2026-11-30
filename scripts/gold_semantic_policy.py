"""Semantic companions for symbol policy, ICF, diagnostics and TLS code."""
import re
import sys
import os
import json

from gold_semantic_support import require, section, symbols, mapped


def defsym(c):
    """--defsym copies function type, visibility and address; a hidden alias is not exported."""
    image=c.replay("defsym_test");e=c.elf(image);s=symbols(e)
    require(s["bar"]["value"]==s["foo"]["value"],"alias has a different address")
    require(s["bar"]["type"]==s["foo"]["type"]==2,"alias lost function type")
    alias, target = s["bar"], s["foo"]
    hidden = alias["vis"] == target["vis"] == 2
    localized = alias["bind"] == target["bind"] == 0
    require(hidden or localized, "alias lost hidden visibility")
    require(not any(s["name"]=="bar" for t in e.sections if t["type"]==11 for s in e.symbols(t)),"hidden alias exported")
    c.observations.append({"alias_binding":s["bar"]["bind"]});c.inspect(image);c.execute(image)


def archive_exclusion(c):
    """Excluded archive symbols stay private while eligible library symbols export."""
    image = c.replay("exclude_libs_test", extra=["--export-dynamic"])
    e = c.elf(image)
    regular = symbols(e)
    exported = {s["name"] for table in e.sections if table["type"] == 11 for s in e.symbols(table) if s["shndx"]}
    for library in (1, 2, 3):
        for visibility in ("default", "protected", "hidden", "internal"):
            name = f"lib{library}_{visibility}"
            require(name in regular, "missing archive definition: " + name)
            should_export = library == 2 and visibility in ("default", "protected")
            require((name in exported) == should_export, "wrong dynamic export policy: " + name)
    c.execute(image)


def retained_sections(c):
    """GC keeps retained symbols and numbered preinit data in either layout."""
    names = symbols(c.elf(c.replay("retain_1")))
    required = {
        "fnretain1", "lsretain0.2", "lsretain1.1", "lsretain2.0",
        "retain0", "retain1", "retain2", "sretain0", "sretain1", "sretain2",
    }
    require(required <= names.keys(), "garbage collection lost retained symbols")
    require(not any("discard" in name for name in names), "garbage collection kept discarded symbols")

    image = c.replay("retain_2")
    e = c.elf(image)
    dynamic = c.command(["readelf", "-dW", image])
    for tag in ("INIT_ARRAY", "INIT_ARRAYSZ", "FINI_ARRAY", "FINI_ARRAYSZ"):
        require(dynamic.count(f"({tag})") == 1, "missing or duplicate " + tag)
    merged = any(s["name"] == ".preinit_array" for s in e.sections)
    name = ".preinit_array" if merged else ".preinit_array.01000"
    preinit = section(e, name)
    require(preinit["type"] == 16 and preinit["size"] >= (8 if e.is64 else 4), "lost retained preinit data")
    for tag in ("PREINIT_ARRAY", "PREINIT_ARRAYSZ"):
        require(dynamic.count(f"({tag})") == int(merged), "wrong dynamic tags for " + name)


def header(c):
    """A weak header symbol is null or points at mapped ELF headers; the original program runs."""
    image=c.replay("ehdr_start_test_4");e=c.elf(image);s=symbols(e).get("__ehdr_start")
    if s and s["value"]:
        require(any(p["type"]==1 and p["offset"]==0 and p["vaddr"]==s["value"] and p["filesz"]>=64 for p in e.segments),"header symbol points outside the mapped ELF header")
    c.inspect(image);c.execute(image)


def hidden(c):
    """Hidden executable definitions never leak into dynsym to satisfy DSO references."""
    # Gold permits this link; GNU ld/Bald reject it. Both policies must keep
    # hidden symbols out of the dynamic symbol table.
    args=c.recipe("hidden_test");out=c.output/"hidden"
    for i,a in enumerate(args):
        if a=="-o":args[i+1]=str(out)
    c.counter+=1
    from upstream_testsuite import run
    status=run([c.linker,*args],c.suite,c.output/"hidden.log",env=dict(os.environ,BALD_CACHE="0"),timeout=30)
    with c.log.open("a") as stream:
        stream.write(json.dumps({"args":list(map(str,[c.linker,*args])),"exit":status})+"\n"+(c.output/"hidden.log").read_text())
    require(status in (0,1),"unexpected hidden-symbol link status")
    if status:
        text=(c.output/"hidden.log").read_text()
        require("hidden" in text or "internal" in text,"hidden binding was not diagnosed")
        require("main_default" not in text and "main_protected" not in text,"visible definition incorrectly rejected")
    else:
        e=c.elf(out)
        require(not any(s["name"] in ("main_hidden","main_internal") for t in e.sections if t["type"]==11 for s in e.symbols(t)),"hidden symbol exported")
    c.observations.append({"hidden_dso_policy":"reject" if status else "permit without exporting hidden definitions"})


def weak(c):
    """Matching explicit undefined-weak policy passes the original runtime fixture."""
    image=c.replay("weak_undef_test",extra=["-z","nodynamic-undefined-weak"])
    text=c.command(["readelf","-rW",image])
    require("no_such_symbol_" not in text,"explicitly settled weak symbol still has a dynamic relocation")
    c.inspect(image);c.execute(image)
    c.adaptations.append("Pass -z nodynamic-undefined-weak explicitly; default policy is unchanged")


def empty_text(c):
    """Empty .text retention does not change the order or contents of scripted payloads."""
    image=c.replay("script_test_10");e=c.elf(image)
    names=[".sec0",".sec1",".sec2",".sec3"]
    indices=[section(e,n)["idx"] for n in names]
    require(indices==sorted(indices),"nonempty script payload order changed")
    for n,value in zip(names,[0,0x11,0x22,0x44]):
        require(e.body(section(e,n))==value.to_bytes(2,"little"),"script payload changed: "+n)
    c.observations.append({"empty_text_retained":any(s["name"]==".text" for s in e.sections)})


def priorities(c):
    """Lifecycle arrays preserve priority order; custom-section bytes are retained."""
    image=c.replay("script_test_14");e=c.elf(image)
    for name,expected in [(".init_array","00010304"),(".fini_array","f0f1f3f4"),(".ctors","c0c3c4c1"),(".dtors","d0d3d4d1")]:
        require(e.body(section(e,name)).hex()==expected,"priority order changed: "+name)
    body=e.body(section(e,".sec"))
    require(sorted(body)==[0xa0,0xa1,0xa3,0xa4],"custom section lost or duplicated data")
    c.observations.append({"custom_section_order":body.hex()})


def versions(c):
    """Real versioned exports and version indexes survive, regardless of synthetic _end export."""
    image=c.replay("ver_test_pr23409_1.so");e=c.elf(image)
    names=e.versions();require("VER1" in names.values(),"version definition missing")
    vers=section(e,".gnu.version");table=section(e,".dynsym");syms=e.symbols(table)
    require(any(s["name"]=="_Z2t1v" for s in syms),"versioned function missing from dynsym")
    require(vers["size"]==2*len(syms),"version table length differs from dynsym")
    for i,s in enumerate(syms):
        ndx=e.u("H",vers["offset"]+2*i)[0]&0x7fff
        require(ndx<=1 or ndx in names,"unresolved version index")
        if s["name"]=="_Z2t1v":
            require(names.get(ndx)=="VER1" and mapped(e,s["value"],flags=1),"versioned function lost definition")
    c.inspect(image)


def undefined_dso(c):
    """Explicit no-allow-shlib-undefined rejects the original missing DSO symbol."""
    text=c.replay("undef_symbol_test",replace={"--as-needed":"--no-as-needed"},extra=["--no-allow-shlib-undefined"],expected=None)
    require("undefined" in text.lower(),"missing DSO reference not diagnosed")
    c.adaptations.append("Use --no-as-needed to retain the otherwise unused DSO and --no-allow-shlib-undefined to require its references to resolve")


def icf(c,target):
    """ICF-all really aliases functions; safe ICF preserves address-significant functions."""
    if target=="icf_test":
        obj=c.compile('''#include <stdlib.h>
extern int a(int) __asm__("_Z9kept_funci");
extern int b(int) __asm__("_Z11folded_funci");
int (*volatile semantic_pointers[2])(int) = {a,b};
__attribute__((constructor)) static void check(void){
 if(semantic_pointers[0]!=semantic_pointers[1] || semantic_pointers[0](0)!=1 || semantic_pointers[1](0)!=1)abort();}
''')
        image=c.replay(target,extra=[str(obj)]);c.inspect(image);c.execute(image)
        c.observations.append({"icf":"function pointers equal and both implementations return 1"})
    else:
        image=c.replay(target);e=c.elf(image);s=symbols(e);c.inspect(image)
        if target=="icf_safe_so_test":
            require(s["_Z8foo_globv"]["value"]!=s["_Z8bar_globv"]["value"],"safe ICF folded address-significant global functions")
            c.command([sys.executable,"-c",'import ctypes,sys; x=ctypes.CDLL(sys.argv[1]); assert x.main()==0; assert x._Z8foo_globv()==2; assert x._Z8bar_globv()==2',image])
        else:
            three=s["_Z11kept_func_3v"]["value"]
            for name in ["_Z11kept_func_1v","_Z11kept_func_2v"]:
                require(s[name]["value"]!=three,"safe ICF folded address-taken function")
            c.execute(image)


def diagnostic(c,name):
    """Reject invalid input with the relevant cause, independent of gold's exact text."""
    if name=="empty":
        text=c.ld(["--start-lib","--end-lib","-o",c.output/"empty"],expected=None)
        require("no input" in text.lower(),"empty link not diagnosed")
    else:
        target={"vtable":"missing_key_func","overflow":"x86_64_overflow_pc32","x32":"x32_overflow_pc32"}[name]
        text=c.replay(target,expected=None)
        if name=="vtable":require("undefined" in text.lower() and ("vtable" in text.lower() or "_ZTV" in text),"missing vtable not diagnosed")
        elif name=="overflow":require(re.search("overflow|out of range|truncated",text,re.I),"PC32 overflow not diagnosed")
        else:require(re.search("overflow|out of range|truncated|unsupported emulation",text,re.I),"x32 input not rejected clearly")


def tls(c):
    """Each relaxed immediate or retained APX GOT access supplies the actual TLS offset."""
    image=c.replay("x86_64_ie_to_le");e=c.elf(image)
    tls=next(p for p in e.segments if p["type"]==7)
    expected=symbols(e)["foo"]["value"]-((tls["memsz"]+tls["align"]-1)//tls["align"]*tls["align"])
    text=c.command([c.work/"build/binutils/objdump","-d","--insn-width=16",image])
    insns=[line.split("\t")[-1] for line in text.splitlines() if re.match(r"^\s*[0-9a-f]+:",line)]
    require(len(insns)==9,"unexpected TLS instruction count")
    registers=[["r12"],["rax"],["r16"],["r20"],["r30","r8"],["rax","r20"],["r16"],["r30","r8"],["rax","r20"]]
    for i,insn in enumerate(insns):
        op=insn.split("#")[0]
        require([r for r in re.findall(r"%(\w+)",op) if r!="rip"]==registers[i],"TLS rewrite changed source/destination registers: "+insn)
        if "%rip" in op:
            addr=int(re.search(r"#\s*([0-9a-f]+)",insn)[1],16)
            p=next(p for p in e.segments if p["type"]==1 and p["vaddr"]<=addr and addr+8<=p["vaddr"]+p["filesz"])
            require(e.u("q",p["offset"]+addr-p["vaddr"])[0]==expected,"wrong TLS GOT value")
        else:
            value=int(re.search(r"\$0x([0-9a-f]+)",op)[1],16)
            require(value==expected&((1<<64)-1),"wrong relaxed TLS offset")
        require(("{nf}" in insn)==(i>=6),"TLS rewrite changed no-flags semantics")
    c.observations.append({"tls_offset":expected,"retained_got_accesses":sum("%rip" in i for i in insns),"execution":"not attempted: host APX support is not assumed"})
