"""Semantic companions for gold layout, script, debug and unwind fixtures."""
import re
import struct

from gold_semantic_support import require, section, symbols


def common(c, target):
    """Common storage is aligned, disjoint, zero-filled and writable, independent of order."""
    counts = [50, 40, 30, 20, 10, 60, 70, 80, 90]
    aligns = [512, 256, 128, 64, 2, 4, 8, 16, 32]
    names = [f"c{i}" for i in range(1, 10)] + [f"a{i}" for i in range(1, 10)]
    declarations = "\n".join(f"extern int c{i}[{n}];" for i,n in enumerate(counts,1))
    declarations += "\n" + "\n".join(f"extern int a{i};" for i in range(1,10))
    pointers = ",".join([f"c{i}" for i in range(1,10)] + [f"&a{i}" for i in range(1,10)])
    source = declarations + "\nint main(void) { int *p[]={" + pointers + "}; int n[]={" + ",".join(map(str,counts+[1]*9)) + "};\n"
    source += "for(int i=0;i<18;i++){for(int j=0;j<n[i];j++)if(p[i][j])return 2;p[i][n[i]-1]=i+1;}\n"
    source += "for(int i=0;i<18;i++)if(p[i][n[i]-1]!=i+1)return 3;return 0;}\n"
    image = c.driver(target, source)
    e = c.elf(image); syms = symbols(e)
    intervals = []
    for i,name in enumerate(names):
        s = syms[name]
        require(0 < s["shndx"] < len(e.sections), "common was not allocated: " + name)
        require(s["size"] >= 4*(counts[i] if i<9 else 1), "undersized common: " + name)
        if i>=9: require(s["value"] % aligns[i-9] == 0, "misaligned common: " + name)
        intervals.append((s["value"],s["value"]+s["size"]))
    intervals.sort()
    require(all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:])), "overlapping common allocations")
    c.inspect(image); c.execute(image)


def large(c):
    """Original large-model data values survive differing section order."""
    image = c.driver("large", """extern int v1,v2,v3[65536],v4[65536],v6,v7;
extern const int v5[65536];
int main(void) { if(v1||v2!=1||v3[0]||v3[65535]||v4[0]!=1||v4[65535]||v5[0]!=2||v5[65535]||v6||v7!=1)return 2;
v3[65535]=37; v4[65535]=19; return v3[65535]+v4[65535]!=56; }
""", flags=["-mcmodel=medium"])
    c.inspect(image); c.execute(image)


def huge_bss(c):
    """Access storage beyond 2 GiB using the large model; reject a small-model overflow."""
    data = c.compile('.section .lbss,"awl",@nobits\n.space 0xc0000000\n.globl far_data\nfar_data: .zero 4\n.section .note.GNU-stack,"",@progbits\n', name="huge.s")
    driver = c.compile('extern int far_data; int main(void){far_data=37; return far_data!=37;}\n', flags=["-mcmodel=large","-fno-pie"])
    image = c.output / "huge"
    c.command(["gcc", "-B"+str(c.linker.parent)+"/", "-no-pie", driver, data, "-o", image])
    require(image.stat().st_size < 1<<20, "zero-fill storage was materialized in the file")
    e=c.elf(image); s=symbols(e)
    require(s["far_data"]["value"]-s["main"]["value"] > 1<<31, "probe does not reach beyond 2 GiB")
    c.inspect(image); c.execute(image)
    bad=c.compile('.text\n.globl _start\n_start: lea far_data(%rip),%rax\nret\n.section .note.GNU-stack,"",@progbits\n',name="overflow.s")
    text=c.ld([bad,data,"-o",c.output/"overflow"],expected=None)
    require(re.search("overflow|out of range|truncated",text,re.I), "overflow was not diagnosed")


def memory(c):
    """MEMORY VMA/LMA regions and payloads match the script, without gold file offsets."""
    image=c.replay("memory_test"); e=c.elf(image)
    expected=[(0x2000,0x2000,0),(0x1000,0x2004,0x11),(0x4000,0x603c,0x22),
              (0x5000,0x5000,0x33),(0x2008,0x2008,0x44),(0x200c,0x200c,0x5555)]
    for i,(vma,lma,value) in enumerate(expected):
        s=section(e,f".sec{i}")
        require(s["addr"]==vma and s["size"]==4, f"wrong VMA/size for .sec{i}")
        require(struct.unpack("<I",e.body(s))[0]==value,f"wrong payload for .sec{i}")
        require(any(p["type"]==1 and p["vaddr"]<=vma and vma+4<=p["vaddr"]+p["memsz"]
                    and p["paddr"]+vma-p["vaddr"]==lma
                    and p["offset"]+vma-p["vaddr"]==s["offset"] for p in e.segments),f"wrong LMA/file mapping for .sec{i}")
    require(symbols(e)["fred"]["value"]==0x2000,"ORIGIN/LENGTH expression is wrong")
    c.observations.append({"execution":"not applicable: embedded MEMORY payload has no entry point"})


def script_image(c,target):
    """Original scripted image maps its bytes, interpreter and entry and executes."""
    image=c.replay(target);c.inspect(image);c.execute(image)
    e=c.elf(image)
    if target=="script_test_3":
        require(section(e, ".bss")["addr"] % 0x100000 == 0, "script did not align .bss to 1 MiB")
    elif target=="script_test_8":
        for name,address in [(".text",0x20001000),(".data",0x20200000),(".bss",0x20400000)]:
            require(section(e,name)["addr"]==address,"explicit address ignored: "+name)


def orphan_bss(c):
    """The scripted data bytes and zero-filled orphan .bss are loadable."""
    image = c.replay("script_test_15c")
    c.inspect(image)
    e = c.elf(image)
    for name, count in ((".data", 8), (".data.extra", 4)):
        data = e.body(section(e, name))
        require(data == struct.pack(e.e + "i" * count, *range(1, count + 1)), "incorrect contents: " + name)
    bss = section(e, ".bss")
    require(bss["type"] == 8 and bss["size"] == 4096, "orphan .bss lost its NOBITS storage")
    require(any(
        p["type"] == 1 and p["flags"] & 2
        and p["vaddr"] + p["filesz"] <= bss["addr"]
        and bss["addr"] + bss["size"] <= p["vaddr"] + p["memsz"]
        for p in e.segments
    ), "orphan .bss is not in zero-filled writable memory")


def interp_stress(c):
    """An orphan dynamic table cannot expand PT_INTERP beyond the kernel limit."""
    obj=c.compile('.text\n'+''.join(f'.globl semantic_export_{i}\nsemantic_export_{i}: ret\n' for i in range(800))+'.section .note.GNU-stack,"",@progbits\n',name="exports.s")
    image=c.replay("script_test_3",extra=["--export-dynamic",str(obj)])
    c.inspect(image);c.execute(image)
    e=c.elf(image)
    require(next(p["filesz"] for p in e.segments if p["type"]==3)==section(e,".interp")["size"],"orphan metadata enlarged PT_INTERP")


def mapped_script(c,target):
    """A script with explicitly mapped headers preserves section ordering or KEEP bounds."""
    image=c.replay(target,replace=c.adapted_script(target)); e=c.elf(image); s=symbols(e)
    c.inspect(image)
    if target=="final_layout":
        for names in [("_Z3barv","_Z3bazv","_Z3foov"),("global_varb","global_vara","global_varc")]:
            values=[s[n]["value"] for n in names]
            require(values==sorted(values) and len(set(values))==3,"--section-ordering-file ignored with SECTIONS: "+str(names))
        c.execute(image,1)
    else:
        require("foo0" not in s,"unused non-KEEP data survived GC")
        for i in [1,2]:
            require(s[f"__foo{i}_end"]["value"]-s[f"__foo{i}_start"]["value"]==4,"KEEP bounds incorrect")
            require(s[f"__foo{i}_start"]["value"]<=s[f"foo{i}"]["value"]<s[f"__foo{i}_end"]["value"],"retained symbol lies outside bounds")


def text_groups(c,target):
    """Hot/cold functions retain executable placement and values, independent of group order."""
    image=c.replay(target);c.inspect(image)
    names=["hot_foo","startup_foo","unlikely_foo"]
    if target=="keep_text_section_prefix": names += ["exit_foo","regular_foo"]
    else: names += ["hot_bar","startup_bar","unlikely_bar"]
    e=c.elf(image);s=symbols(e)
    for n in names:
        require(e.sections[s[n]["shndx"]]["flags"]&4,"function is not executable: "+n)
    if target=="keep_text_section_prefix":
        for prefix in ["hot","startup","unlikely","exit"]:
            require(e.sections[s[prefix+"_foo"]["shndx"]]["name"]==".text."+prefix,"requested text prefix was lost")
    c.execute(image,0 if target=="keep_text_section_prefix" else 1)


def unwind_relocs(c):
    """Both mixed-type partial-link orders preserve x/y relocation targets across another -r."""
    for target in ["pr23016_1.o","pr23016_1r.o"]:
        first=c.replay(target);second=c.output/(target+".again")
        c.ld(["-r",first,"-o",second])
        for path in [first,second]:
            e=c.elf(path); frames=[s for s in e.sections if s["name"]==".eh_frame"]
            require(len(frames)==1 and frames[0]["size"]==16,"mixed unwind inputs were not merged")
            text=c.command(["readelf","-rW",path])
            for name in ["x","y"]:
                require(len(re.findall(r"R_X86_64_64\s+\w+\s+"+name+r" \+ 0",text))==1,"lost/duplicated unwind relocation: "+name)
    obj=c.compile('static void f(){throw 42;} int main(){try{f();}catch(int n){return n!=42;}return 2;}\n',name="exception.cc",flags=["-O0"])
    image=c.output/"exception"
    c.command(["g++","-B"+str(c.linker.parent)+"/",obj,"-o",image]);c.inspect(image);c.execute(image)


def dwarf(c,target):
    """DWARF lines, aranges and ranges refer to the surviving COMDAT code, with actual addresses."""
    for partial in [False,True]:
        replace={}
        if partial:
            inputs=[a for a in c.recipe(target) if a in ["pr26936a.o","pr26936b.o","pr26936c.o","pr26936d.o"]]
            obj=c.output/"combined.o";c.ld(["-r",*inputs,"-o",obj])
            # Empty -r objects preserve command positions without duplicating inputs.
            empty=c.compile('.section .note.GNU-stack,"",@progbits\n',name="empty.s")
            replace={name:obj if i==0 else empty for i,name in enumerate(inputs)}
        image=c.replay(target,replace=replace,filename="partial" if partial else "direct")
        e=c.elf(image);s=symbols(e);thunk=s["__x86.get_pc_thunk.bx"]["value"];start=s["_start"]["value"]
        text=c.command(["readelf","-wL",image])
        first="a" if target=="pr26936a" else "d"
        for file,line,address in [(first,6,thunk),("b",5,start),("b",11,thunk),("c",6,thunk)]:
            row=re.search(r"^pr26936"+file+r"\.s\s+"+str(line)+r"\s+(0x[0-9a-f]+|0)\s+x",text,re.M)
            require(row and int(row[1],16)==address,"DWARF line lost surviving target: "+file+":"+str(line))
        text=c.command(["readelf","--debug-dump=aranges",image])
        ranges=[(int(a,16),int(b,16)) for a,b in re.findall(r"^\s+([0-9a-f]{16})\s+([0-9a-f]{16})\s*$",text,re.M) if int(b,16)]
        require(sorted(ranges)==sorted([(thunk,1)]*3+[(start,1)]),"DWARF aranges lost surviving target")
        raw=e.body(section(e,".debug_ranges"));pairs=[struct.unpack_from("<QQ",raw,i) for i in range(0,len(raw),16)]
        require((thunk,thunk+1) in pairs and (start,start+1) in pairs,"DWARF ranges lost surviving target")
        c.command(["llvm-dwarfdump","--verify",image])
