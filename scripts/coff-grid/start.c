/* Freestanding entry points and helpers for the PE/COFF relocation grid.
 *
 * Built once per machine with clang for the MSVC triple:
 *   start.o      the EXE entry `start`: calls the cell's observe(), prints
 *                "V <hex>" and exits 0 when the value is cell_expected(), else 1
 *   loader.o     (-DLOADER) the same, with observe()/cell_expected() imported
 *                from the cell's t.dll
 *   dllmain.o    (-DDLLMAIN) the cell DLL's entry; exports observe and
 *                cell_expected through a .drectve (MinGW drivers)
 *   dllmain_link.o (-DDLLMAIN -DNO_DRECTVE) the same for lld-link, which
 *                exports them through /def:t.def
 * start.o and dllmain.o also hold the helpers the cells call (cg_*), which
 * read the module's own PE headers, so they are linked into the same module
 * as the cell. A crash prints "V CRASH" and exits 3.
 */
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
#ifdef _WIN64
typedef u64 word;
#else
typedef u32 word;
#endif
#define WINAPI __stdcall

__declspec(dllimport) void *WINAPI GetStdHandle(u32);
__declspec(dllimport) int WINAPI WriteFile(void *, const void *, u32, u32 *, void *);
__declspec(dllimport) void WINAPI ExitProcess(u32);
__declspec(dllimport) void *WINAPI SetUnhandledExceptionFilter(void *);

extern char __ImageBase;

#ifdef LOADER
__declspec(dllimport) word observe(void);
__declspec(dllimport) word cell_expected(void);
#else
word observe(void);
word cell_expected(void);
#endif

#if defined(LOADER) || !defined(DLLMAIN)
static void out(const char *s, u32 n) {
    u32 done;
    WriteFile(GetStdHandle((u32)-11), s, n, &done, 0);
}

static long WINAPI crashed(void *info) {
    (void)info;
    out("V CRASH\n", 8);
    ExitProcess(3);
    return 0;
}

void start(void) {
    char buf[2 + 2 * sizeof(word) + 1];
    SetUnhandledExceptionFilter((void *)crashed);
    word v = observe();
    word e = cell_expected();
    buf[0] = 'V';
    buf[1] = ' ';
    for (int i = 0; i < (int)(2 * sizeof(word)); i++) {
        u32 nib = (u32)(v >> (4 * (2 * sizeof(word) - 1 - i))) & 15;
        buf[2 + i] = (char)(nib < 10 ? '0' + nib : 'a' + nib - 10);
    }
    buf[2 + 2 * sizeof(word)] = '\n';
    out(buf, sizeof buf);
    ExitProcess(v == e ? 0 : 1);
}
#endif

#ifdef DLLMAIN
int WINAPI dllmain(void *h, u32 reason, void *r) {
    (void)h; (void)reason; (void)r;
    return 1;
}
#ifndef NO_DRECTVE
/* MinGW-style links. lld-link-style ones (-DNO_DRECTVE) take /def:t.def,
 * which decorates the names on i386 as lld-link expects. */
__asm__(".section .drectve,\"yni\"\n.ascii \" -export:observe -export:cell_expected\"\n.text\n");
#endif
#endif

#ifndef LOADER
struct sec {
    char name[8];
    u32 vsize, va, rawsize, rawptr, relptr, lnptr;
    u16 nrel, nln;
    u32 chars;
};

static struct sec *sections(u32 *n) {
    char *base = &__ImageBase;
    char *nt = base + *(u32 *)(base + 0x3c);
    *n = *(u16 *)(nt + 6);
    return (struct sec *)(nt + 24 + *(u16 *)(nt + 20));
}

/* 1-based index of the section holding address p, 0 if none. */
static u32 secno(word p) {
    u32 n;
    struct sec *s = sections(&n);
    word rva = p - (word)&__ImageBase;
    for (u32 i = 0; i < n; i++) {
        u32 size = s[i].vsize > s[i].rawsize ? s[i].vsize : s[i].rawsize;
        if (rva >= s[i].va && rva - s[i].va < size)
            return i + 1;
    }
    return 0;
}

word cg_base(void) { return (word)&__ImageBase; }

/* Address of the start of the section holding p (0 if none). */
word cg_secbase(word p) {
    u32 n, i = secno(p);
    struct sec *s = sections(&n);
    return i ? (word)&__ImageBase + s[i - 1].va : 0;
}

word cg_secidx(word p) { return secno(p); }
#endif
