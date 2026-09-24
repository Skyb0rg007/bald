#include <stdio.h>
#include <stdint.h>
extern char target[], w_ua64[], w_ua32[], w_ua16[], w_disp64[], w_disp32[], w_disp16[], w_disp8[];
extern char w_8[], w_near[], w_size[], w_plt64[], w_pcplt32[];
extern void t30(void), t31(void);
long f_hi_lo(void), f_olo10(void), f_h44(void), f_hh(void), f_hix(void), f_pc(void), f_pc64(void);
long f_got(void), f_got13(void), f_gdop(void), f_gdop_abs(void), f_gotdata(void);
long f_w16(void), f_w19(void), f_w22(void), f_w30(void), f_fields(void);
static int bad;
static int64_t be(const char *p, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; i++) v = v << 8 | (unsigned char)p[i];
    if (n < 8 && (v >> (8 * n - 1)) & 1) v |= ~0ULL << (8 * n);
    return (int64_t)v;
}
#define CHECK(what, got, want) do { long g_ = (long)(got), w_ = (long)(want); \
    if (g_ != w_) { printf("%s: %#lx != %#lx\n", what, g_, w_); bad = 1; } } while (0)
int main(void) {
    long t = (long)target;
    CHECK("hi/lo", f_hi_lo(), t + 8);
    CHECK("olo10", f_olo10(), t + 24);
    CHECK("h44", f_h44(), t);
    CHECK("hh", f_hh(), t);
    CHECK("hix", f_hix(), -0x12345678);
    CHECK("pc22", f_pc(), t);
    CHECK("pc64", f_pc64(), t);
    CHECK("got22", f_got(), t);
    CHECK("got13", f_got13(), t);
    CHECK("gdop", f_gdop(), t + 16);
    CHECK("gdop abs", f_gdop_abs(), -0x12345678);
    CHECK("gotdata", f_gotdata(), t + 32);
    CHECK("wdisp16", f_w16(), 16);
    CHECK("wdisp19", f_w19(), 19);
    CHECK("wdisp22", f_w22(), 22);
    CHECK("wdisp30", f_w30(), 30);
    CHECK("fields", f_fields(), 0x7ff + (0x2abcdL << 10) + (1L << 45) + (1L << 21));
    CHECK("disp64", be(w_disp64, 8), t - (long)w_disp64);
    CHECK("disp32", be(w_disp32, 4), t - (long)w_disp32);
    CHECK("disp16", be(w_disp16, 2), (long)w_near - (long)w_disp16);
    CHECK("disp8", be(w_disp8, 1), (long)w_near - (long)w_disp8);
    CHECK("8", be(w_8, 1), 0x5a);
    CHECK("ua64", be(w_ua64, 8), t + 8);
    CHECK("ua32", be(w_ua32, 4), 0x2abcd);
    CHECK("ua16", be(w_ua16, 2), 0x7ff);
    CHECK("size32", be(w_size, 4), 73);
    CHECK("plt64", be(w_plt64, 8), (long)t30);
    puts(bad ? "FAIL" : "relocations ok");
    return bad;
}
