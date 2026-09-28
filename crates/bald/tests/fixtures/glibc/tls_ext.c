extern __thread int ext;
__thread int gd_var = 3;
static __thread int ld_var = 4;
static __thread int ld_var2 = 40;
int f(void) { ext += 1; return ext + gd_var + ld_var + ld_var2; }
