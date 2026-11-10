extern int imported(void);
static int impl(void){return 7;}
static void *rg(void){return impl;}
int g(void) __attribute__((ifunc("rg")));
static void *rf(void){return g()==7 ? impl : 0;}
int f(void) __attribute__((ifunc("rf")));
int use(void){return f()+g()+imported();}
