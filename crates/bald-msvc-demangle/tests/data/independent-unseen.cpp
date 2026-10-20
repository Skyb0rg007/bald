namespace indie {
enum class Colour: unsigned { Red, Blue };
struct A { int field; virtual ~A(); virtual int go(int) const; void method(double) volatile &; static int count; };
struct B { virtual int other(); int b; };
struct C : A, B { int go(int) const override; int other() override; ~C(); };
A::~A() {} int A::go(int x) const { return x; } void A::method(double) volatile & {} int A::count;
C::~C() {} int C::go(int x) const { return x; } int C::other() {return 2;}
int B::other(){return 1;}
int sum(int x, int y) { return x+y; }
int __stdcall stdcall_fn(short a) { return a; }
int __fastcall fastcall_fn(short a) { return a; }
int __vectorcall vector_fn(float a, double b) { return int(a+b); }
int variadic(int x, ...) { return x; }
int (*function_pointer)(int,int)=&sum;
int A::* data_pointer = &A::field;
int (A::*member_pointer)(int) const=&A::go;
void (A::*volatile_pointer)(double) volatile & = &A::method;
int matrix[3][5];
int (&reference_array())[3][5] {return matrix;}
int (*pointer_array())[3][5] {return &matrix;}
int const * const *pointer_chain(int const * const *p) {return p;}
int noexcept_fn(int a) noexcept {return a;}
void takes_noexcept(int (*p)(int) noexcept) {p(1);}
template<class T, unsigned N> struct Box { T a[N]; T &get(unsigned i) & { return a[i]; } T get(unsigned i) && {return a[i];} };
template struct Box<float,3>;
template<Colour C> struct EnumBox { static int value() {return int(C);} };
template struct EnumBox<Colour::Blue>;
template<int(*F)(int,int)> int invoke() {return F(1,2);}
template int invoke<&sum>();
template<int A:: *P> int member(A &a) {return a.*P;}
template int member<&A::field>(A &);
template<int(A::*P)(int) const> int method(A &a) {return (a.*P)(1);}
template int method<&A::go>(A &);
struct Operators { operator int() const; int operator+(int) const; int operator<=>(Operators const&) const; };
Operators::operator int() const {return 0;} int Operators::operator+(int x) const {return x;} int Operators::operator<=>(Operators const&)const{return 0;}
int local() {struct Local {static int f(){return 9;}}; static int x=Local::f(); return x;}
const char *strings(){return "test\n\t\a\b\f\r\v\"\\\x7f\x80";}
const wchar_t *wide(){return L"Hello \u03bb \U0001F600";}
const char16_t *u16(){return u"Hello \u03bb \U0001F600";}
const char32_t *u32(){return U"Hello \u03bb \U0001F600";}
const char8_t *u8(){return u8"Hello \u03bb \U0001F600";}
}
