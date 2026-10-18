
struct Base { virtual ~Base() {} virtual int get() const { return 1; } };
struct Derived : Base { int value; explicit Derived(int v) : value(v) {} int get() const override { return value; } };
template <typename T> T twice(T x) { return x + x; }
static Derived global_object(4);
int use_objects(int x) {
    Base *b = x ? static_cast<Base *>(&global_object) : nullptr;
    return twice(b ? b->get() : 0) + twice<long>(x);
}
