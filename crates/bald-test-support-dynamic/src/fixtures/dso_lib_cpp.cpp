
#include <stdexcept>
struct Base { virtual ~Base(){} virtual int who(){ return 0; } };
struct Derived : Base { int v = 7; int who() override { return 1; } };
Base* make(){ return new Derived(); }
void do_throw(){ throw std::runtime_error("from-lib"); }
