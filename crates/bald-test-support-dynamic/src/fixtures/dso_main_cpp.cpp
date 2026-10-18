
#include <cstdio>
#include <stdexcept>
#include <string>
struct Base { virtual ~Base(){} virtual int who(){ return 0; } };
struct Derived : Base { int v = 7; int who() override { return 1; } };
extern Base* make();
extern void do_throw();
int main(){
    int score = 0;
    Base* b = make();
    if (b->who() == 1) score++;
    if (Derived* d = dynamic_cast<Derived*>(b)) { if (d->v == 7) score++; }
    delete b;
    try { do_throw(); } catch (const std::exception& e){ if (std::string(e.what())=="from-lib") score++; }
    printf("score=%d\n", score);
    return score == 3 ? 0 : 1;
}
