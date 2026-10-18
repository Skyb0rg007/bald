
#include <cstdio>
#include <stdexcept>
#include <string>
struct MyErr { int code; };
int deep(int n){ if(n==0) throw std::runtime_error("boom"); return deep(n-1); }
int level(int n){ if(n==2) throw MyErr{42}; return level(n+1); }
int main(){
    int score = 0;
    try { deep(5); } catch(const std::exception& e){ if(std::string(e.what())=="boom") score++; }
    try { level(0); } catch(const MyErr& e){ if(e.code==42) score++; }
    try { throw std::runtime_error("rt"); }
    catch(const std::logic_error&){ }
    catch(const std::runtime_error&){ score++; }
    printf("score=%d\n", score);
    return score==3 ? 0 : 1;
}
