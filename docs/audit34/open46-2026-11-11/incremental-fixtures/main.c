#include <stdio.h>
int other(void); int untouched_999(int);
int main(void) { int a=other(), b=untouched_999(1); printf("other=%d metadata=%d\n",a,b); return !(a==106 && b==1000); }
