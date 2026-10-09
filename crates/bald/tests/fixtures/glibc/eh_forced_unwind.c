/* A forced unwind through a cleanup: the unwinder calls the frame's
   personality routine, which non-PIC code names by absolute address in
   its CIE. Linked with -shared-libgcc, that routine is an import. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <unwind.h>
static void cl(int *p) { printf("cleanup %d\n", *p); }
static _Unwind_Reason_Code stop(int v, _Unwind_Action a, _Unwind_Exception_Class c,
                                struct _Unwind_Exception *e, struct _Unwind_Context *ctx,
                                void *p) {
  if (a & _UA_END_OF_STACK) {
    printf("end of stack\n");
    fflush(stdout);
    _exit(0);
  }
  return _URC_NO_REASON;
}
static void thrower(void) {
  static struct _Unwind_Exception ex;
  ex.exception_class = 0;
  _Unwind_ForcedUnwind(&ex, stop, 0);
}
__attribute__((noinline)) void f(void) {
  int x __attribute__((cleanup(cl))) = 7;
  thrower();
}
int main(void) {
  f();
  return 1;
}
