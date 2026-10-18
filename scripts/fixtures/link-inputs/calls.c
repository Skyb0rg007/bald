
extern int helper(int);
extern int counter;
static const char *names[] = {"zero", "one", "two", "three"};
int table(int x) {
    switch (x) { case 0: return 7; case 1: return 11; case 2: return 13; case 3: return 17;
                 case 4: return 19; case 5: return 23; default: return names[x & 3][0]; }
}
int main(void) { counter += helper(3); return table(counter) + (int)(long)names[1]; }
