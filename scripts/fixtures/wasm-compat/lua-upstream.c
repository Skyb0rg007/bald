/* Run the unmodified upstream portable suite in a preopened test directory. */
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    if (setenv("PATH", ".", 1)) return 1;
    lua_State *L = luaL_newstate();
    if (!L) return 2;
    luaL_openlibs(L);
    /* Upstream controls: portable tests, bounded memory/time, no internal T module. */
    const char *program = "_port=true; _soft=true; arg={[0]='lua'}; dofile('all.lua')";
    if (luaL_dostring(L, program) != LUA_OK) {
        fprintf(stderr, "%s\n", lua_tostring(L, -1));
        lua_close(L); return 3;
    }
    lua_close(L);
    puts("lua-upstream=ok");
    return 0;
}
