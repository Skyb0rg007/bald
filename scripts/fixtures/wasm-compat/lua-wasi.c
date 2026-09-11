/* Keep the original interpreter workload, then test the WASI adapters. */
#define main bald_lua_original_main
#include "lua.c"
#undef main
int main(void) {
    if (bald_lua_original_main()) return 1;
    lua_State *L = luaL_newstate(); if (!L) return 2;
    luaL_openlibs(L);
    const char *program =
        "assert(io.open('')==nil) local name=assert(os.tmpname()) "
        "local f=assert(io.open(name,'w+')) assert(f:write('temporary=42')) "
        "assert(f:seek('set',0)==0) assert(f:read('*a')=='temporary=42') "
        "assert(f:close()) assert(os.remove(name)) "
        "local t=assert(io.tmpfile()) assert(t:write('anonymous=42')) "
        "assert(t:seek('set',0)==0) assert(t:read('*a')=='anonymous=42') assert(t:close()) "
        "assert(os.setlocale('pt_BR')==nil) assert(os.setlocale('C')) "
        "assert(os.clock()>=0) assert(os.execute()==false) "
        "local ok,msg,code=os.execute('unavailable-shell') "
        "assert(ok==nil and type(msg)=='string' and code~=0)";
    if (luaL_dostring(L, program) != LUA_OK) {
        fprintf(stderr, "%s\n", lua_tostring(L, -1)); lua_close(L); return 3;
    }
    lua_close(L); return 0;
}
