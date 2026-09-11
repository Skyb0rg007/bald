#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#include <stdio.h>
int main(void) {
    lua_State *L = luaL_newstate(); if (!L) return 1;
    luaL_openlibs(L);
    const char *program =
        "local t={} for i=1,10000 do t[i]=10001-i end "
        "table.sort(t) local sum=0 for _,v in ipairs(t) do sum=sum+v end assert(sum==50005000) "
        "local function counter(n) return function(x) n=n+x return n end end "
        "local c=counter(20) assert(c(1)==21 and c(21)==42) "
        "local co=coroutine.create(function() for i=1,3 do coroutine.yield(i*i) end return 42 end) "
        "for _,v in ipairs{1,4,9,42} do local ok,r=coroutine.resume(co) assert(ok and r==v) end "
        "local obj=setmetatable({x=21},{__add=function(a,b) return a.x+b.x end}) assert(obj+obj==42) "
        "local ok,err=pcall(function() error('expected') end) assert(not ok and err:match('expected')) "
        "local fn=assert(load(string.dump(function(x) return x*2 end))) assert(fn(21)==42) "
        "assert(utf8.len('a\\u{03bb}\\u{1f600}')==3) "
        "local packed=string.pack('<i8d',1234567890123,1.25) "
        "local i,d=string.unpack('<i8d',packed) assert(i==1234567890123 and d==1.25) "
        "local total=0 for n in ('a12b30'):gmatch('%d+') do total=total+tonumber(n) end assert(total==42) "
        "collectgarbage('collect')";
    if (luaL_dostring(L, program) != LUA_OK) {
        fprintf(stderr, "%s\n", lua_tostring(L, -1)); lua_close(L); return 2;
    }
    lua_close(L); puts("lua=ok"); return 0;
}
