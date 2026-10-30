"""Independent import-table flag locations in LLVM Wasm fixtures."""
def number(data, at):
    value=shift=0
    while True:
        byte=data[at];at+=1;value|=(byte&127)<<shift
        if byte<128:return value,at
        shift+=7

def table_flags(data):
    at=8
    while at<len(data):
        kind=data[at];size,start=number(data,at+1);end=start+size;at=end
        if kind!=2:continue
        count,pos=number(data,start)
        for _ in range(count):
            for _ in range(2):
                size,pos=number(data,pos);pos+=size
            kind=data[pos];pos+=1
            if kind==0:_,pos=number(data,pos)
            elif kind in (1,2):
                if kind==1:
                    assert data[pos]==0x70;pos+=1
                flag_at=pos;flags,pos=number(data,pos);_,pos=number(data,pos)
                if flags&1:_,pos=number(data,pos)
                if kind==1:yield flag_at,flags
            elif kind==3:pos+=2
            elif kind==4:
                _,pos=number(data,pos);_,pos=number(data,pos)
            else:raise AssertionError(kind)

