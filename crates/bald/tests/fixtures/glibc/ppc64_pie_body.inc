    u64 base = (u64)__ehdr_start;
    const Rela *rela = 0;
    u64 size = 0;
    for (const Dyn *d = _DYNAMIC; d->tag; d++) {
        if (d->tag == 7) rela = (const Rela *)(base + d->val);
        if (d->tag == 8) size = d->val;
    }
    for (u64 i = 0; rela && i < size / sizeof(Rela); i++)
        if ((rela[i].info & 0xffffffff) == 22)
            *(u64 *)(base + rela[i].offset) = base + rela[i].addend;
    const char *s = text;
    u64 n = 0;
    while (s[n]) n++;
    sys_write(1, s, n);
    sys_exit(table[0]() == 42 ? 0 : 1);