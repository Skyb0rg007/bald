  ulong *p = sp + 1 + sp[0] + 1;
  while (*p) p++;
  p++;
  const Phdr *phdr = 0;
  ulong phnum = 0;
  for (; p[0]; p += 2) {
    if (p[0] == 3) phdr = (const Phdr *)p[1];
    if (p[0] == 5) phnum = p[1];
  }
  ulong base = 0;
  for (ulong i = 0; i < phnum; i++)
    if (phdr[i].p_type == 2) base = (ulong)_DYNAMIC - phdr[i].p_vaddr;
