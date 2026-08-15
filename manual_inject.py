import ctypes, ctypes.wintypes as wt, sys, struct, os

# ── setup ──────────────────────────────────────────────────────────────────
k32   = ctypes.windll.kernel32
ntdll = ctypes.windll.ntdll

k32.OpenProcess.restype          = ctypes.c_void_p
k32.VirtualAllocEx.restype       = ctypes.c_void_p
k32.LoadLibraryA.restype         = ctypes.c_void_p
k32.GetProcAddress.restype       = ctypes.c_void_p
k32.CreateRemoteThread.restype   = ctypes.c_void_p
k32.ReadProcessMemory.restype    = ctypes.c_bool
k32.WriteProcessMemory.restype   = ctypes.c_bool
ntdll.NtCreateThreadEx.restype   = ctypes.c_long
ntdll.NtQueryInformationProcess.restype = ctypes.c_long

PROCESS_ALL_ACCESS     = 0x1F0FFF
MEM_COMMIT_RESERVE     = 0x3000
PAGE_EXECUTE_READWRITE = 0x40

# ── primitives ─────────────────────────────────────────────────────────────
def open_process(pid):
    hp = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hp:
        raise RuntimeError(f'OpenProcess failed: {k32.GetLastError()}')
    return hp

def rpm(hp, addr, size):
    buf = ctypes.create_string_buffer(size)
    rd  = ctypes.c_size_t(0)
    k32.ReadProcessMemory(ctypes.c_void_p(hp), ctypes.c_void_p(addr), buf, size, ctypes.byref(rd))
    return buf.raw

def wpm(hp, addr, data):
    written = ctypes.c_size_t(0)
    ok = k32.WriteProcessMemory(ctypes.c_void_p(hp), ctypes.c_void_p(addr), data, len(data), ctypes.byref(written))
    if not ok:
        raise RuntimeError(f'WriteProcessMemory @ 0x{addr:X} failed: {k32.GetLastError()}')
    return written.value

def valloc(hp, preferred, size):
    addr = k32.VirtualAllocEx(
        ctypes.c_void_p(hp),
        ctypes.c_void_p(preferred) if preferred else None,
        size, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE
    )
    if preferred and not addr:
        print(f'[-] Preferred 0x{preferred:X} failed (err={k32.GetLastError()}) — falling back')
        addr = k32.VirtualAllocEx(ctypes.c_void_p(hp), None, size, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE)
    if not addr:
        raise RuntimeError(f'VirtualAllocEx failed: {k32.GetLastError()}')
    return addr

def remote_thread(hp, addr):
    ht = ctypes.c_void_p()
    st = ntdll.NtCreateThreadEx(
        ctypes.byref(ht), 0x1FFFFF, None,
        ctypes.c_void_p(hp), ctypes.c_void_p(addr), None,
        0, 0, 0x1000, 0x10000, None
    )
    print(f'[*] NtCreateThreadEx: 0x{st & 0xFFFFFFFF:08X}')
    if st < 0 or not ht.value:
        ht_raw = k32.CreateRemoteThread(ctypes.c_void_p(hp), None, 0, ctypes.c_void_p(addr), None, 0, None)
        return ht_raw
    return ht.value

def wait_result(ht):
    k32.WaitForSingleObject(ctypes.c_void_p(ht), 15000)
    code = ctypes.c_ulong(0)
    k32.GetExitCodeThread(ctypes.c_void_p(ht), ctypes.byref(code))
    return code.value

# ── PE parser ──────────────────────────────────────────────────────────────
def parse_pe(data):
    if data[:2] != b'MZ':
        raise ValueError('Not MZ')
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if data[pe_off:pe_off+4] != b'PE\x00\x00':
        raise ValueError('No PE sig')
    num_sect     = struct.unpack_from('<H', data, pe_off+6)[0]
    opt_hdr_sz   = struct.unpack_from('<H', data, pe_off+0x14)[0]
    opt_off      = pe_off + 0x18
    if struct.unpack_from('<H', data, opt_off)[0] != 0x20B:
        raise ValueError('Not PE32+')
    entry_rva    = struct.unpack_from('<I', data, opt_off+0x10)[0]
    image_base   = struct.unpack_from('<Q', data, opt_off+0x18)[0]
    image_size   = struct.unpack_from('<I', data, opt_off+0x38)[0]
    hdr_size     = struct.unpack_from('<I', data, opt_off+0x3C)[0]
    import_rva   = struct.unpack_from('<I', data, opt_off+0x78)[0]
    reloc_rva    = struct.unpack_from('<I', data, opt_off+0xB0)[0]
    reloc_size   = struct.unpack_from('<I', data, opt_off+0xB4)[0]
    sect_off     = opt_off + opt_hdr_sz
    sections = []
    for i in range(num_sect):
        s = sect_off + i*0x28
        sections.append({
            'name':     data[s:s+8].rstrip(b'\x00'),
            'vrva':     struct.unpack_from('<I', data, s+0x0C)[0],
            'vsize':    struct.unpack_from('<I', data, s+0x08)[0],
            'raw_off':  struct.unpack_from('<I', data, s+0x14)[0],
            'raw_size': struct.unpack_from('<I', data, s+0x10)[0],
        })
    return {
        'image_base': image_base, 'image_size': image_size,
        'hdr_size':   hdr_size,   'entry_rva':  entry_rva,
        'import_rva': import_rva, 'reloc_rva':  reloc_rva,
        'reloc_size': reloc_size, 'sections':   sections,
    }

def rva2off(sections, rva):
    for s in sections:
        if s['vrva'] <= rva < s['vrva'] + s['vsize']:
            return s['raw_off'] + (rva - s['vrva'])
    return None

# ── relocations ────────────────────────────────────────────────────────────
def apply_relocs(data, pe, new_base):
    delta = new_base - pe['image_base']
    if not delta:
        return data
    if not pe['reloc_rva']:
        print('[!] No reloc table — base mismatch may cause crashes')
        return data
    data  = bytearray(data)
    off   = rva2off(pe['sections'], pe['reloc_rva'])
    end   = off + pe['reloc_size']
    count = 0
    while off < end:
        page_rva, blk_sz = struct.unpack_from('<II', data, off)
        if not blk_sz:
            break
        for i in range((blk_sz - 8) // 2):
            e = struct.unpack_from('<H', data, off+8+i*2)[0]
            if (e >> 12) == 10:  # IMAGE_REL_BASED_DIR64
                tgt = rva2off(pe['sections'], page_rva + (e & 0xFFF))
                if tgt is not None:
                    v = struct.unpack_from('<Q', data, tgt)[0]
                    struct.pack_into('<Q', data, tgt, v + delta)
                    count += 1
        off += blk_sz
    print(f'[*] Relocations: {count} applied (delta=0x{delta & 0xFFFFFFFFFFFFFFFF:X})')
    return bytes(data)

# ── remote module list (PEB walk) ──────────────────────────────────────────
def get_remote_modules(hp):
    """returns dict: lowercase_name → base_address"""
    class PBI(ctypes.Structure):
        _fields_ = [('r1', ctypes.c_void_p), ('PebBase', ctypes.c_void_p),
                    ('r2', ctypes.c_void_p*2), ('Pid', ctypes.c_void_p), ('r3', ctypes.c_void_p)]
    pbi = PBI()
    ntdll.NtQueryInformationProcess(ctypes.c_void_p(hp), 0, ctypes.byref(pbi), ctypes.sizeof(pbi), None)
    peb = pbi.PebBase
    if not peb:
        return {}
    ldr      = struct.unpack_from('<Q', rpm(hp, peb + 0x18, 8))[0]
    flink    = struct.unpack_from('<Q', rpm(hp, ldr + 0x20, 8))[0]
    modules  = {}
    visited  = set()
    curr     = flink
    while curr and curr not in visited:
        visited.add(curr)
        entry    = curr - 0x10
        base     = struct.unpack_from('<Q', rpm(hp, entry + 0x30, 8))[0]
        name_len = struct.unpack_from('<H', rpm(hp, entry + 0x58, 2))[0]
        name_ptr = struct.unpack_from('<Q', rpm(hp, entry + 0x60, 8))[0]
        if name_ptr and name_len and base:
            try:
                name = rpm(hp, name_ptr, name_len).decode('utf-16-le').lower()
                modules[name] = base
                # store stem too: "kernel32.dll" → "kernel32"
                stem = name.split('\\')[-1]
                modules[stem] = base
            except:
                pass
        curr = struct.unpack_from('<Q', rpm(hp, curr, 8))[0]
    return modules

# ── import resolution ──────────────────────────────────────────────────────
def resolve_imports(data, pe, hp):
    if not pe['import_rva']:
        print('[*] No import table')
        return data

    remote_mods = get_remote_modules(hp)
    print(f'[*] Remote modules found: {len(remote_mods)//2}')

    data = bytearray(data)
    off  = rva2off(pe['sections'], pe['import_rva'])

    while True:
        orig_thunk, _, _, name_rva, thunk = struct.unpack_from('<IIIII', data, off)
        if not name_rva and not thunk:
            break

        dll_name = bytes(data[rva2off(pe['sections'], name_rva):]).split(b'\x00')[0]
        dll_str  = dll_name.decode().lower()
        dll_stem = dll_str  # e.g. "ws2_32.dll"

        # local handle for GetProcAddress
        hdll_local = k32.LoadLibraryA(dll_name)
        if not hdll_local:
            print(f'  [-] Cannot load {dll_str}')
            off += 20
            continue

        # remote base — look up by stem and full name
        remote_base = remote_mods.get(dll_stem) or remote_mods.get(dll_stem.split('\\')[-1])
        if remote_base:
            delta = remote_base - hdll_local
            print(f'  [+] {dll_str:40s} local=0x{hdll_local:X} remote=0x{remote_base:X} delta=0x{delta & 0xFFFFFFFFFFFFFFFF:X}')
        else:
            delta = 0
            print(f'  [~] {dll_str:40s} local=0x{hdll_local:X} (not in remote — using local addr)')

        hdll_vp   = ctypes.c_void_p(hdll_local)
        thunk_off = rva2off(pe['sections'], thunk if thunk else orig_thunk)
        ok = fail  = 0

        while True:
            iat = struct.unpack_from('<Q', data, thunk_off)[0]
            if not iat:
                break
            if iat & (1 << 63):
                fn = k32.GetProcAddress(hdll_vp, ctypes.c_long(iat & 0xFFFF))
            else:
                fn_name = bytes(data[rva2off(pe['sections'], iat & 0x7FFFFFFFFFFFFFFF)+2:]).split(b'\x00')[0]
                fn = k32.GetProcAddress(hdll_vp, fn_name)
            if fn:
                struct.pack_into('<Q', data, thunk_off, fn + delta)
                ok += 1
            else:
                struct.pack_into('<Q', data, thunk_off, 0)
                fail += 1
            thunk_off += 8

        print(f'      ok={ok} fail={fail}')
        off += 20

    return bytes(data)

# ── shellcode: call DllMain(hmod, DLL_PROCESS_ATTACH, 0) ──────────────────
def make_shellcode(hmod, entry):
    sc = bytearray([
        0x48,0x83,0xEC,0x28,               # sub rsp, 0x28
        0x48,0xB9,0,0,0,0,0,0,0,0,         # mov rcx, hmod
        0xBA,0x01,0x00,0x00,0x00,           # mov edx, 1
        0x45,0x33,0xC0,                     # xor r8d, r8d
        0x48,0xB8,0,0,0,0,0,0,0,0,         # mov rax, entry
        0xFF,0xD0,                          # call rax
        0x48,0x83,0xC4,0x28,               # add rsp, 0x28
        0xC3,                               # ret
    ])
    struct.pack_into('<Q', sc, 6,  hmod)
    struct.pack_into('<Q', sc, 23, entry)
    return bytes(sc)

# ── main ───────────────────────────────────────────────────────────────────
def main():
    if len(sys.argv) < 3:
        print('Usage: python manual_inject.py <pid> <dll_path>')
        sys.exit(1)

    pid      = int(sys.argv[1])
    dll_path = sys.argv[2]

    with open(dll_path, 'rb') as f:
        raw = f.read()

    pe = parse_pe(raw)
    print(f'[*] DLL:           {len(raw)} bytes')
    print(f'[*] Image size:    0x{pe["image_size"]:X}')
    print(f'[*] Preferred base:0x{pe["image_base"]:X}')
    print(f'[*] Entry RVA:     0x{pe["entry_rva"]:X}')

    hp = open_process(pid)
    print(f'[*] Process handle:0x{hp:X}')

    # alloc at preferred base — DLL has no reloc table, needs exact base
    remote_base = valloc(hp, pe['image_base'], pe['image_size'])
    print(f'[*] Remote base:   0x{remote_base:X}')

    if remote_base != pe['image_base']:
        print('[!] Got different base — applying relocs (may be incomplete without reloc table)')

    raw = apply_relocs(raw, pe, remote_base)
    raw = resolve_imports(raw, pe, hp)

    # write headers
    wpm(hp, remote_base, raw[:pe['hdr_size']])
    print('[*] Headers written')

    # write sections
    for s in pe['sections']:
        if not s['raw_size']:
            continue
        dest = remote_base + s['vrva']
        wpm(hp, dest, raw[s['raw_off']:s['raw_off']+s['raw_size']])
        print(f'[*] {s["name"].decode():12s} -> 0x{dest:X}')

    entry = remote_base + pe['entry_rva']
    print(f'[*] Entry point:   0x{entry:X}')

    sc     = make_shellcode(remote_base, entry)
    sc_mem = valloc(hp, 0, len(sc))
    wpm(hp, sc_mem, sc)
    print(f'[*] Shellcode:     0x{sc_mem:X}')

    ht = remote_thread(hp, sc_mem)
    if not ht:
        print(f'[-] Thread creation failed: {k32.GetLastError()}')
        sys.exit(1)

    result = wait_result(ht)
    print(f'[*] DllMain result: 0x{result:08X}')

    if result == 1:
        print('[+] DLL_PROCESS_ATTACH succeeded — check server log')
    else:
        print('[-] DllMain returned 0 — init failed')

    k32.CloseHandle(ctypes.c_void_p(hp))

if __name__ == '__main__':
    main()