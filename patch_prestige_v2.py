# patch_prestige_v2.py — auth bypass patcher (all gates)
import sys, shutil, struct

"""
Patches:
1. Auth gate 1 — offset 0x5b8f0: JNZ → NOP6
2. Auth gate 2 — offset 0x5b8ff: JNZ → NOP6  
3. Auth gate 3 — offset 0x5b940: JE  → NOP6  (missing from v1)
"""

PATCHES = [
    {
        'name':     'Auth gate 1 — JNZ (login response check)',
        'offset':   0x5b8f0,
        'expected': bytes([0x0F, 0x85, 0xD8, 0x04, 0x00, 0x00]),
        'patch':    bytes([0x0F, 0x1F, 0x44, 0x00, 0x00, 0x90]),
        'already':  bytes([0x0F, 0x1F, 0x44, 0x00, 0x00, 0x90]),
    },
    {
        'name':     'Auth gate 2 — JNZ (HWID/token check)',
        'offset':   0x5b8ff,
        'expected': bytes([0x0F, 0x85, 0xC3, 0x04, 0x00, 0x00]),
        'patch':    bytes([0x0F, 0x1F, 0x44, 0x00, 0x00, 0x90]),
        'already':  bytes([0x0F, 0x1F, 0x44, 0x00, 0x00, 0x90]),
    },
    {
        'name':     'Auth gate 3 — JE  (token compare fallthrough)',
        'offset':   0x5b940,
        'expected': bytes([0x0F, 0x84, 0x82, 0x04, 0x00, 0x00]),
        'patch':    bytes([0x0F, 0x1F, 0x44, 0x00, 0x00, 0x90]),
        'already':  bytes([0x0F, 0x1F, 0x44, 0x00, 0x00, 0x90]),
    },
]

def patch(src, dst):
    shutil.copy2(src, dst)
    with open(dst, 'r+b') as f:
        data = bytearray(f.read())

    ok = skip = fail = 0
    for p in PATCHES:
        off = p['offset']
        cur = bytes(data[off:off+6])
        if cur == p['already']:
            print(f'[~] Already patched: {p["name"]}')
            skip += 1
        elif cur == p['expected']:
            data[off:off+6] = p['patch']
            print(f'[+] {p["name"]}')
            print(f'    offset 0x{off:X}: {p["expected"].hex()} -> {p["patch"].hex()}')
            ok += 1
        else:
            print(f'[!] MISMATCH: {p["name"]}')
            print(f'    expected: {p["expected"].hex()}')
            print(f'    got:      {cur.hex()}')
            print(f'    -> version mismatch, skip')
            fail += 1

    with open(dst, 'wb') as f:
        f.write(data)

    print()
    print(f'[*] Applied={ok} AlreadyDone={skip} Failed={fail}')
    if fail == 0:
        print(f'[+] Output: {dst}')
    else:
        print(f'[!] Some patches failed — output still written but may not work')

if __name__ == '__main__':
    src = sys.argv[1] if len(sys.argv) > 1 else r'C:\Program Files\Zulu\zulu-26\bin\prestige_inject.dll'
    dst = sys.argv[2] if len(sys.argv) > 2 else r'C:\Program Files\Zulu\zulu-26\bin\prestige_inject.dll'
    print(f'[*] Source: {src}')
    print(f'[*] Dest:   {dst}')
    print()
    patch(src, dst)