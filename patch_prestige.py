import sys
import struct
import shutil

"""
PrestigeInjector.dll - Auth Bypass Patcher
==========================================

Patches found by static analysis:

1. LOGIN AUTH CHECK (2 checks at login response validation)
   - VA 0x18005c4f0, file offset 0x5b8f0: JNZ (0F 85 D8 04 00 00)
     -> jumps to failure path if auth check fails
     -> NOP it: 0F 1F 44 00 00 90 (6-byte NOP)
   
   - VA 0x18005c4ff, file offset 0x5b8ff: JNZ (0F 85 C3 04 00 00)
     -> second auth gate (HWID or token check)
     -> NOP it: 0F 1F 44 00 00 90 (6-byte NOP)

   Result: execution falls through to 'Login succeed' path regardless of server response.

2. INTEGRITY CHECK BYPASS
   - The login response goes through RSA/SHA256 integrity verification.
   - By NOPing the two JNZ gates above, we skip the failure branch entirely.
   - The 'Login response failed integrity check' error is on the JNZ target path - now unreachable.
"""

PATCHES = [
    {
        "name":     "Auth gate 1 - JNZ -> NOP6 (login response check)",
        "offset":   0x5b8f0,
        "expected": bytes([0x0F, 0x85, 0xD8, 0x04, 0x00, 0x00]),
        "patch":    bytes([0x0F, 0x1F, 0x44, 0x00, 0x00, 0x90]),  # NOP6
    },
    {
        "name":     "Auth gate 2 - JNZ -> NOP6 (HWID/token check)",
        "offset":   0x5b8ff,
        "expected": bytes([0x0F, 0x85, 0xC3, 0x04, 0x00, 0x00]),
        "patch":    bytes([0x0F, 0x1F, 0x44, 0x00, 0x00, 0x90]),  # NOP6
    },
]

def patch(src_path, dst_path):
    shutil.copy2(src_path, dst_path)
    with open(dst_path, 'r+b') as f:
        data = bytearray(f.read())

    success = True
    for p in PATCHES:
        off = p["offset"]
        cur = bytes(data[off:off + len(p["expected"])])
        if cur == p["expected"]:
            data[off:off + len(p["patch"])] = p["patch"]
            print(f"[+] {p['name']}")
            print(f"    offset {hex(off)}: {p['expected'].hex()} -> {p['patch'].hex()}")
        elif cur == p["patch"]:
            print(f"[~] Already patched: {p['name']}")
        else:
            print(f"[!] MISMATCH at offset {hex(off)}: expected {p['expected'].hex()}, got {cur.hex()}")
            print(f"    -> Binary may be a different version. Skipping this patch.")
            success = False

    with open(dst_path, 'wb') as f:
        f.write(data)

    if success:
        print(f"\n[+] Done -> {dst_path}")
    else:
        print(f"\n[!] Some patches failed. Output still written to {dst_path}")

if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else "injector.bin"
    dst = sys.argv[2] if len(sys.argv) > 2 else "injector_patched.bin"
    patch(src, dst)
