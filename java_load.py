# java_load.py — inject via Java agent approach
# tạo một thread trong JVM để gọi loadLibrary

import ctypes, struct, subprocess

k32   = ctypes.windll.kernel32
ntdll = ctypes.windll.ntdll

k32.OpenProcess.restype        = ctypes.c_void_p
k32.VirtualAllocEx.restype     = ctypes.c_void_p
k32.LoadLibraryA.restype       = ctypes.c_void_p
k32.GetProcAddress.restype     = ctypes.c_void_p
k32.CreateRemoteThread.restype = ctypes.c_void_p
ntdll.NtCreateThreadEx.restype = ctypes.c_long

PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT_RESERVE = 0x3000
PAGE_READWRITE     = 0x04
PAGE_EXECUTE_READWRITE = 0x40

DLL_PATH = r"C:\Program Files\Zulu\zulu-26\bin\prestige_inject.dll"
DLL_NAME = b"prestige_inject"  # name without .dll for System.loadLibrary

def get_pid(name):
    out = subprocess.check_output(['tasklist', '/FO', 'CSV', '/NH'], text=True)
    for line in out.splitlines():
        parts = line.strip('"').split('","')
        if parts and parts[0].lower() == name.lower():
            return int(parts[1])
    return None

def remote_thread(hp, fn_addr, param=0):
    ht = ctypes.c_void_p()
    st = ntdll.NtCreateThreadEx(
        ctypes.byref(ht), 0x1FFFFF, None,
        ctypes.c_void_p(hp), ctypes.c_void_p(fn_addr),
        ctypes.c_void_p(param),
        0, 0, 0x1000, 0x10000, None)
    if st < 0 or not ht.value:
        ht_raw = k32.CreateRemoteThread(
            ctypes.c_void_p(hp), None, 0,
            ctypes.c_void_p(fn_addr),
            ctypes.c_void_p(param), 0, None)
        return ht_raw
    return ht.value

def wait(ht, ms=15000):
    k32.WaitForSingleObject(ctypes.c_void_p(ht), ms)
    code = ctypes.c_ulong(0)
    k32.GetExitCodeThread(ctypes.c_void_p(ht), ctypes.byref(code))
    return code.value

def wpm(hp, addr, data):
    written = ctypes.c_size_t(0)
    k32.WriteProcessMemory(ctypes.c_void_p(hp), ctypes.c_void_p(addr),
                           data, len(data), ctypes.byref(written))
    return written.value

def rpm(hp, addr, size):
    buf = ctypes.create_string_buffer(size)
    rd  = ctypes.c_size_t(0)
    k32.ReadProcessMemory(ctypes.c_void_p(hp), ctypes.c_void_p(addr),
                          buf, size, ctypes.byref(rd))
    return buf.raw

def peb_walk(hp, name_lower):
    class PBI(ctypes.Structure):
        _fields_ = [('r1', ctypes.c_void_p), ('PebBase', ctypes.c_void_p),
                    ('r2', ctypes.c_void_p*2), ('Pid', ctypes.c_void_p), ('r3', ctypes.c_void_p)]
    pbi = PBI()
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long
    ntdll.NtQueryInformationProcess(ctypes.c_void_p(hp), 0, ctypes.byref(pbi), ctypes.sizeof(pbi), None)
    peb = pbi.PebBase
    if not peb: return None
    ldr   = struct.unpack_from('<Q', rpm(hp, peb+0x18, 8))[0]
    flink = struct.unpack_from('<Q', rpm(hp, ldr+0x20, 8))[0]
    visited, curr = set(), flink
    while curr and curr not in visited:
        visited.add(curr)
        entry    = curr - 0x10
        base     = struct.unpack_from('<Q', rpm(hp, entry+0x30, 8))[0]
        name_len = struct.unpack_from('<H', rpm(hp, entry+0x58, 2))[0]
        name_ptr = struct.unpack_from('<Q', rpm(hp, entry+0x60, 8))[0]
        if name_ptr and name_len and base:
            try:
                name = rpm(hp, name_ptr, name_len).decode('utf-16-le').lower()
                if name_lower in name:
                    return base
            except: pass
        curr = struct.unpack_from('<Q', rpm(hp, curr, 8))[0]
    return None

def get_jvm_ptr_via_shellcode(hp):
    """
    inject shellcode vào javaw để gọi JNI_GetCreatedJavaVMs
    và đọc JavaVM pointer ra
    """
    # lấy remote jvm.dll base
    remote_jvm = peb_walk(hp, 'jvm.dll')
    if not remote_jvm:
        print('[-] jvm.dll not in remote process')
        return 0
    print(f'[*] remote jvm.dll base: 0x{remote_jvm:X}')

    # load jvm.dll locally để tính offset của JNI_GetCreatedJavaVMs
    local_jvm = k32.LoadLibraryA(b'jvm.dll')
    if not local_jvm:
        # jvm.dll không load được vì không có JRE trong PATH
        # tìm path của jvm.dll trong javaw process
        print('[!] Cannot load jvm.dll locally — trying full path')
        jvm_paths = [
            r"C:\Program Files\Zulu\zulu-26\bin\server\jvm.dll",
            r"C:\Program Files\Zulu\zulu-26\bin\jvm.dll",
        ]
        for p in jvm_paths:
            local_jvm = k32.LoadLibraryA(p.encode())
            if local_jvm:
                print(f'[+] Loaded jvm.dll from {p}')
                break
        if not local_jvm:
            print('[-] Cannot load jvm.dll from any path')
            return 0

    get_vms_local = k32.GetProcAddress(ctypes.c_void_p(local_jvm), b'JNI_GetCreatedJavaVMs')
    if not get_vms_local:
        print('[-] JNI_GetCreatedJavaVMs not found')
        return 0

    offset        = get_vms_local - local_jvm
    get_vms_remote = remote_jvm + offset
    print(f'[*] JNI_GetCreatedJavaVMs remote: 0x{get_vms_remote:X}')

    # alloc result buffer trong remote: [8 bytes vm ptr] [4 bytes count]
    result_mem = k32.VirtualAllocEx(ctypes.c_void_p(hp), None, 32,
                                     MEM_COMMIT_RESERVE, PAGE_READWRITE)
    print(f'[*] Result buffer @ 0x{result_mem:X}')

    # shellcode: JNI_GetCreatedJavaVMs(result_mem, 1, result_mem+8)
    sc = bytearray([
        0x48,0x83,0xEC,0x28,                    # sub rsp, 28
        0x48,0xB9,0,0,0,0,0,0,0,0,              # mov rcx, result_mem   (vmBuf)
        0xBA,0x01,0x00,0x00,0x00,               # mov edx, 1            (bufLen)
        0x49,0xB8,0,0,0,0,0,0,0,0,              # mov r8, result_mem+8  (nVMs)
        0x48,0xB8,0,0,0,0,0,0,0,0,              # mov rax, get_vms_remote
        0xFF,0xD0,                               # call rax
        0x48,0x83,0xC4,0x28,                    # add rsp, 28
        0xC3,                                    # ret
    ])
    struct.pack_into('<Q', sc, 6,  result_mem)
    struct.pack_into('<Q', sc, 19, result_mem + 8)
    struct.pack_into('<Q', sc, 30, get_vms_remote)

    sc_mem = k32.VirtualAllocEx(ctypes.c_void_p(hp), None, len(sc),
                                 MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE)
    wpm(hp, sc_mem, bytes(sc))

    ht = remote_thread(hp, sc_mem)
    wait(ht, 5000)

    data    = rpm(hp, result_mem, 16)
    jvm_ptr = struct.unpack_from('<Q', data, 0)[0]
    count   = struct.unpack_from('<I', data, 8)[0]
    print(f'[*] JavaVM*: 0x{jvm_ptr:X} (count={count})')
    return jvm_ptr

def main():
    pid = get_pid('javaw.exe')
    if not pid:
        print('[-] javaw not found'); return
    print(f'[*] javaw PID: {pid}')

    hp = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hp:
        print(f'[-] OpenProcess failed: {k32.GetLastError()}'); return
    print(f'[*] Handle: 0x{hp:X}')

    k32_local = k32.LoadLibraryA(b'kernel32.dll')
    fl_addr   = k32.GetProcAddress(ctypes.c_void_p(k32_local), b'FreeLibrary')
    ll_addr   = k32.GetProcAddress(ctypes.c_void_p(k32_local), b'LoadLibraryA')

    # step 1: free ukhook + inject
    print('[*] Freeing ukhook40...')
    ht = remote_thread(hp, fl_addr, 0x180000000)
    k32.WaitForSingleObject(ctypes.c_void_p(ht), 3000)

    path_b   = DLL_PATH.encode() + b'\x00'
    path_mem = k32.VirtualAllocEx(ctypes.c_void_p(hp), None, len(path_b),
                                   MEM_COMMIT_RESERVE, PAGE_READWRITE)
    wpm(hp, path_mem, path_b)
    print(f'[*] Injecting DLL...')
    ht2    = remote_thread(hp, ll_addr, path_mem)
    result = wait(ht2, 10000)
    print(f'[*] LoadLibrary: 0x{result:08X}')

    dll_base = peb_walk(hp, 'prestige_inject')
    if not dll_base:
        print('[-] DLL not in PEB after load'); return
    print(f'[*] DLL base: 0x{dll_base:X}')

    # step 2: get JavaVM* từ remote JVM
    jvm_ptr = get_jvm_ptr_via_shellcode(hp)
    if not jvm_ptr:
        print('[-] Cannot get JavaVM ptr'); return

    # step 3: resolve JNI_OnLoad offset
    local_dll = k32.LoadLibraryA(DLL_PATH.encode())
    if not local_dll:
        print(f'[-] Local load failed'); return

    jni_local = k32.GetProcAddress(ctypes.c_void_p(local_dll), b'JNI_OnLoad')
    if not jni_local:
        print('[-] JNI_OnLoad not found'); return

    offset     = jni_local - local_dll
    remote_jni = dll_base + offset
    print(f'[*] JNI_OnLoad @ 0x{remote_jni:X} (offset 0x{offset:X})')
    k32.FreeLibrary(ctypes.c_void_p(local_dll))

    # step 4: call JNI_OnLoad(jvm_ptr, 0)
    print('[*] Calling JNI_OnLoad...')
    ht3    = remote_thread(hp, remote_jni, jvm_ptr)
    result = wait(ht3, 30000)
    print(f'[*] JNI_OnLoad result: 0x{result:08X}')

    if result == 0x103:
        print('[*] Still running — check server log now')
    elif result > 0 and result != 0xC00000FD:
        print('[+] Success — check server log')
    else:
        print(f'[-] Failed: 0x{result:X}')

    k32.CloseHandle(ctypes.c_void_p(hp))

if __name__ == '__main__':
    main()