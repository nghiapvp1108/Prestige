# free_and_inject.py v2 — free ukhook + inject + call JNI_OnLoad
import ctypes, ctypes.wintypes as wt, struct, sys, subprocess

k32   = ctypes.windll.kernel32
ntdll = ctypes.windll.ntdll

k32.OpenProcess.restype          = ctypes.c_void_p
k32.VirtualAllocEx.restype       = ctypes.c_void_p
k32.LoadLibraryA.restype         = ctypes.c_void_p
k32.FreeLibrary.restype          = ctypes.c_bool
k32.GetProcAddress.restype       = ctypes.c_void_p
k32.CreateRemoteThread.restype   = ctypes.c_void_p
k32.WriteProcessMemory.restype   = ctypes.c_bool
ntdll.NtCreateThreadEx.restype   = ctypes.c_long

PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT_RESERVE = 0x3000
PAGE_READWRITE     = 0x04

DLL_PATH = r"C:\Program Files\Zulu\zulu-26\bin\prestige_inject.dll"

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
        0, 0, 0x1000, 0x10000, None
    )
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
    k32.WriteProcessMemory(
        ctypes.c_void_p(hp), ctypes.c_void_p(addr),
        data, len(data), ctypes.byref(written))
    return written.value

def get_remote_dll_base(hp, dll_name_lower):
    """PEB walk để lấy base của DLL trong remote process"""
    class PBI(ctypes.Structure):
        _fields_ = [('r1', ctypes.c_void_p), ('PebBase', ctypes.c_void_p),
                    ('r2', ctypes.c_void_p*2), ('Pid', ctypes.c_void_p),
                    ('r3', ctypes.c_void_p)]
    pbi = PBI()
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long
    ntdll.NtQueryInformationProcess(ctypes.c_void_p(hp), 0,
        ctypes.byref(pbi), ctypes.sizeof(pbi), None)
    peb = pbi.PebBase
    if not peb:
        return None

    def rpm(addr, size):
        buf = ctypes.create_string_buffer(size)
        rd  = ctypes.c_size_t(0)
        k32.ReadProcessMemory(ctypes.c_void_p(hp), ctypes.c_void_p(addr),
                              buf, size, ctypes.byref(rd))
        return buf.raw

    ldr   = struct.unpack_from('<Q', rpm(peb + 0x18, 8))[0]
    flink = struct.unpack_from('<Q', rpm(ldr + 0x20, 8))[0]
    visited, curr = set(), flink
    while curr and curr not in visited:
        visited.add(curr)
        entry    = curr - 0x10
        base     = struct.unpack_from('<Q', rpm(entry + 0x30, 8))[0]
        name_len = struct.unpack_from('<H', rpm(entry + 0x58, 2))[0]
        name_ptr = struct.unpack_from('<Q', rpm(entry + 0x60, 8))[0]
        if name_ptr and name_len and base:
            try:
                name = rpm(name_ptr, name_len).decode('utf-16-le').lower()
                if dll_name_lower in name:
                    return base
            except:
                pass
        curr = struct.unpack_from('<Q', rpm(curr, 8))[0]
    return None

def get_jvm_ptr():
    """lấy JavaVM* pointer từ jvm.dll trong process hiện tại"""
    jvm_lib = k32.LoadLibraryA(b'jvm.dll')
    if not jvm_lib:
        print('[!] jvm.dll not found in current process')
        return 0
    
    GetCreatedJVMs = k32.GetProcAddress(ctypes.c_void_p(jvm_lib), b'JNI_GetCreatedJavaVMs')
    if not GetCreatedJVMs:
        print('[!] JNI_GetCreatedJavaVMs not found')
        return 0

    FuncType = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.POINTER(ctypes.c_void_p),
                                ctypes.c_int, ctypes.POINTER(ctypes.c_int))
    fn    = FuncType(GetCreatedJVMs)
    vm    = ctypes.c_void_p(0)
    count = ctypes.c_int(0)
    fn(ctypes.byref(vm), 1, ctypes.byref(count))
    
    if count.value > 0 and vm.value:
        print(f'[*] JavaVM* = 0x{vm.value:X} (found {count.value} JVM)')
        return vm.value
    else:
        print('[!] No JVM found in current process (expected — we are not inside JVM)')
        return 0

def call_jni_onload(hp, dll_base, remote_jvm_ptr):
    """resolve JNI_OnLoad offset từ local DLL, call tại remote base"""
    local = k32.LoadLibraryA(DLL_PATH.encode())
    if not local:
        print(f'[-] Local LoadLibrary failed: {k32.GetLastError()}')
        return

    jni_local = k32.GetProcAddress(ctypes.c_void_p(local), b'JNI_OnLoad')
    if not jni_local:
        print('[-] JNI_OnLoad not exported — checking alternate names...')
        for name in [b'Java_JNI_OnLoad', b'_JNI_OnLoad', b'JNI_OnLoad@8']:
            jni_local = k32.GetProcAddress(ctypes.c_void_p(local), name)
            if jni_local:
                print(f'[+] Found as {name.decode()}')
                break
        if not jni_local:
            print('[-] JNI_OnLoad not found')
            k32.FreeLibrary(ctypes.c_void_p(local))
            return

    offset     = jni_local - local
    remote_jni = dll_base + offset
    print(f'[*] JNI_OnLoad offset: 0x{offset:X}')
    print(f'[*] JNI_OnLoad remote: 0x{remote_jni:X}')
    k32.FreeLibrary(ctypes.c_void_p(local))

    # JNI_OnLoad(JavaVM* vm, void* reserved)
    # pass remote_jvm_ptr as param — thread param goes into RCX (first arg)
    # reserved (RDX) will be whatever, usually ignored
    ht = remote_thread(hp, remote_jni, remote_jvm_ptr)
    if not ht:
        print(f'[-] Thread creation failed: {k32.GetLastError()}')
        return

    print('[*] Waiting for JNI_OnLoad...')
    result = wait(ht, 30000)
    print(f'[*] JNI_OnLoad result: 0x{result:08X}')
    if result == 0x103:
        print('[*] Still running after 30s — check server log')
    elif result > 0:
        print('[+] JNI_OnLoad returned non-zero — likely ok')
    else:
        print('[-] JNI_OnLoad returned 0 — failed')

def main():
    pid = get_pid('javaw.exe')
    if not pid:
        print('[-] javaw not running')
        return
    print(f'[*] javaw PID: {pid}')

    hp = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hp:
        print(f'[-] OpenProcess failed: {k32.GetLastError()}')
        return
    print(f'[*] Handle: 0x{hp:X}')

    k32_local = k32.LoadLibraryA(b'kernel32.dll')
    fl_addr   = k32.GetProcAddress(ctypes.c_void_p(k32_local), b'FreeLibrary')
    ll_addr   = k32.GetProcAddress(ctypes.c_void_p(k32_local), b'LoadLibraryA')
    print(f'[*] FreeLibrary:  0x{fl_addr:X}')
    print(f'[*] LoadLibraryA: 0x{ll_addr:X}')

    # step 1: free ukhook40
    print('[*] Freeing ukhook40 @ 0x180000000...')
    ht = remote_thread(hp, fl_addr, 0x180000000)
    k32.WaitForSingleObject(ctypes.c_void_p(ht), 3000)
    print('[*] FreeLibrary done')

    # step 2: inject prestige_inject.dll immediately
    path_b   = DLL_PATH.encode() + b'\x00'
    path_mem = k32.VirtualAllocEx(
        ctypes.c_void_p(hp), None, len(path_b),
        MEM_COMMIT_RESERVE, PAGE_READWRITE)
    wpm(hp, path_mem, path_b)
    print(f'[*] Path @ 0x{path_mem:X}')

    ht2    = remote_thread(hp, ll_addr, path_mem)
    result = wait(ht2, 15000)
    print(f'[*] LoadLibrary result: 0x{result:08X}')

    if result == 0 or result == 0x103:
        print('[-] LoadLibrary failed or timeout')
        k32.CloseHandle(ctypes.c_void_p(hp))
        return

    # step 3: get actual base from PEB
    dll_base = get_remote_dll_base(hp, 'prestige_inject')
    if not dll_base:
        dll_base = result & 0xFFFFFFFF
        print(f'[!] PEB walk failed, using result: 0x{dll_base:X}')
    else:
        print(f'[*] DLL base from PEB: 0x{dll_base:X}')

    # step 4: get JavaVM pointer từ javaw process
    # jvm.dll cùng base giữa processes → lấy local rồi dùng
    jvm_lib_local = k32.LoadLibraryA(b'jvm.dll')
    if jvm_lib_local:
        get_vms_local = k32.GetProcAddress(ctypes.c_void_p(jvm_lib_local), b'JNI_GetCreatedJavaVMs')
        # get remote jvm.dll base
        remote_jvm_base = get_remote_dll_base(hp, 'jvm.dll')
        local_jvm_base  = jvm_lib_local
        if remote_jvm_base and get_vms_local:
            delta           = remote_jvm_base - local_jvm_base
            get_vms_remote  = get_vms_local + delta
            print(f'[*] jvm.dll local=0x{local_jvm_base:X} remote=0x{remote_jvm_base:X}')
            # call JNI_GetCreatedJavaVMs in remote process via shellcode
            # shellcode: call JNI_GetCreatedJavaVMs(buf, 1, &count) → read buf
            sc_mem = k32.VirtualAllocEx(ctypes.c_void_p(hp), None, 64,
                                         MEM_COMMIT_RESERVE, 0x40)
            # buf[0] = JavaVM*, buf[8] = count
            # shellcode: sub rsp,28 | mov rcx,sc_mem | mov edx,1 | lea r8,[sc_mem+16] | mov rax,get_vms_remote | call rax | add rsp,28 | ret
            sc = bytearray([
                0x48,0x83,0xEC,0x28,
                0x48,0xB9,0,0,0,0,0,0,0,0,      # mov rcx, sc_mem (vm buf)
                0xBA,0x01,0x00,0x00,0x00,        # mov edx, 1
                0x4C,0x8D,0x05,0x08,0x00,0x00,0x00,  # lea r8, [rip+8] → count slot
                0x48,0xB8,0,0,0,0,0,0,0,0,      # mov rax, get_vms_remote
                0xFF,0xD0,                        # call rax
                0x48,0x83,0xC4,0x28,
                0xC3,
            ])
            struct.pack_into('<Q', sc, 6,  sc_mem)
            struct.pack_into('<Q', sc, 27, get_vms_remote)
            sc_fn = k32.VirtualAllocEx(ctypes.c_void_p(hp), None, len(sc),
                                        MEM_COMMIT_RESERVE, 0x40)
            wpm(hp, sc_fn, bytes(sc))
            ht_sc = remote_thread(hp, sc_fn)
            wait(ht_sc, 3000)
            # read JavaVM* from sc_mem
            buf = ctypes.create_string_buffer(16)
            rd  = ctypes.c_size_t(0)
            k32.ReadProcessMemory(ctypes.c_void_p(hp), ctypes.c_void_p(sc_mem),
                                  buf, 16, ctypes.byref(rd))
            jvm_ptr = struct.unpack_from('<Q', buf.raw, 0)[0]
            count   = struct.unpack_from('<I', buf.raw, 8)[0]
            print(f'[*] Remote JavaVM*: 0x{jvm_ptr:X} (count={count})')
        else:
            jvm_ptr = 0
            print('[!] Cannot resolve remote JavaVM ptr — using 0')
    else:
        jvm_ptr = 0
        print('[!] jvm.dll not found locally')

    # step 5: call JNI_OnLoad với JavaVM pointer
    print('[*] Calling JNI_OnLoad...')
    call_jni_onload(hp, dll_base, jvm_ptr)

    k32.CloseHandle(ctypes.c_void_p(hp))
    print('[*] Done — check server log')

if __name__ == '__main__':
    main()