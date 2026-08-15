// Prestige Loader v5 - NtCreateThreadEx bypass
// Build: cl /std:c++17 /O2 /EHsc /nologo manual_map.cpp /link /MACHINE:X64 /OUT:manual_map.exe kernel32.lib ntdll.lib user32.lib

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>

typedef NTSTATUS(NTAPI* pNtCreateThreadEx)(
    PHANDLE hThread, ACCESS_MASK DesiredAccess, LPVOID ObjectAttributes,
    HANDLE ProcessHandle, LPVOID lpStartAddress, LPVOID lpParameter,
    ULONG Flags, SIZE_T StackZeroBits, SIZE_T SizeOfStackCommit,
    SIZE_T SizeOfStackReserve, LPVOID lpBytesBuffer);

typedef NTSTATUS(NTAPI* pNtWriteVirtualMemory)(
    HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer,
    SIZE_T NumberOfBytesToWrite, PSIZE_T NumberOfBytesWritten);

typedef NTSTATUS(NTAPI* pNtAllocateVirtualMemory)(
    HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits,
    PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect);

static DWORD find_pid(const char* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe{ sizeof(pe) };
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) do {
        char n[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, pe.szExeFile, -1, n, MAX_PATH, 0, 0);
        if (_stricmp(n, name) == 0) { pid = pe.th32ProcessID; break; }
    } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
    return pid;
}

// read syscall number from ntdll stub (bypass usermode hooks)
static DWORD get_syscall_number(const char* func_name) {
    HMODULE hntdll = GetModuleHandleA("ntdll.dll");
    auto fn = (uint8_t*)GetProcAddress(hntdll, func_name);
    if (!fn) return 0;
    // mov eax, <syscall_number> = 4C 8B D1 B8 XX XX XX XX
    for (int i = 0; i < 32; i++) {
        if (fn[i] == 0xB8) return *(DWORD*)(fn + i + 1);
    }
    return 0;
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        printf("Usage: manual_map.exe <pid|process.exe> <dll_path>\n");
        return 1;
    }

    DWORD pid = 0;
    try { pid = (DWORD)atoi(argv[1]); if (!pid) throw 1; }
    catch (...) {
        pid = find_pid(argv[1]);
        if (!pid) { printf("[-] Process not found: %s\n", argv[1]); return 1; }
        printf("[*] %s -> PID %lu\n", argv[1], pid);
    }

    char abs_path[MAX_PATH];
    GetFullPathNameA(argv[2], MAX_PATH, abs_path, nullptr);
    if (GetFileAttributesA(abs_path) == INVALID_FILE_ATTRIBUTES) {
        printf("[-] File not found: %s\n", abs_path); return 1;
    }
    printf("[*] DLL: %s\n", abs_path);

    HMODULE hntdll = GetModuleHandleA("ntdll.dll");

    // get NT functions directly from ntdll (bypasses any hooks on kernel32 wrappers)
    auto NtAllocateVirtualMemory = (pNtAllocateVirtualMemory)GetProcAddress(hntdll, "NtAllocateVirtualMemory");
    auto NtWriteVirtualMemory    = (pNtWriteVirtualMemory)   GetProcAddress(hntdll, "NtWriteVirtualMemory");
    auto NtCreateThreadEx        = (pNtCreateThreadEx)       GetProcAddress(hntdll, "NtCreateThreadEx");

    HANDLE hp = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hp) { printf("[-] OpenProcess failed: %lu\n", GetLastError()); return 1; }

    // write DLL path into remote process via NtWriteVirtualMemory
    SIZE_T path_len = strlen(abs_path) + 1;
    PVOID  rpath    = nullptr;
    SIZE_T rpath_sz = path_len;
    NtAllocateVirtualMemory(hp, &rpath, 0, &rpath_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    SIZE_T written = 0;
    NtWriteVirtualMemory(hp, rpath, abs_path, path_len, &written);
    printf("[*] Remote path @ %p\n", rpath);

    // get LoadLibraryA address
    LPVOID fn_ll = (LPVOID)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    printf("[*] LoadLibraryA @ %p\n", fn_ll);

    // create thread via NtCreateThreadEx directly (bypass pfclient hook on CreateRemoteThread)
    HANDLE hthread = nullptr;
    NTSTATUS status = NtCreateThreadEx(
        &hthread, THREAD_ALL_ACCESS, nullptr,
        hp, fn_ll, rpath,
        0, 0, 0x1000, 0x10000, nullptr);

    printf("[*] NtCreateThreadEx status: 0x%08lX\n", status);

    if (!hthread || status < 0) {
        printf("[-] NtCreateThreadEx failed\n");
        // fallback: try regular CreateRemoteThread
        printf("[*] Trying CreateRemoteThread fallback...\n");
        hthread = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)fn_ll, rpath, 0, nullptr);
        if (!hthread) { printf("[-] Both methods failed\n"); CloseHandle(hp); return 1; }
    }

    printf("[*] Thread created, waiting...\n");
    WaitForSingleObject(hthread, 15000);
    DWORD exit_code = 0;
    GetExitCodeThread(hthread, &exit_code);
    CloseHandle(hthread);

    printf("[*] LoadLibrary result: 0x%08lX\n", exit_code);

    if (exit_code == 0 || exit_code == 0x80000000) {
        printf("[-] LoadLibrary failed in remote\n");
        CloseHandle(hp);
        return 1;
    }

    printf("[+] DLL loaded at 0x%08lX\n", exit_code);

    // resolve JNI_OnLoad offset
    HMODULE local = LoadLibraryExA(abs_path, nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!local) { printf("[!] Cannot resolve JNI_OnLoad\n"); CloseHandle(hp); return 0; }

    FARPROC jni_local = GetProcAddress(local, "JNI_OnLoad");
    if (!jni_local) { printf("[-] JNI_OnLoad not found\n"); FreeLibrary(local); CloseHandle(hp); return 1; }

    ptrdiff_t offset = (uint8_t*)jni_local - (uint8_t*)local;
    FreeLibrary(local);

    LPVOID remote_jni = (uint8_t*)(uintptr_t)exit_code + offset;
    printf("[*] Calling JNI_OnLoad @ %p\n", remote_jni);

    hthread = nullptr;
    status = NtCreateThreadEx(
        &hthread, THREAD_ALL_ACCESS, nullptr,
        hp, remote_jni, nullptr,
        0, 0, 0x1000, 0x10000, nullptr);

    if (!hthread || status < 0) {
        hthread = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)remote_jni, nullptr, 0, nullptr);
    }

    if (hthread) {
        WaitForSingleObject(hthread, 10000);
        CloseHandle(hthread);
        printf("[+] JNI_OnLoad called — Prestige UI should appear\n");
    } else {
        printf("[-] Failed to call JNI_OnLoad\n");
    }

    CloseHandle(hp);
    return 0;
}
