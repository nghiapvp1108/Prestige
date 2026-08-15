#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <string>
#include <cstdint>

struct Ctx {
    char    path[512];
    DWORD   last_error;
    HMODULE hmod;
    using pLoadLibA   = HMODULE(WINAPI*)(LPCSTR);
    using pGetLastErr = DWORD(WINAPI*)();
    pLoadLibA   fnLoadLib;
    pGetLastErr fnGetLastError;
};

#pragma runtime_checks("", off)
#pragma optimize("", off)
static void __stdcall sc(Ctx* ctx) {
    ctx->hmod       = ctx->fnLoadLib(ctx->path);
    ctx->last_error = ctx->fnGetLastError();
}
#pragma optimize("", on)
#pragma runtime_checks("", restore)
static void sc_end() {}

int main(int argc, char* argv[]) {
    if (argc < 3) { printf("Usage: check_inject.exe <pid> <dll_path>\n"); return 1; }

    DWORD pid = (DWORD)atoi(argv[1]);
    HANDLE hp = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hp) { printf("[-] OpenProcess failed: %lu\n", GetLastError()); return 1; }

    Ctx ctx{};
    strncpy_s(ctx.path, argv[2], sizeof(ctx.path)-1);
    HMODULE hk = GetModuleHandleA("kernel32.dll");
    ctx.fnLoadLib      = (Ctx::pLoadLibA)   GetProcAddress(hk, "LoadLibraryA");
    ctx.fnGetLastError = (Ctx::pGetLastErr) GetProcAddress(hk, "GetLastError");

    SIZE_T sc_size = (uintptr_t)sc_end - (uintptr_t)sc;
    SIZE_T alloc   = sizeof(Ctx) + sc_size + 16;

    LPVOID rmem = VirtualAllocEx(hp, nullptr, alloc, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    LPVOID rfn  = (LPVOID)((uintptr_t)rmem + sizeof(Ctx));

    WriteProcessMemory(hp, rmem, &ctx, sizeof(ctx), nullptr);
    WriteProcessMemory(hp, rfn, (void*)sc, sc_size, nullptr);

    HANDLE ht = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)rfn, rmem, 0, nullptr);
    if (!ht) { printf("[-] CreateRemoteThread failed: %lu\n", GetLastError()); return 1; }

    WaitForSingleObject(ht, 15000);
    CloseHandle(ht);

    Ctx res{};
    ReadProcessMemory(hp, rmem, &res, sizeof(res), nullptr);
    VirtualFreeEx(hp, rmem, 0, MEM_RELEASE);
    CloseHandle(hp);

    printf("[*] HMODULE: %p\n", (void*)res.hmod);
    printf("[*] GetLastError: %lu\n", res.last_error);
    char msg[512]{};
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM|FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, res.last_error, 0, msg, sizeof(msg), nullptr);
    printf("[*] Meaning: %s\n", msg);
    return 0;
}
