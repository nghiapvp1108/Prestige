$dllPath = "C:\Program Files\Zulu\zulu-26\bin\prestige_inject.dll"

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class Injector {
    [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(int a, bool b, int c);
    [DllImport("kernel32.dll")] public static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr a, uint s, uint t, uint p);
    [DllImport("kernel32.dll")] public static extern bool WriteProcessMemory(IntPtr h, IntPtr a, byte[] b, uint s, out uint w);
    [DllImport("kernel32.dll")] public static extern IntPtr GetProcAddress(IntPtr h, string n);
    [DllImport("kernel32.dll")] public static extern IntPtr GetModuleHandle(string n);
    [DllImport("kernel32.dll")] public static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr a, uint s, IntPtr f, IntPtr p, uint c, IntPtr i);
    [DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] public static extern bool GetExitCodeThread(IntPtr h, out uint c);
}
"@

$javaPid = (Get-Process javaw -ErrorAction Stop).Id
Write-Host "[*] javaw PID: $javaPid"

$bytes = [System.Text.Encoding]::ASCII.GetBytes($dllPath + "`0")

$hp = [Injector]::OpenProcess(0x1F0FFF, $false, $javaPid)
if ($hp -eq [IntPtr]::Zero) { Write-Host "[-] OpenProcess failed"; exit 1 }
Write-Host "[*] Process handle: $hp"

$rp = [Injector]::VirtualAllocEx($hp, [IntPtr]::Zero, [uint32]$bytes.Length, 0x3000, 0x4)
if ($rp -eq [IntPtr]::Zero) { Write-Host "[-] VirtualAllocEx failed"; exit 1 }
Write-Host "[*] Remote path addr: $rp"

$written = [uint32]0
[Injector]::WriteProcessMemory($hp, $rp, $bytes, [uint32]$bytes.Length, [ref]$written) | Out-Null
Write-Host "[*] Wrote $written bytes"

$k32 = [Injector]::GetModuleHandle("kernel32.dll")
$ll  = [Injector]::GetProcAddress($k32, "LoadLibraryA")
Write-Host "[*] LoadLibraryA: $ll"

$ht = [Injector]::CreateRemoteThread($hp, [IntPtr]::Zero, 0, $ll, $rp, 0, [IntPtr]::Zero)
if ($ht -eq [IntPtr]::Zero) { Write-Host "[-] CreateRemoteThread failed"; exit 1 }

Write-Host "[*] Waiting for thread..."
[Injector]::WaitForSingleObject($ht, 60000) | Out-Null

$code = [uint32]0
[Injector]::GetExitCodeThread($ht, [ref]$code) | Out-Null
Write-Host ("[*] Exit code: 0x{0:X8}" -f $code)

if ($code -eq 0) {
    Write-Host "[-] LoadLibrary returned NULL"
} else {
    Write-Host "[+] DLL loaded at 0x$($code.ToString('X8'))"
}
