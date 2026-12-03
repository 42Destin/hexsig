rule process_injection {
    meta: desc = "classic remote thread injection API set" severity = "high"
    strings:
        $alloc = "VirtualAllocEx"
        $write = "WriteProcessMemory"
        $thread = "CreateRemoteThread"
        $nt = "NtCreateThreadEx"
    condition: 3 of them
}

rule anti_debug {
    meta: desc = "debugger detection" severity = "low"
    strings:
        $a = "IsDebuggerPresent"
        $b = "CheckRemoteDebuggerPresent"
        $c = "PTRACE_TRACEME" nocase
    condition: any
}

rule encoded_powershell {
    meta: desc = "PowerShell launched with an encoded payload" severity = "high"
    strings:
        $ps = "powershell" nocase
        $enc = " -enc" nocase
        $b64 = "FromBase64String" nocase
    condition: 2 of them
}
