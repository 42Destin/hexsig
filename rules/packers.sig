rule upx_packed {
    meta: desc = "UPX packed executable" severity = "medium"
    strings:
        $a = "UPX!"
        $b = "UPX0"
        $c = "UPX1"
    condition: 2 of them
}

rule pe_executable {
    meta: desc = "Windows PE with DOS stub" severity = "info"
    strings:
        $mz = { 4D 5A ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? }
        $stub = "This program cannot be run in DOS mode"
    condition: all
}
