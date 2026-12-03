rule eicar_test_file {
    meta: desc = "EICAR antivirus test file (harmless)" severity = "critical"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition: any
}
