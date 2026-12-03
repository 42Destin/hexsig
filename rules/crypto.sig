rule aes_sbox {
    meta: desc = "AES S-box embedded in binary" severity = "low"
    strings:
        $sbox = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
    condition: any
}

rule sha256_constants {
    meta: desc = "SHA-256 round constants" severity = "info"
    strings:
        $le = { 98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9 }
        $be = { 42 8A 2F 98 71 37 44 91 B5 C0 FB CF E9 B5 DB A5 }
    condition: any
}
