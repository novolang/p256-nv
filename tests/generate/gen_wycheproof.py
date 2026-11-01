# Generates ../p256_wycheproof_tests.nv from Project Wycheproof's
# ecdsa_secp256r1_sha256_p1363_test.json (testvectors_v1).
# Run with `python3 -I gen_wycheproof.py <path-to-json>`, then
# `novo fmt ../p256_wycheproof_tests.nv`.
#
# Each row is: x, y, SHA-256 digest of the message, signature, verdict.
# The file's `acceptable` cases are left out, because either answer is
# permitted for them.
import hashlib, json, os, sys

d = json.load(open(sys.argv[1]))
rows = []
for g in d['testGroups']:
    pk = g['publicKey']
    x = pk['wx'].lstrip('0').rjust(64, '0')
    y = pk['wy'].lstrip('0').rjust(64, '0')
    for t in g['tests']:
        if t['result'] == 'acceptable':
            continue
        h = hashlib.sha256(bytes.fromhex(t['msg'])).hexdigest()
        rows.append((x, y, h, t['sig'], '1' if t['result'] == 'valid' else '0'))

head = '''// p256_wycheproof_tests.nv — ECDSA verification against Project Wycheproof.
//
// The vectors are `ecdsa_secp256r1_sha256_p1363_test.json` from the
// C2SP/wycheproof repository (testvectors_v1), which carries signatures
// as the fixed-width `r || s` this package uses.  `tests/generate/gen_wycheproof.py`
// hashes each message with SHA-256 and writes one row per case, leaving
// out the cases the file marks `acceptable`.
//
// A row's verdict is 1 when the file says `valid`.  For an `invalid` row
// this package may answer `Ok(false)` or refuse with an `Err` (a
// signature of the wrong width is refused), and must never answer
// `Ok(true)`.
//
// Run with `--isolate` for one verdict per `@test`.

use std.test
use std.list
use p256

fn nibble(c: Int) -> Int
    if c >= 48 and c <= 57
        c - 48
    else if c >= 97 and c <= 102
        c - 97 + 10
    else
        0

fn hx(s: Str) -> [u8]
    var out: [u8] = []
    for i in 0..str.len(s) / 2
        let hi = nibble(str.byte_at_or(s, i * 2, 0))
        let lo = nibble(str.byte_at_or(s, i * 2 + 1, 0))
        out = list.append(out, [(hi * 16 + lo) as u8])
    out

@test
fn test_wycheproof_verdicts() [io]
    let t = wycheproof_table()
    let n = list.len(t) / 5
    test.case("${n} Wycheproof cases")
    for r in 0..n
        match p256.public_key_from_bytes(hx(t[5 * r]), hx(t[5 * r + 1]))
            Err(_) => test.fail("a Wycheproof key is a valid point")
            Ok(key) =>
                match p256.ecdsa_verify(key, hx(t[5 * r + 2]), hx(t[5 * r + 3]))
                    Ok(v)  => test.assert_eq_str(if v then "1" else "0", t[5 * r + 4])
                    Err(_) => test.assert_eq_str("0", t[5 * r + 4])

'''
out = ["fn wycheproof_table() -> [Str]", "    ["]
for r in rows:
    out.append("        " + ", ".join('"%s"' % c for c in r) + ",")
out += ["    ]", ""]
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'p256_wycheproof_tests.nv'), 'w').write(head + "\n".join(out))
print(len(rows))
