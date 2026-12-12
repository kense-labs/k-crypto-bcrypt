namespace crypto_bcrypt;
import std;
import .internal.constants;
fn bcrypt_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid bcrypt record"; } if rc == 2 { return "cost exceeds budget"; } if rc == 3 { return "password too long"; } return "password mismatch"; }
fn digit(c: u8) -> i64 {
    if c == 46 { return 0; } if c == 47 { return 1; } if c >= 65 && c <= 90 { return (c as i64) - 63; }
    if c >= 97 && c <= 122 { return (c as i64) - 69; } if c >= 48 && c <= 57 { return (c as i64) + 6; } return -1;
}
fn decode(s: const u8[:], dst: u8[:]) -> bool {
    var n = 0; var v = 0; var p = 0;
    for c in s { let x = digit(c); if x < 0 { return false; } v = (v << 6) | x; n += 6;
        if n >= 8 { n -= 8; if p >= dst.len { return false; } dst[p] = (v >> n) as u8; p += 1; v &= (1 << n) - 1; }
    }
    return p == dst.len && v == 0;
}
fn f(box: const u32[:], x: u32) -> u32 {
    let a = (x >> 24) as i64; let b = ((x >> 16) & 255) as i64; let c = ((x >> 8) & 255) as i64; let d = (x & 255) as i64;
    return ((box[18 + a] + box[274 + b]) ^ box[530 + c]) + box[786 + d];
}
fn encrypt(box: const u32[:], l: u32&, r: u32&) {
    var x = l ^ box[0]; var y = r;
    for i in 8 { y ^= f(box, x) ^ box[1 + 2 * i]; x ^= f(box, y) ^ box[2 + 2 * i]; }
    l = y ^ box[17]; r = x;
}
fn word(key: const u8[:], p: i64&) -> u32 {
    var v: u32 = 0; for i in 4 { v = (v << 8) | key[p]; p = (p + 1) % key.len; } return v;
}
fn expand(box: u32[:], key: const u8[:], salt: const u8[:]) {
    var p = 0; for i in 18 { box[i] ^= word(key, p); }
    var left: u32 = 0; var right: u32 = 0; p = 0;
    for i in 521 {
        if salt.len > 0 { left ^= word(salt, p); right ^= word(salt, p); }
        encrypt(box, left, right); box[2 * i] = left; box[2 * i + 1] = right;
    }
}
fn check_digest(password: const u8[:], record: const u8[:], max_cost: i64) -> i64 {
    if password.len > 72 { return 3; }
    if record.len != 60 || (record[0..4] != "$2b$" && record[0..4] != "$2y$" && record[0..4] != "$2a$") || record[6] != 36 { return 1; }
    if !ascii::is_digit(record[4]) || !ascii::is_digit(record[5]) { return 1; }
    let cost = ((record[4] as i64) - 48) * 10 + record[5] - 48; if cost < 4 || cost > 31 { return 1; }
    var salt: u8[16] = [0; 16]; var expected: u8[23] = [0; 23];
    if !decode(record[7..29], salt[..]) || !decode(record[29..], expected[..]) { return 1; }
    if cost > max_cost { return 2; }
    var key: u8[73] = [0; 73]; for c, i in password { key[i] = c; }
    var box = constants::INITIAL;
    expand(box[..], key[0..password.len + 1], salt);
    let rounds = 1 << cost;
    for i in rounds { expand(box[..], key[0..password.len + 1], ""); expand(box[..], salt, ""); }
    let plain = "OrpheanBeholderScryDoubt"; var pos = 0; var diff: u8 = 0;
    for i in 3 {
        var left = word(plain, pos); var right = word(plain, pos);
        for j in 64 { encrypt(box, left, right); }
        for j in 8 { let k = 8 * i + j; if k < 23 { let v = if j < 4 { left } else { right }; diff |= expected[k] ^ ((v >> (24 - 8 * (j % 4))) as! u8); } }
    }
    for i in box.len { box[i] = 0; } for i in key.len { key[i] = 0; } return if diff == 0 { 0 } else { 4 };
}
