namespace crypto_bcrypt;
import std;
import .internal.constants;
let B64_LUT: i64[256] = [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0, 1, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, -1, -1, -1, -1, -1, -1, -1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, -1, -1, -1, -1, -1, -1, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1];
inline fn bcrypt_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid bcrypt record"; } if rc == 2 { return "cost exceeds budget"; } if rc == 3 { return "password too long"; } return "password mismatch"; }
fn decode(s: const u8[:], dst: u8[:]) -> bool {
    var n = 0; var v = 0; var p = 0;
    for c in s {
        let x = B64_LUT[c as i64]; if x < 0 { return false; }
        v = (v << 6) | x; n += 6;
        if n >= 8 { n -= 8; if p >= dst.len { return false; } dst[p] = (v >> n) as! u8; p += 1; v &= (1 << n) - 1; }
    }
    return p == dst.len && v == 0;
}
inline fn f(box: const u32[1042]&, x: u32) -> u32 {
    let a = (x >> 24) as i64; let b = ((x >> 16) & 255) as i64; let c = ((x >> 8) & 255) as i64; let d = (x & 255) as i64;
    return ((box[18 + a] + box[274 + b]) ^ box[530 + c]) + box[786 + d];
}
inline fn encrypt(box: const u32[1042]&, l: u32&, r: u32&) {
    var x = l ^ box[0]; var y = r;
    y ^= f(box, x) ^ box[1];  x ^= f(box, y) ^ box[2];
    y ^= f(box, x) ^ box[3];  x ^= f(box, y) ^ box[4];
    y ^= f(box, x) ^ box[5];  x ^= f(box, y) ^ box[6];
    y ^= f(box, x) ^ box[7];  x ^= f(box, y) ^ box[8];
    y ^= f(box, x) ^ box[9];  x ^= f(box, y) ^ box[10];
    y ^= f(box, x) ^ box[11]; x ^= f(box, y) ^ box[12];
    y ^= f(box, x) ^ box[13]; x ^= f(box, y) ^ box[14];
    y ^= f(box, x) ^ box[15]; x ^= f(box, y) ^ box[16];
    l = y ^ box[17]; r = x;
}
inline fn word(key: const u8[:], p: i64&) -> u32 {
    var v: u32 = 0; let n = key.len;
    for i in 4 { v = (v << 8) | (key[p] as u32); p += 1; if p >= n { p = 0; } }
    return v;
}
fn expand(box: u32[1042]&, key: const u8[:], salt: const u8[:]) {
    var p = 0; for i in 18 { box[i] ^= word(key, p); }
    var left: u32 = 0; var right: u32 = 0; p = 0;
    if salt.len > 0 {
        for i in 521 {
            left ^= word(salt, p); right ^= word(salt, p);
            encrypt(box, left, right); box[2 * i] = left; box[2 * i + 1] = right;
        }
    } else {
        for i in 521 {
            encrypt(box, left, right); box[2 * i] = left; box[2 * i + 1] = right;
        }
    }
}
fn check_digest(password: const u8[:], record: const u8[:], max_cost: i64) -> i64 {
    if password.len > 72 { return 3; }
    if record.len != 60 || (record[0..4] != "$2b$" && record[0..4] != "$2y$" && record[0..4] != "$2a$") || record[6] != 36 { return 1; }
    if !ascii::is_digit(record[4]) || !ascii::is_digit(record[5]) { return 1; }
    let cost = ((record[4] as i64) - 48) * 10 + (record[5] as i64) - 48; if cost < 4 || cost > 31 { return 1; }
    var salt: u8[16] = [0; 16]; var expected: u8[23] = [0; 23];
    if !decode(record[7..29], salt[..]) || !decode(record[29..], expected[..]) { return 1; }
    if cost > max_cost { return 2; }
    var key: u8[73] = [0; 73]; for c, i in password { key[i] = c; }
    var box = constants::INITIAL;
    let ksl = key[0..password.len + 1];
    expand(box, ksl, salt[..]);
    let rounds = 1 << cost;
    for i in rounds { expand(box, ksl, ""); expand(box, salt[..], ""); }
    let plain = "OrpheanBeholderScryDoubt"; var pos = 0; var diff: u8 = 0;
    for i in 3 {
        var left = word(plain, pos); var right = word(plain, pos);
        for j in 64 { encrypt(box, left, right); }
        for j in 8 { let k = 8 * i + j; if k < 23 { let v = if j < 4 { left } else { right }; diff |= expected[k] ^ ((v >> (24 - 8 * (j & 3))) as! u8); } }
    }
    for i in 1042 { box[i] = 0; } for i in 73 { key[i] = 0; } return if diff == 0 { 0 } else { 4 };
}
