import std;
import crypto_bcrypt from "..";
fn main() {
    let record = "$2b$05$abcdefghijklmnopqrstuu2BH561fgxKVjnlCEPgm5Yb1e69nQJBC";
    assert(crypto_bcrypt::check_digest("K茶", record, 5) == 0);
    assert(crypto_bcrypt::check_digest("K菜", record, 5) == 4);
    assert(crypto_bcrypt::bcrypt_diagnostic(crypto_bcrypt::check_digest("K茶", record, 4)) == "cost exceeds budget");
    var bad = str(record); bad[59] = 47; assert(crypto_bcrypt::check_digest("K茶", bad, 5) == 1);
    for i in record.len { assert(crypto_bcrypt::check_digest("K茶", record[0..i], 5) == 1); }
    let large: u8[73] = [97; 73]; assert(crypto_bcrypt::check_digest(large, record, 5) == 3);
    assert(crypto_bcrypt::check_digest("K茶", record, 5) == 0); print("E2E OK");
}
