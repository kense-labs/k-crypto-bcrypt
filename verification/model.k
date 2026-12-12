import std;
import crypto_bcrypt from "..";
fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}
fn main() {
    let records = ["$2b$04$abcdefghijklmnopqrstuubyCG3zY1GIXMyxfivm.ClDiInHzxjiq", "$2b$04$abcdefghijklmnopqrstuuMFdJu9yVgmagVAIC24fOZkaFqd3s9JC", "$2b$04$abcdefghijklmnopqrstuuN8iBZjVxEd6H5taidrSsZBT8k9xZvPy", "$2b$04$abcdefghijklmnopqrstuuxeRByhidnkxjT29AzEcGCZK2UCRcUhy", "$2b$04$abcdefghijklmnopqrstuuMCu.k1vM/ywQwiONaEn3oEMlZoCVBd6", "$2b$04$abcdefghijklmnopqrstuuBzzIgyKkz7xMWYSzkIjUSnxEQFQ0WNe"]; var k = 0;
    for n, i in [0, 1, 4, 16, 71, 72] { for version in ["2a", "2b", "2y", "2x"] { for mode in 5 {
        var password = str(""); for j in n { password.push(97); }
        var record = str("$"); record.append(version); record.append(records[i][3..]);
        if mode == 1 { record[30] = if record[30] == 65 { 66 } else { 65 }; }
        if mode == 2 { record[7] = 33; } if mode == 3 { record[5] = 51; }
        let rc = crypto_bcrypt::check_digest(password, record, if mode == 4 { 3 } else { 4 });
        let valid = version != "2x" && mode == 0;
        let want = if version == "2x" || mode == 2 || mode == 3 { 1 } else if mode == 4 { 2 } else if mode == 1 { 4 } else { 0 };
        law(k, valid, rc == 0, rc == want && password.len == n && record.len == 60); k += 1;
    } } }
}
