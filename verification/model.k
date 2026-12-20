import std;
import mail_dmarc from "..";

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}

fn main() {
    var idx: i64 = 0;
    let pols = [0, 1, 2, 3];
    for pi in 4 {
        for spf in 2 {
            for dkim in 2 {
                for strict in 2 {
                    let r = mail_dmarc::read_report(pols[pi], strict == 1, "k.io", spf == 1, "sub.k.io", dkim == 1, "k.io");
                    let exp = pols[pi] <= 2;
                    let s_al = spf == 1 && strict == 0;
                    let d_al = dkim == 1;
                    let want_pass = s_al || d_al;
                    let post = if exp {
                        r.rc == 0 && r.dmarc_pass == want_pass && r.disposition == (if want_pass { 0 } else { pols[pi] + 1 })
                    } else {
                        r.rc == 1 && !r.dmarc_pass
                    };
                    law(idx, exp, r.ok, post);
                    idx += 1;
                }
            }
        }
    }
}
