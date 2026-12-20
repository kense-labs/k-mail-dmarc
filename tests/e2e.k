import std;
import mail_dmarc from "..";

fn main() {
    // 01: either aligned SPF or aligned DKIM passes DMARC
    let r1 = mail_dmarc::read_report(2, false, "kense.dev", true, "mail.kense.dev", false, "other.io");
    assert(r1.ok && r1.dmarc_pass && r1.disposition == 0);
    let r2 = mail_dmarc::read_report(2, true, "kense.dev", true, "mail.kense.dev", false, "other.io");
    assert(r2.ok && !r2.dmarc_pass && r2.disposition == 3);

    // 02: diagnostics for invalid policy and empty from domain
    let e1 = mail_dmarc::read_report(5, false, "kense.dev", true, "kense.dev", true, "kense.dev");
    assert(!e1.ok && e1.rc == 1 && mail_dmarc::dmarc_diagnostic(e1.rc) == "invalid_dmarc_policy_or_from_domain");
    let e2 = mail_dmarc::read_report(1, false, "", true, "kense.dev", true, "kense.dev");
    assert(!e2.ok && e2.rc == 1);

    // 03: quarantine disposition on fail
    let r3 = mail_dmarc::read_report(1, false, "kense.dev", false, "kense.dev", false, "kense.dev");
    assert(r3.ok && !r3.dmarc_pass && r3.disposition == 2);
    // diagnostic coverage
    assert(mail_dmarc::dmarc_diagnostic(0) == "ok");
    assert(mail_dmarc::dmarc_diagnostic(1) == "invalid_dmarc_policy_or_from_domain");
    assert(mail_dmarc::dmarc_diagnostic(99) == "unknown_dmarc_error");
    assert(mail_dmarc::dmarc_diagnostic(-1) == "unknown_dmarc_error");
    // edge coverage
    let r4 = mail_dmarc::read_report(2, false, "sub.kense.dev", true, "kense.dev", false, "other.io");
    assert(r4.ok && r4.dmarc_pass && r4.disposition == 0);
    let r5 = mail_dmarc::read_report(2, false, "kense.dev", true, "other.io", false, "other.io");
    assert(r5.ok && !r5.dmarc_pass && r5.disposition == 3);
    print("E2E OK");
}
