namespace mail_dmarc;
import std;
import .internal.mail_dmarc_core;

// Policy: 0=none, 1=quarantine, 2=reject
// Disposition: 0=pass, 1=none, 2=quarantine, 3=reject
struct DmarcVerdict {
    ok:          bool = false,
    rc:          i64  = 0,
    dmarc_pass:  bool = false,
    disposition: i64  = 0,
}

inline fn dmarc_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; }
    if rc == 1 { return "invalid_dmarc_policy_or_from_domain"; }
    return "unknown_dmarc_error";
}

inline fn read_report(
    policy:      i64,
    strict_mode: bool,
    from_domain: const u8[:],
    spf_pass:    bool,
    spf_domain:  const u8[:],
    dkim_pass:   bool,
    dkim_domain: const u8[:],
) -> DmarcVerdict {
    if policy < 0 || policy > 2 || from_domain.len == 0 {
        return DmarcVerdict { ok: false, rc: 1, .. };
    }
    let spf_aligned = spf_pass && mail_dmarc_core::domain_aligned(from_domain, spf_domain, strict_mode);
    let dkim_aligned = dkim_pass && mail_dmarc_core::domain_aligned(from_domain, dkim_domain, strict_mode);
    let passed = spf_aligned || dkim_aligned;
    let disp = if passed { 0 } else { policy + 1 };
    return DmarcVerdict { ok: true, rc: 0, dmarc_pass: passed, disposition: disp };
}
