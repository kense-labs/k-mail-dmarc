namespace mail_dmarc_core;
import std;

fn domain_aligned(from_dom: const u8[:], auth_dom: const u8[:], strict: bool) -> bool {
    if from_dom.len == 0 || auth_dom.len == 0 { return false; }
    if from_dom == auth_dom { return true; }
    if strict { return false; }
    // Relaxed: auth_dom is subdomain of from_dom or vice versa (org-domain check)
    if auth_dom.len > from_dom.len {
        let off = auth_dom.len - from_dom.len;
        if auth_dom[off - 1] == 46 && auth_dom[off..] == from_dom { return true; }
    }
    if from_dom.len > auth_dom.len {
        let off = from_dom.len - auth_dom.len;
        if from_dom[off - 1] == 46 && from_dom[off..] == auth_dom { return true; }
    }
    return false;
}
