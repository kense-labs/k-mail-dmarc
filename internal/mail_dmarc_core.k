namespace mail_dmarc_core;
import std;

inline fn _k_sub(b: const u8[:], a: i64, c: i64) -> const u8[:] {
    let lo = if a < 0 { 0 } else if a > b.len { b.len } else { a };
    let hi = if c < lo { lo } else if c > b.len { b.len } else { c };
    return b[lo..hi];
}

inline fn _k_at(b: const u8[:], i: i64) -> u8 {
    return if i >= 0 && i < b.len { b[i] } else { 0 };
}
inline fn domain_aligned(from_dom: const u8[:], auth_dom: const u8[:], strict: bool) -> bool {
    if from_dom.len == 0 || auth_dom.len == 0 { return false; }
    if from_dom == auth_dom { return true; }
    if strict { return false; }
    // Relaxed: auth_dom is subdomain of from_dom or vice versa (org-domain check)
    if auth_dom.len > from_dom.len {
        let off = auth_dom.len - from_dom.len;
        if _k_at(auth_dom[..], off - 1) == 46 && _k_sub(auth_dom[..], off, auth_dom.len) == from_dom { return true; }
    }
    if from_dom.len > auth_dom.len {
        let off = from_dom.len - auth_dom.len;
        if _k_at(from_dom[..], off - 1) == 46 && _k_sub(from_dom[..], off, from_dom.len) == auth_dom { return true; }
    }
    return false;
}
