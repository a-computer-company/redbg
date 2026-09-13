//! Turning mangled symbol names into readable ones.
//!
//! Worth doing well: a listing full of `_ZN4core3fmt9Formatter3pad17h1a2b3c4d5e6f7g8hE` is
//! technically complete and practically unreadable. The original is always kept alongside,
//! because it is what other tools and search engines match on.

/// Best-effort demangling. Returns `None` when the name is already plain.
pub fn demangle(name: &str) -> Option<String> {
    // Try the name as written first. Mach-O prefixes every symbol with an underscore, so a
    // C++ symbol arrives as `__ZN...` there and `_ZN...` in ELF; retrying without one
    // leading underscore covers both without mangling the ELF case, which is what stripping
    // unconditionally would do.
    try_demangle(name).or_else(|| name.strip_prefix('_').and_then(try_demangle))
}

fn try_demangle(name: &str) -> Option<String> {
    if name.starts_with("_Z") {
        // Rust's legacy mangling is a superset of Itanium C++, so try Rust first: it
        // produces better output for Rust symbols and declines cleanly on C++ ones.
        let rust = rustc_demangle::demangle(name).to_string();
        if rust != name {
            return Some(strip_rust_hash(&rust));
        }
        if let Ok(sym) = cpp_demangle::Symbol::new(name.as_bytes())
            && let Ok(text) = sym.demangle()
        {
            return Some(text);
        }
    }

    // Rust's v0 mangling.
    if name.starts_with("_R") {
        let rust = rustc_demangle::demangle(name).to_string();
        if rust != name {
            return Some(strip_rust_hash(&rust));
        }
    }

    None
}

/// Drop the trailing `::h<16 hex digits>` disambiguator from legacy Rust symbols. It is
/// noise in a listing and never what anyone is looking for.
fn strip_rust_hash(name: &str) -> String {
    match name.rsplit_once("::h") {
        Some((head, tail)) if tail.len() == 16 && tail.bytes().all(|b| b.is_ascii_hexdigit()) => {
            head.to_string()
        }
        _ => name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_are_left_alone() {
        assert_eq!(demangle("main"), None);
        assert_eq!(demangle("_main"), None);
        assert_eq!(demangle("check_license"), None);
        assert_eq!(demangle(""), None);
    }

    #[test]
    fn cpp_itanium_names_are_demangled() {
        let out = demangle("_ZN3foo3barEi").unwrap_or_default();
        assert!(out.contains("foo"), "got {out:?}");
        assert!(out.contains("bar"), "got {out:?}");
    }

    #[test]
    fn macho_underscore_prefix_is_handled() {
        // Mach-O adds a leading underscore, so the same symbol arrives as `__ZN...`.
        let out = demangle("__ZN3foo3barEi").unwrap_or_default();
        assert!(out.contains("bar"), "got {out:?}");
    }

    #[test]
    fn rust_hash_suffix_is_stripped() {
        assert_eq!(
            strip_rust_hash("core::fmt::write::h1a2b3c4d5e6f7a8b"),
            "core::fmt::write"
        );
        // Not a hash: leave it alone rather than truncating a real name.
        assert_eq!(strip_rust_hash("foo::bar::hello"), "foo::bar::hello");
        assert_eq!(strip_rust_hash("plain"), "plain");
    }

    #[test]
    fn elf_names_are_not_broken_by_underscore_handling() {
        // ELF has no leading underscore: stripping one unconditionally would turn
        // `_ZN3foo3barEi` into `ZN3foo3barEi` and demangle nothing at all.
        assert!(demangle("_ZN3foo3barEi").is_some());
    }

    #[test]
    fn rust_symbols_demangle_and_lose_their_hash() {
        let out = demangle("_ZN4core3fmt5write17h1a2b3c4d5e6f7a8bE").unwrap_or_default();
        assert!(out.starts_with("core::fmt::write"), "got {out:?}");
        assert!(
            !out.contains("::h1a2b"),
            "hash suffix should be gone, got {out:?}"
        );
    }

    #[test]
    fn garbage_does_not_panic() {
        // Symbol names come straight out of the file and are entirely attacker-controlled.
        for name in [
            "_Z",
            "_ZN",
            "_ZZZZZZ",
            "_R",
            "_RNvC",
            "_Z\u{0}\u{1}",
            "_ZN99999999E",
        ] {
            let _ = demangle(name);
        }
    }
}
