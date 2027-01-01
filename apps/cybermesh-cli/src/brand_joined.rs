//! Brand names joined to other words, which the engine does not look for: short brands
//! (`asdalogin.net` for `asda`) and misspelled longer ones (`apypallogin.net` for `paypal`).
//!
//! The engine compares whole words between dots and hyphens. It looks inside a word only for
//! tokens of 6 or more characters, spelled exactly, because a short token is part of many
//! ordinary words (`ing` in `banking`). Here the rest of the word decides: it has to be made of
//! words that phishing pages put next to a brand. The rules and word lists were chosen on
//! phishing names and ordinary domains; docs/brand-watch.md gives the measurements.
//!
//! Misspellings of tokens shorter than 6 characters are left out on purpose, except digits for
//! letters: one letter away from `apple` or `citi` are `ample` and `city`.

use cybermesh_analysis::features::{HostParts, deleet, edit_distance};

/// How a brand token appears in a joined word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Joined {
    /// Spelled exactly.
    Exact,
    /// Misspelled.
    NearMiss,
}

/// Words that can make up the rest of a joined word. Digits can stand between them.
const WORDS: &[&str] = &[
    "access",
    "account",
    "accounts",
    "active",
    "admin",
    "alert",
    "alerts",
    "app",
    "assist",
    "auth",
    "authentication",
    "bank",
    "banking",
    "billing",
    "bonus",
    "buscar",
    "card",
    "cards",
    "care",
    "case",
    "center",
    "centre",
    "chat",
    "check",
    "claim",
    "client",
    "cliente",
    "clientes",
    "clients",
    "cloud",
    "code",
    "confirm",
    "confirmation",
    "connect",
    "conta",
    "contact",
    "credit",
    "cuenta",
    "customer",
    "customers",
    "delivery",
    "desk",
    "device",
    "direct",
    "dispositivo",
    "document",
    "documents",
    "ebanking",
    "email",
    "express",
    "find",
    "gift",
    "global",
    "group",
    "help",
    "helpdesk",
    "home",
    "id",
    "info",
    "invoice",
    "kunden",
    "live",
    "locate",
    "login",
    "logon",
    "mail",
    "mapa",
    "maps",
    "message",
    "mobile",
    "my",
    "net",
    "notice",
    "notification",
    "office",
    "official",
    "online",
    "order",
    "orders",
    "package",
    "paket",
    "parcel",
    "pay",
    "payment",
    "payments",
    "portal",
    "post",
    "premium",
    "recover",
    "recovery",
    "redeliver",
    "refund",
    "refunds",
    "register",
    "reset",
    "reward",
    "rewards",
    "safe",
    "secure",
    "secured",
    "security",
    "seguridad",
    "seguro",
    "service",
    "services",
    "servicio",
    "servizio",
    "sign",
    "signin",
    "sms",
    "soporte",
    "store",
    "suporte",
    "support",
    "suspend",
    "suspended",
    "team",
    "token",
    "track",
    "tracking",
    "unlock",
    "update",
    "updates",
    "user",
    "validate",
    "validation",
    "verification",
    "verified",
    "verify",
    "wallet",
    "web",
    "www",
];

/// For tokens of 4 and 5 characters one of these at either end of the rest is enough, whatever
/// else it holds (`metamasskeeilogin`).
const STRONG: &[&str] = &[
    "account",
    "appeal",
    "authen",
    "business",
    "confirm",
    "helpcenter",
    "helpdesk",
    "login",
    "logon",
    "password",
    "recover",
    "refund",
    "secure",
    "security",
    "signin",
    "signon",
    "soporte",
    "suport",
    "support",
    "suspend",
    "unlock",
    "update",
    "verif",
    "wallet",
];

/// Tokens of 3 characters that are also word endings count only at the start of a word
/// (`ingbank`, not `banking`).
const ENDINGS: &[&str] = &[
    "age", "ant", "ate", "ent", "ers", "ery", "ess", "est", "ful", "ies", "ing", "ion", "ish",
    "ism", "ist", "ity", "ive", "ons", "ure",
];

/// Tokens from this length on are found inside a word by the engine.
const LONG: usize = 6;

/// Whether `s` is only [`WORDS`] and digits (or empty), and if so whether it has a word.
fn made_of_words(s: &str) -> Option<bool> {
    let b = s.as_bytes();
    // reached[i]: b[..i] is words and digits; the value says whether a word is among them.
    let mut reached = vec![None; b.len() + 1];
    reached[0] = Some(false);
    for i in 0..b.len() {
        let Some(word) = reached[i] else { continue };
        if b[i].is_ascii_digit() {
            reached[i + 1] = Some(word || reached[i + 1] == Some(true));
        }
        for w in WORDS {
            if b[i..].starts_with(w.as_bytes()) {
                reached[i + w.len()] = Some(true);
            }
        }
    }
    reached[b.len()]
}

/// A token of 3 to 5 characters in `word`.
fn short_token(word: &str, token: &str) -> Option<Joined> {
    let ending = token.len() == 3 && ENDINGS.contains(&token);
    let strong = |rest: &str| {
        token.len() >= 4
            && STRONG
                .iter()
                .any(|w| rest.starts_with(w) || rest.ends_with(w))
    };
    let mut near_miss = None;
    for (start, end) in windows(word, token.len()..=token.len() + 1) {
        let (before, part, after) = (&word[..start], &word[start..end], &word[end..]);
        if ending && !before.is_empty() {
            break;
        }
        let exact = part == token;
        if !exact && deleet(part) != token {
            continue;
        }
        let found = match (made_of_words(before), made_of_words(after)) {
            // `asda24`: digits alone are enough after the exact token, not before it.
            (Some(a), Some(b)) => a || b || (exact && before.is_empty() && !after.is_empty()),
            _ => false,
        };
        let found = found
            || (exact
                && ((before.is_empty() && strong(after)) || (after.is_empty() && strong(before))));
        if found && exact {
            return Some(Joined::Exact);
        }
        if found {
            near_miss = Some(Joined::NearMiss);
        }
    }
    near_miss
}

/// A misspelled token of 6 or more characters in `word`.
fn long_token(word: &str, token: &str) -> Option<Joined> {
    let n = token.len();
    let most = if n >= 9 { 2 } else { 1 };
    // Few starts have only words before them, so that is checked first.
    for start in 0..(word.len() + 1).saturating_sub(n - most) {
        let Some(before) = made_of_words(&word[..start]) else {
            continue;
        };
        for end in (start + n - most..=start + n + 2).take_while(|e| *e <= word.len()) {
            let part = &word[start..end];
            // A piece of the token is usually an ordinary word, as in the engine.
            if !token.contains(part)
                && (deleet(part) == token || (1..=most).contains(&edit_distance(part, token)))
                && made_of_words(&word[end..]).is_some_and(|after| before || after)
            {
                return Some(Joined::NearMiss);
            }
        }
    }
    None
}

/// Every start and end in `word` with a length in `lengths`.
fn windows(
    word: &str,
    lengths: std::ops::RangeInclusive<usize>,
) -> impl Iterator<Item = (usize, usize)> {
    let n = word.len();
    (0..n).flat_map(move |i| {
        lengths
            .clone()
            .map(move |l| (i, i + l))
            .filter(move |r| r.1 <= n)
    })
}

/// Whether a label of the name joins one of `tokens` to such words, in one word between hyphens.
pub(crate) fn joined(p: &HostParts<'_>, tokens: &[String]) -> Option<Joined> {
    let mut near_miss = None;
    for word in p
        .subdomain_labels
        .iter()
        .chain(std::iter::once(&p.registrable_label))
        // Internationalised labels are compared by the engine, in their decoded form.
        .filter(|l| !l.starts_with("xn--") && l.is_ascii())
        .flat_map(|l| l.split('-'))
    {
        for t in tokens {
            let found = if t.len() >= LONG {
                long_token(word, t)
            } else {
                short_token(word, t)
            };
            match found {
                Some(Joined::Exact) => return found,
                Some(Joined::NearMiss) => near_miss = found,
                None => {}
            }
        }
    }
    near_miss
}

#[cfg(test)]
mod tests {
    use cybermesh_analysis::features::host_parts;

    use super::*;

    fn look(token: &str, name: &str) -> Option<Joined> {
        joined(&host_parts(name).unwrap(), &[token.to_owned()])
    }

    #[test]
    fn short_brands_joined_to_words_are_found() {
        for (t, n) in [
            ("asda", "asdalogin.net"),
            ("asda", "myasda.net"),
            ("asda", "secure.helpasdasupport.net"),
            ("asda", "x1-asdaonline24.net"),
            ("asda", "asda24.net"),
            ("ing", "ingbanklogin.net"),
            ("dhl", "expressdhl.net"),
            // Something else in between, but a strong word at the end.
            ("asda", "asdaxqkeelogin.net"),
            ("asda", "verifyxqasda.net"),
        ] {
            assert_eq!(look(t, n), Some(Joined::Exact), "{t} {n}");
        }
        assert_eq!(look("asda", "a5dalogin.net"), Some(Joined::NearMiss));
    }

    #[test]
    fn short_brands_inside_ordinary_words_stay_quiet() {
        for (t, n) in [
            ("ing", "banking.net"),
            ("ing", "tracking-service.net"),
            ("ing", "onlinebankinghelp.net"),
            ("ing", "king.net"),
            ("citi", "citizen.net"),
            ("citi", "citizensenergygroup.net"),
            ("visa", "visartscenter.org"),
            ("asda", "xqasdaxq.net"),
            // Digits before the token, and a token alone: nothing is joined to it.
            ("asda", "24asda.net"),
            ("asda", "asda.net"),
            // Misspellings of short brands are ordinary words too often.
            ("apple", "applylogin.net"),
            ("citi", "cityonline.net"),
            // Three characters need the rest to be known words.
            ("dhl", "dhlxqlogin.net"),
        ] {
            assert_eq!(look(t, n), None, "{t} {n}");
        }
    }

    #[test]
    fn misspelled_long_brands_joined_to_words_are_found() {
        for (t, n) in [
            ("paypal", "apypallogin.net"),
            ("paypal", "secure.verifypayplaccount.net"),
            ("paypal", "p4ypallogin.net"),
            ("santander", "onlinesantadnre.net"),
        ] {
            assert_eq!(look(t, n), Some(Joined::NearMiss), "{t} {n}");
        }
        for (t, n) in [
            // No word joined to it, unknown letters joined to it, two edits in a token of 6.
            ("paypal", "apypal.net"),
            ("paypal", "xqapypalxq.net"),
            ("paypal", "apyplalogin.net"),
            // A piece of the token.
            ("icloud", "cloudlogin.net"),
        ] {
            assert_eq!(look(t, n), None, "{t} {n}");
        }
    }

    #[test]
    fn odd_names_do_not_panic() {
        for n in ["xn--bcher-kva.net", "-.net", "a--b.net", "1.2.net"] {
            let _ = host_parts(n).map(|p| joined(&p, &["ing".into(), "paypal".into()]));
        }
        let long = format!("{}.net", "login".repeat(12));
        assert_eq!(look("paypal", &long), None);
    }
}
