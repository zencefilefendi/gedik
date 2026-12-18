//! `.gedikignore`: findings a project has looked at and accepted, so that
//! `gedik scan --fail-on` (and the Action) can stay strict for everything
//! else. One rule per line:
//!
//! ```text
//! # id               [package]   [until=YYYY-MM-DD]   # reason
//! CVE-2023-1234      lodash      until=2027-03-01     # only used by the test suite
//! GHSA-abcd-efgh-ijkl                                 # the server never parses YAML
//! ```
//!
//! The id may be the finding's id or any advisory id it carries (a CVE and
//! its GHSA both work). Without a package the rule covers every package the
//! vulnerability hits. A rule past its `until` date stops applying, so an
//! acceptance is reviewed instead of forgotten. Ignored findings stay in
//! the output, marked, and are suppressed (not deleted) in SARIF.

use crate::scan::{norm_name, Finding};
use anyhow::{bail, Result};

#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    pub id: String,
    pub package: Option<String>,
    /// YYYY-MM-DD, the last day the rule applies.
    pub until: Option<String>,
    pub reason: String,
    /// Where it was written, for warnings: "path:line".
    pub at: String,
}

impl Rule {
    pub fn active(&self, today: &str) -> bool {
        self.until.as_deref().is_none_or(|u| today <= u)
    }

    pub fn matches(&self, f: &Finding) -> bool {
        let id_hit = f.vuln.id.eq_ignore_ascii_case(&self.id) || f.advisories.iter().any(|a| a.eq_ignore_ascii_case(&self.id));
        id_hit
            && self
                .package
                .as_deref()
                .is_none_or(|p| norm_name(&f.dep.ecosystem, p) == norm_name(&f.dep.ecosystem, &f.dep.name))
    }
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
        && (1..=12).contains(&s[5..7].parse::<u32>().unwrap_or(0))
        && (1..=31).contains(&s[8..10].parse::<u32>().unwrap_or(0))
}

/// Parse a .gedikignore. A malformed line is an error, not a silent skip:
/// a typo there would otherwise un-ignore (or worse, ignore) the wrong thing.
pub fn parse(path: &str, content: &str) -> Result<Vec<Rule>> {
    let mut out = Vec::new();
    for (n, line) in content.lines().enumerate() {
        let at = format!("{path}:{}", n + 1);
        let (rule, reason) = match line.find('#') {
            Some(i) => (&line[..i], line[i + 1..].trim()),
            None => (line, ""),
        };
        let mut tokens = rule.split_whitespace();
        let Some(id) = tokens.next() else { continue };
        if !id.contains('-') || id.contains('=') {
            bail!("{at}: expected a vulnerability id such as CVE-2024-1234 or GHSA-…, found {id}");
        }
        let (mut package, mut until) = (None, None);
        for t in tokens {
            if let Some(d) = t.strip_prefix("until=") {
                if !is_date(d) {
                    bail!("{at}: until= takes a date as YYYY-MM-DD, found {d}");
                }
                until = Some(d.to_string());
            } else if package.is_none() && !t.contains('=') {
                package = Some(t.to_string()).filter(|p| p != "*");
            } else {
                bail!("{at}: unexpected {t} (a rule is: id [package] [until=YYYY-MM-DD] # reason)");
            }
        }
        out.push(Rule { id: id.to_string(), package, until, reason: reason.to_string(), at });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rules() {
        let r = parse(
            ".gedikignore",
            "# accepted findings\n\nCVE-2023-1234  lodash  until=2027-03-01  # test-only\nGHSA-abcd-efgh-ijkl # never parses YAML\nCVE-2020-1 * until=2026-01-31\n",
        )
        .unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r[0], Rule { id: "CVE-2023-1234".into(), package: Some("lodash".into()), until: Some("2027-03-01".into()), reason: "test-only".into(), at: ".gedikignore:3".into() });
        assert_eq!((r[1].package.as_deref(), r[1].until.as_deref(), r[1].reason.as_str()), (None, None, "never parses YAML"));
        assert_eq!(r[2].package, None);
        assert!(r[0].active("2027-03-01") && !r[0].active("2027-03-02"));
        assert!(r[1].active("2099-12-31"));
    }

    #[test]
    fn rejects_typos() {
        for bad in ["lodash CVE-2023-1", "CVE-2023-1 until=2027-3-1", "CVE-2023-1 until=2027-13-01", "CVE-2023-1 a b", "CVE-2023-1 x=y", "until=2027-01-01"] {
            assert!(parse("f", bad).is_err(), "{bad}");
        }
        let e = parse("p/.gedikignore", "\nCVE-1 until=soon\n").unwrap_err().to_string();
        assert!(e.starts_with("p/.gedikignore:2:"), "{e}");
    }
}
