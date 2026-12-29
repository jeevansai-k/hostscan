//! Audit results for people.

use std::cmp::Reverse;
use std::fmt::Write as _;
use std::io::{self, Write};

use hs_audit::{CheckResult, Outcome};

use crate::AuditReport;
use crate::table::{label, line, printable};

/// Writes the report as text: what failed and how to fix it, then what could
/// not be checked.
///
/// # Errors
///
/// Returns an error if `out` cannot be written.
pub fn render(report: &AuditReport, out: &mut dyn Write) -> io::Result<()> {
    let mut text = format!("System    {}\n\n", line(&report.os.name));
    let mut failed: Vec<(&CheckResult, &String)> = Vec::new();
    let mut unknown = Vec::new();
    let (mut passed, mut not_applicable) = (0, 0);
    for result in &report.results {
        match &result.outcome {
            Outcome::Fail(found) => failed.push((result, found)),
            Outcome::NotAssessed(reason) => unknown.push((result, reason)),
            Outcome::Pass(_) => passed += 1,
            Outcome::NotApplicable(_) => not_applicable += 1,
        }
    }
    failed.sort_by_key(|(result, _)| Reverse(result.severity));

    if !failed.is_empty() {
        text.push_str("FAILED\n");
    }
    for (result, found) in &failed {
        let severity = label(Some(result.severity));
        let _ = writeln!(
            text,
            "  [{severity}] {} ({})",
            line(&result.title),
            line(&result.id)
        );
        let _ = writeln!(text, "      Found  {}", line(found));
        let _ = writeln!(text, "      Why    {}", line(&result.rationale));
        let _ = writeln!(text, "      Fix    {}\n", line(&result.remediation));
    }
    if !unknown.is_empty() {
        text.push_str("NOT CHECKED (this does not mean they are safe)\n");
        for (result, reason) in &unknown {
            let _ = writeln!(text, "  {}: {}", line(&result.id), line(reason));
        }
        text.push('\n');
    }
    let _ = writeln!(
        text,
        "{} failed, {passed} passed, {} not checked, {not_applicable} not applicable",
        failed.len(),
        unknown.len()
    );
    out.write_all(printable(&text).as_bytes())
}

#[cfg(test)]
mod tests {
    use hs_types::{Os, Rating};

    use super::*;

    #[test]
    fn shows_failures_first() {
        let result = |id: &str, severity, outcome| CheckResult {
            id: id.to_owned(),
            revision: 1,
            title: format!("Title of {id}"),
            severity,
            outcome,
            rationale: "Because.".to_owned(),
            remediation: "Fix it.".to_owned(),
        };
        let results = vec![
            result("a", Rating::Low, Outcome::Fail("x\u{1b}[2J\ny".to_owned())),
            result("b", Rating::High, Outcome::Pass("fine".to_owned())),
            result("c", Rating::High, Outcome::Fail("bad".to_owned())),
            result(
                "d",
                Rating::High,
                Outcome::NotAssessed("needs root".to_owned()),
            ),
        ];
        let os = Os {
            name: "Test".to_owned(),
            ..Os::default()
        };
        let mut out = Vec::new();
        render(&AuditReport::new(os, results), &mut out).unwrap();
        let expected = "\
System    Test

FAILED
  [high] Title of c (c)
      Found  bad
      Why    Because.
      Fix    Fix it.

  [low] Title of a (a)
      Found  x\u{fffd}[2J\u{fffd}y
      Why    Because.
      Fix    Fix it.

NOT CHECKED (this does not mean they are safe)
  d: needs root

2 failed, 1 passed, 1 not checked, 0 not applicable
";
        assert_eq!(String::from_utf8(out).unwrap(), expected);
    }
}
