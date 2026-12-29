//! Debian control files: paragraphs of `Field: value` lines.

/// Calls `visit` for each paragraph. Continuation lines are skipped, because
/// none of the fields we need use them.
pub(crate) fn paragraphs<'a>(input: &'a [u8], mut visit: impl FnMut(&Fields<'a>)) {
    let mut fields = Fields(Vec::new());
    for line in input.split(|c| *c == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.iter().all(|c| matches!(c, b' ' | b'\t')) {
            if !fields.0.is_empty() {
                visit(&fields);
                fields.0.clear();
            }
        } else if !line.starts_with(b" ")
            && !line.starts_with(b"\t")
            && let Some(colon) = line.iter().position(|c| *c == b':')
        {
            let (name, value) = line.split_at(colon);
            fields
                .0
                .push((name, value.get(1..).unwrap_or_default().trim_ascii()));
        }
    }
    if !fields.0.is_empty() {
        visit(&fields);
    }
}

/// The fields of one paragraph.
pub(crate) struct Fields<'a>(Vec<(&'a [u8], &'a [u8])>);

impl<'a> Fields<'a> {
    /// The first field called `name`, which is matched without regard to case.
    /// `None` if it is missing, empty or not UTF-8.
    pub(crate) fn get(&self, name: &str) -> Option<&'a str> {
        let (_, value) = self
            .0
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))?;
        std::str::from_utf8(value).ok().filter(|v| !v.is_empty())
    }
}
