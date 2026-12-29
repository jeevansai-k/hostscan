//! Downloads the CISA catalog of exploited vulnerabilities and EPSS scores.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::read::GzDecoder;
use hs_vulndb::{SIGNALS_FILE, Signals, SignalsMeta};
use serde::Deserialize;
use tempfile::NamedTempFile;
use ureq::Agent;

use crate::{FeedError, install, now};

const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
const MAX_SIZE: u64 = 256 << 20;
/// Both sources only grow. Fewer entries mean a damaged file.
const MIN_KEV: usize = 1_000;
const MIN_EPSS: usize = 200_000;

/// Files to read instead of downloading, for machines without internet access.
#[derive(Debug, Clone, Default)]
pub struct SignalFiles {
    /// `known_exploited_vulnerabilities.json` from CISA.
    pub kev: Option<PathBuf>,
    /// `epss_scores-current.csv.gz` from FIRST.
    pub epss: Option<PathBuf>,
}

/// Updates KEV and EPSS in `dir`. Returns a description of the versions.
///
/// # Errors
///
/// Returns an error if either source cannot be read or looks wrong. The
/// previous data is kept in that case.
pub fn update_signals(dir: &Path, files: &SignalFiles) -> Result<String, FeedError> {
    let kev = parse_kev(&load(files.kev.as_deref(), KEV_URL)?)?;
    let epss = parse_epss(&load(files.epss.as_deref(), EPSS_URL)?)?;
    if kev.entries.len() < MIN_KEV || epss.entries.len() < MIN_EPSS {
        return Err(FeedError::Invalid(format!(
            "only {} KEV and {} EPSS entries",
            kev.entries.len(),
            epss.entries.len()
        )));
    }
    let meta = SignalsMeta {
        checked_at: now(),
        epss_version: epss.version,
        kev_version: kev.version,
    };
    fs::create_dir_all(dir)?;
    let new = NamedTempFile::new_in(dir)?;
    Signals::create(new.path(), &meta, &epss.entries, &kev.entries)?;
    install(new, &dir.join(SIGNALS_FILE))?;
    Ok(format!(
        "{} exploited vulnerabilities (KEV {}), {} EPSS scores ({})",
        kev.entries.len(),
        meta.kev_version,
        epss.entries.len(),
        meta.epss_version
    ))
}

fn load(file: Option<&Path>, url: &str) -> Result<Vec<u8>, FeedError> {
    if let Some(path) = file {
        let mut content = Vec::new();
        fs::File::open(path)?
            .take(MAX_SIZE)
            .read_to_end(&mut content)?;
        return Ok(content);
    }
    let agent: Agent = Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(300)))
        .user_agent("hostscan-db")
        .build()
        .into();
    let failed = |error: ureq::Error| FeedError::Download(format!("{url}: {error}"));
    let mut response = agent.get(url).call().map_err(failed)?;
    response
        .body_mut()
        .with_config()
        .limit(MAX_SIZE)
        .read_to_vec()
        .map_err(failed)
}

#[derive(Debug)]
struct Source<T> {
    version: String,
    entries: Vec<(String, T)>,
}

fn parse_kev(json: &[u8]) -> Result<Source<String>, FeedError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Catalog {
        catalog_version: String,
        vulnerabilities: Vec<Entry>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Entry {
        #[serde(rename = "cveID")]
        cve: String,
        date_added: String,
    }
    let catalog: Catalog = serde_json::from_slice(json)
        .map_err(|error| FeedError::Invalid(format!("KEV: {error}")))?;
    Ok(Source {
        version: catalog.catalog_version,
        entries: catalog
            .vulnerabilities
            .into_iter()
            .map(|e| (e.cve, e.date_added))
            .collect(),
    })
}

/// The file starts with `#model_version:v2026.06.15,score_date:…` and a header.
fn parse_epss(gzip: &[u8]) -> Result<Source<f64>, FeedError> {
    let mut text = String::new();
    GzDecoder::new(gzip)
        .take(MAX_SIZE)
        .read_to_string(&mut text)?;
    let invalid = |line: &str| FeedError::Invalid(format!("EPSS: unexpected line {line:?}"));
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    let version = first.strip_prefix('#').ok_or_else(|| invalid(first))?;
    let header = lines.next().unwrap_or_default();
    if !header.starts_with("cve,epss,") {
        return Err(invalid(header));
    }
    let mut entries = Vec::new();
    for line in lines {
        let mut fields = line.split(',');
        let entry = fields
            .next()
            .zip(fields.next().and_then(|score| score.parse::<f64>().ok()));
        let (cve, score) = entry
            .filter(|(cve, score)| cve.starts_with("CVE-") && (0.0..=1.0).contains(score))
            .ok_or_else(|| invalid(line))?;
        entries.push((cve.to_owned(), score));
    }
    Ok(Source {
        version: version.to_owned(),
        entries,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    fn gzip(text: &str) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(text.as_bytes()).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn reads_epss() {
        let text = "#model_version:v2026.06.15,score_date:2026-12-27T12:00:20Z\ncve,epss,percentile\nCVE-1999-0001,0.04753,0.92357\n";
        let epss = parse_epss(&gzip(text)).unwrap();
        assert_eq!(
            epss.version,
            "model_version:v2026.06.15,score_date:2026-12-27T12:00:20Z"
        );
        assert_eq!(epss.entries, [("CVE-1999-0001".to_owned(), 0.04753)]);
        for bad in [
            "",
            "cve,epss,percentile\n",
            "#v\ncve,epss,percentile\nCVE-1,2.0,0\n",
            "#v\ncve,epss,percentile\nCVE-1\n",
            "#v\ncve,epss,percentile\nCVE-1,NaN,0\n",
        ] {
            assert!(parse_epss(&gzip(bad)).is_err(), "{bad:?}");
        }
        assert!(parse_epss(b"not gzip").is_err());
    }

    #[test]
    fn reads_kev() {
        let json = r#"{"catalogVersion":"2026.12.23","count":1,"vulnerabilities":[{"cveID":"CVE-2024-1086","dateAdded":"2024-05-30","product":"Kernel"}]}"#;
        let kev = parse_kev(json.as_bytes()).unwrap();
        assert_eq!(kev.version, "2026.12.23");
        assert_eq!(
            kev.entries,
            [("CVE-2024-1086".to_owned(), "2024-05-30".to_owned())]
        );
        assert!(parse_kev(b"{}").is_err());
    }

    #[test]
    fn a_small_file_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (kev, epss) = (dir.path().join("kev"), dir.path().join("epss"));
        fs::write(&kev, r#"{"catalogVersion":"1","vulnerabilities":[]}"#).unwrap();
        fs::write(&epss, gzip("#v\ncve,epss,percentile\n")).unwrap();
        let files = SignalFiles {
            kev: Some(kev),
            epss: Some(epss),
        };
        let error = update_signals(dir.path(), &files).unwrap_err();
        assert!(error.to_string().contains("only 0 KEV"), "{error}");
        assert!(!dir.path().join(SIGNALS_FILE).exists());
    }
}
