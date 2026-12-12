#![forbid(unsafe_code)]

//! Offline counts of identifiers cited in structured report fields. Never
//! search the raw report, follow links, or copy targets and messages to stdout.
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Clone, clap::Args)]
#[command(group(clap::ArgGroup::new("source").required(true).multiple(true).args(["nuclei", "sarif"])))]
pub(crate) struct Options {
    #[arg(long, value_name = "jsonl")]
    nuclei: Vec<PathBuf>,
    #[arg(long, value_name = "json")]
    sarif: Vec<PathBuf>,
}

#[derive(Deserialize)]
struct Nuclei {
    #[serde(rename = "template-id")]
    template: String,
    info: Info,
}
#[derive(Deserialize)]
struct Info {
    classification: Option<Classification>,
}
#[derive(Deserialize)]
struct Classification {
    #[serde(rename = "cve-id")]
    ids: Option<Ids>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Ids {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Sarif {
    version: String,
    runs: Vec<Run>,
}
#[derive(Deserialize)]
struct Run {
    results: Vec<ReportResult>,
}
#[derive(Deserialize)]
struct ReportResult {
    #[serde(rename = "ruleId")]
    id: Option<String>,
}

fn citation(raw: &str) -> Option<String> {
    let (prefix, rest) = raw.trim().split_once('-')?;
    let (year, number) = rest.split_once('-')?;
    (prefix.eq_ignore_ascii_case("cve")
        && year.len() == 4
        && (4..=12).contains(&number.len())
        && year
            .bytes()
            .chain(number.bytes())
            .all(|b| b.is_ascii_digit()))
    .then(|| format!("cve-{year}-{number}"))
}

#[derive(Default)]
struct Summary {
    records: usize,
    uncited: usize,
    counts: BTreeMap<String, usize>,
}

impl Summary {
    fn add(&mut self, values: impl Iterator<Item = String>) -> Result<()> {
        self.records += 1;
        ensure!(self.records <= 100_000, "too many report records");
        let ids: BTreeSet<_> = values.filter_map(|v| citation(&v)).collect();
        self.uncited += usize::from(ids.is_empty());
        for id in ids {
            *self.counts.entry(id).or_default() += 1;
            ensure!(self.counts.len() <= 10_000, "too many distinct citations");
        }
        Ok(())
    }

    fn nuclei(&mut self, data: &str) -> Result<()> {
        for (i, line) in data.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            ensure!(line.len() <= 1024 * 1024, "nuclei record exceeds 1 mib");
            let row: Nuclei = serde_json::from_str(line)
                .map_err(|_| anyhow::anyhow!("invalid nuclei record on line {}", i + 1))?;
            let ids = match row.info.classification.and_then(|c| c.ids) {
                Some(Ids::Many(list)) => list,
                Some(Ids::One(id)) => vec![id],
                None => vec![],
            };
            self.add(std::iter::once(row.template).chain(ids))?;
        }
        Ok(())
    }

    fn sarif(&mut self, data: &str) -> Result<()> {
        let report: Sarif = serde_json::from_str(data)
            .map_err(|_| anyhow::anyhow!("invalid sarif report or missing results"))?;
        ensure!(report.version == "2.1.0", "expected sarif 2.1.0");
        for result in report.runs.into_iter().flat_map(|run| run.results) {
            self.add(result.id.into_iter())?;
        }
        Ok(())
    }
}

fn read(path: &Path, remaining: &mut u64) -> Result<String> {
    ensure!(
        path.symlink_metadata()?.is_file(),
        "expected a regular report file"
    );
    let input = std::fs::File::open(path)?;
    ensure!(
        input.metadata()?.is_file(),
        "expected a regular report file"
    );
    let mut text = String::new();
    let size = input.take(*remaining + 1).read_to_string(&mut text)? as u64;
    ensure!(size <= *remaining, "combined input exceeds 8 mib");
    *remaining -= size;
    Ok(text)
}

impl Options {
    pub(crate) fn run(self) -> Result<()> {
        ensure!(
            self.nuclei.len() + self.sarif.len() <= 32,
            "expected at most 32 reports"
        );
        let mut summary = Summary::default();
        let mut remaining = 8 * 1024 * 1024;
        for path in self.nuclei {
            summary.nuclei(&read(&path, &mut remaining)?)?;
        }
        for path in self.sarif {
            summary.sarif(&read(&path, &mut remaining)?)?;
        }
        println!(
            "{}",
            serde_json::json!({"records":summary.records,"without_citation":summary.uncited,"unverified_citations":summary.counts})
        );
        Ok(())
    }
}
