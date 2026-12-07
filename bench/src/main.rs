//! Prints criterion's results as one Markdown table per benchmark group.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

const RUSTCRYPTO: &str = "rustcrypto";
const AWS_LC_RS: &str = "aws-lc-rs";
const RING: &str = "ring";
const GRAVIOLA: &str = "graviola";
const COLUMNS: [&str; 5] = [RUSTCRYPTO, AWS_LC_RS, RING, GRAVIOLA, "libcrux-ml-kem"];

// The input size in bytes, or zero, and the label.
type Case = (u64, String);

// Median nanoseconds by group, case and implementation.
type Results = BTreeMap<String, BTreeMap<Case, BTreeMap<&'static str, f64>>>;

fn main() -> Result<(), Box<dyn Error>> {
    let dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "target/criterion".to_owned());
    let mut results = Results::new();
    for file in find_benchmarks(Path::new(&dir))? {
        read_benchmark(&file, &mut results)?;
    }
    if results.is_empty() {
        return Err(format!("no criterion results under {dir}").into());
    }
    print!("{}", render(&results));
    Ok(())
}

fn find_benchmarks(dir: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).map_err(|err| format!("{}: {err}", dir.display()))? {
            let path = entry?.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.ends_with("new/benchmark.json") {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

fn read_benchmark(file: &Path, results: &mut Results) -> Result<(), Box<dyn Error>> {
    let read = |path: &Path| -> Result<Value, Box<dyn Error>> {
        let value = serde_json::from_slice(&fs::read(path)?)
            .map_err(|err| format!("{}: {err}", path.display()))?;
        Ok(value)
    };
    let benchmark = read(file)?;
    let estimates = read(&file.with_file_name("estimates.json"))?;
    let median = estimates["median"]["point_estimate"]
        .as_f64()
        .ok_or_else(|| format!("{}: no median next to it", file.display()))?;

    // `Criterion::bench_function` stores "group/function" as the group and no function.
    let group_id = benchmark["group_id"].as_str().unwrap_or_default();
    let (group, function) = match benchmark["function_id"].as_str() {
        Some(function) => (group_id, function),
        None => group_id
            .rsplit_once('/')
            .ok_or_else(|| format!("{}: no implementation in the id", file.display()))?,
    };
    let column = column(function)
        .ok_or_else(|| format!("{}: unknown implementation {function}", file.display()))?;
    let label = benchmark["value_str"].as_str().unwrap_or_default();
    let bytes = benchmark["throughput"]["Bytes"].as_u64().unwrap_or(0);

    results
        .entry(group.to_owned())
        .or_default()
        .entry((bytes, label.to_owned()))
        .or_default()
        .insert(column, median);
    Ok(())
}

fn column(function: &str) -> Option<&'static str> {
    // graviola's benches label the RustCrypto case by crate in some groups.
    let function = match function {
        "dalek" | "p256-rustcrypto" | "p384-rustcrypto" => RUSTCRYPTO,
        other => other,
    };
    COLUMNS.into_iter().find(|column| *column == function)
}

fn render(results: &Results) -> String {
    let mut out = String::new();
    for (group, cases) in results {
        let columns: Vec<&str> = COLUMNS
            .into_iter()
            .filter(|column| cases.values().any(|case| case.contains_key(column)))
            .collect();
        let ratios: Vec<&str> = [AWS_LC_RS, RING, GRAVIOLA]
            .into_iter()
            .filter(|column| columns.contains(&RUSTCRYPTO) && columns.contains(column))
            .collect();

        let _ = write!(out, "### {group}\n\n| case |");
        for column in &columns {
            let _ = write!(out, " {column} |");
        }
        for base in &ratios {
            let _ = write!(out, " {RUSTCRYPTO} / {base} |");
        }
        let _ = write!(out, "\n|---|");
        for _ in columns.iter().chain(&ratios) {
            let _ = write!(out, "---:|");
        }
        out.push('\n');

        for ((_, label), case) in cases {
            let _ = write!(out, "| {label} |");
            for column in &columns {
                match case.get(column) {
                    Some(ns) => {
                        let _ = write!(out, " {} |", format_time(*ns));
                    }
                    None => out.push_str(" |"),
                }
            }
            for base in &ratios {
                match (case.get(RUSTCRYPTO), case.get(base)) {
                    (Some(ours), Some(theirs)) => {
                        let _ = write!(out, " {:.2} |", ours / theirs);
                    }
                    _ => out.push_str(" |"),
                }
            }
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

fn format_time(ns: f64) -> String {
    if ns >= 1e6 {
        format!("{:.3} ms", ns / 1e6)
    } else if ns >= 1e3 {
        format!("{:.2} us", ns / 1e3)
    } else {
        format!("{ns:.1} ns")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_results(cases: &[(&str, u64, &str, &str, f64)]) -> Results {
        let mut results = Results::new();
        for &(group, bytes, label, function, ns) in cases {
            results
                .entry(group.to_owned())
                .or_default()
                .entry((bytes, label.to_owned()))
                .or_default()
                .insert(column(function).unwrap(), ns);
        }
        results
    }

    #[test]
    fn ratio_is_rustcrypto_time_over_the_other_time() {
        let results = setup_results(&[
            ("x25519-ecdh", 0, "", "dalek", 3000.0),
            ("x25519-ecdh", 0, "", "aws-lc-rs", 2000.0),
            ("x25519-ecdh", 0, "", "ring", 4000.0),
            ("x25519-ecdh", 0, "", "graviola", 6000.0),
        ]);
        let table = render(&results);
        assert!(
            table.contains("|  | 3.00 us | 2.00 us | 4.00 us | 6.00 us | 1.50 | 0.75 | 0.50 |")
        );
    }

    #[test]
    fn cases_are_ordered_by_input_size() {
        let results = setup_results(&[
            ("sha256", 8192, "8KB", "rustcrypto", 1.0),
            ("sha256", 32, "32B", "rustcrypto", 1.0),
        ]);
        let table = render(&results);
        assert!(table.find("| 32B |").unwrap() < table.find("| 8KB |").unwrap());
    }

    #[test]
    fn missing_implementation_leaves_its_cells_empty() {
        let results = setup_results(&[
            ("mlkem768-keygen", 0, "", "rustcrypto", 10.0),
            ("mlkem768-keygen", 0, "", "aws-lc-rs", 10.0),
            ("mlkem768-keygen", 0, "a", "rustcrypto", 10.0),
        ]);
        let table = render(&results);
        assert!(table.contains("| a | 10.0 ns | | |"));
        assert!(!table.contains("graviola"));
    }

    #[test]
    fn unknown_implementation_has_no_column() {
        assert_eq!(column("openssl"), None);
    }
}
