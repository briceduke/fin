//! Parity with tshark 4.6.9 over a corpus: for each field, the share of
//! tshark's values fin prints, and any output that breaks the diff rules.
//!
//! fin-parity --fin <fin> [--tshark <tshark>] [--field <f>]... [--files] <path>...

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use harness::{run_pair, score, Score};

const FIELDS: [&str; 3] = [
    "ip.src",
    "tls.handshake.extensions_server_name",
    "http.host",
];
const THREADS: usize = 8;

struct Args {
    tshark: PathBuf,
    fin: PathBuf,
    fields: Vec<String>,
    per_file: bool,
    paths: Vec<PathBuf>,
}

fn main() -> ExitCode {
    let args = match parse(env::args_os().skip(1)) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let scratch = env::temp_dir().join(format!("fin-parity-{}", std::process::id()));
    fs::create_dir_all(&scratch).expect("scratch dir");
    let mut files = Vec::new();
    for path in &args.paths {
        collect(path, &mut files);
    }
    files.sort();
    let gz = files.iter().filter(|f| is_gz(f)).count();
    let results = run_all(&args, &files, &scratch);
    let _ = fs::remove_dir_all(&scratch);
    report(&args, &results, files.len(), gz)
}

/// Per field, per file scores. Files tshark prints no rows for are skipped.
type Results = BTreeMap<String, Vec<(PathBuf, Score)>>;

fn run_all(args: &Args, files: &[PathBuf], scratch: &Path) -> Results {
    let next = AtomicUsize::new(0);
    let out = Mutex::new(Results::new());
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(file) = files.get(i) else {
                    return;
                };
                let input = match unpack(file, scratch, i) {
                    Some(input) => input,
                    None => continue,
                };
                for field in &args.fields {
                    let tool_args: Vec<OsString> = vec![
                        "-r".into(),
                        input.clone().into(),
                        "-n".into(),
                        "-T".into(),
                        "fields".into(),
                        "-e".into(),
                        field.into(),
                    ];
                    let Ok(output) = run_pair(&args.tshark, &args.fin, &tool_args) else {
                        continue;
                    };
                    let s = score(&output);
                    if s.frames == 0 {
                        continue;
                    }
                    let mut map = out.lock().unwrap();
                    map.entry(field.clone())
                        .or_default()
                        .push((file.clone(), s));
                }
            });
        }
    });
    out.into_inner().unwrap()
}

fn report(args: &Args, results: &Results, found: usize, gz: usize) -> ExitCode {
    println!("{found} files found, {gz} gzip (unpacked first: fin does not read gzip)\n");
    println!(
        "| Field | Files | Unread | Frames | Exact | Counted | tshark values | fin values | Recall | Violations |"
    );
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    let mut all = Score::default();
    let mut violations = 0;
    for field in &args.fields {
        let mut total = Score::default();
        for (_, s) in results.get(field).map(Vec::as_slice).unwrap_or(&[]) {
            total.add(s);
        }
        all.add(&total);
        violations += total.violations;
        row(field, &total);
    }
    row("**all fields**", &all);
    if args.per_file {
        for field in &args.fields {
            println!("\n### {field}: files by missed values\n");
            let mut files: Vec<_> = results.get(field).cloned().unwrap_or_default();
            files.sort_by_key(|(_, s)| {
                std::cmp::Reverse(s.tshark_values - s.fin_values.min(s.tshark_values))
            });
            for (path, s) in files
                .iter()
                .filter(|(_, s)| s.tshark_values > 0 || s.violations > 0)
            {
                println!(
                    "- {}: {}/{} values ({:.1}%), {} counted{}{}",
                    path.display(),
                    s.fin_values,
                    s.tshark_values,
                    100.0 * s.recall(),
                    s.counted_frames,
                    if s.unread > 0 { ", unread" } else { "" },
                    if s.violations > 0 {
                        format!(", {} VIOLATIONS", s.violations)
                    } else {
                        String::new()
                    },
                );
            }
        }
    }
    if violations > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn row(name: &str, s: &Score) {
    println!(
        "| {name} | {} | {} | {} | {:.1}% | {} | {} | {} | {:.1}% | {} |",
        s.files,
        s.unread,
        s.frames,
        100.0 * s.exact(),
        s.counted_frames,
        s.tshark_values,
        s.fin_values,
        100.0 * s.recall(),
        s.violations
    );
}

fn is_gz(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "gz")
}

/// The capture to hand both tools: a gzip file is unpacked into `scratch`.
fn unpack(file: &Path, scratch: &Path, i: usize) -> Option<PathBuf> {
    if !is_gz(file) {
        return Some(file.to_path_buf());
    }
    let out = Command::new("gzip").arg("-dc").arg(file).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let path = scratch.join(format!("{i}-{}", file.file_stem()?.to_string_lossy()));
    fs::write(&path, out.stdout).ok()?;
    Some(path)
}

fn collect(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            collect(&entry.path(), out);
        }
    } else if path.is_file() {
        out.push(path.to_path_buf());
    }
}

fn parse(mut raw: impl Iterator<Item = OsString>) -> Result<Args, String> {
    let mut args = Args {
        tshark: PathBuf::from("tshark"),
        fin: PathBuf::new(),
        fields: Vec::new(),
        per_file: false,
        paths: Vec::new(),
    };
    while let Some(arg) = raw.next() {
        match arg.to_str() {
            Some("--tshark") => args.tshark = raw.next().ok_or_else(usage)?.into(),
            Some("--fin") => args.fin = raw.next().ok_or_else(usage)?.into(),
            Some("--field") => args.fields.push(
                raw.next()
                    .ok_or_else(usage)?
                    .into_string()
                    .map_err(|_| usage())?,
            ),
            Some("--files") => args.per_file = true,
            _ => args.paths.push(arg.into()),
        }
    }
    if args.fin.as_os_str().is_empty() || args.paths.is_empty() {
        return Err(usage());
    }
    if args.fields.is_empty() {
        args.fields = FIELDS.iter().map(|f| f.to_string()).collect();
    }
    Ok(args)
}

fn usage() -> String {
    "fin-parity --fin <fin> [--tshark <tshark>] [--field <f>]... [--files] <path>...".to_string()
}
