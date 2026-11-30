//! Parity score for one tshark/fin pair: how much of tshark's output fin
//! reproduces, and whether anything fin printed is wrong.

use crate::diff::{check_pair, columns, counted_frames, rows, values, PairOutput};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Score {
    pub files: u64,
    /// Files where the row counts differ, such as a format fin cannot read.
    /// Every tshark value there is a miss.
    pub unread: u64,
    pub frames: u64,
    /// Frames whose fin row equals the tshark row, blank rows included.
    pub exact_frames: u64,
    pub counted_frames: u64,
    /// Non-empty values tshark printed.
    pub tshark_values: u64,
    /// Values fin printed. With no violations each is a tshark value.
    pub fin_values: u64,
    /// Rows that differ without a count, or values tshark did not print.
    pub violations: u64,
}

impl Score {
    pub fn add(&mut self, other: &Score) {
        self.files += other.files;
        self.unread += other.unread;
        self.frames += other.frames;
        self.exact_frames += other.exact_frames;
        self.counted_frames += other.counted_frames;
        self.tshark_values += other.tshark_values;
        self.fin_values += other.fin_values;
        self.violations += other.violations;
    }

    /// Share of tshark's values that fin printed.
    pub fn recall(&self) -> f64 {
        ratio(self.fin_values, self.tshark_values)
    }

    pub fn exact(&self) -> f64 {
        ratio(self.exact_frames, self.frames)
    }
}

fn ratio(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        1.0
    } else {
        part as f64 / whole as f64
    }
}

fn count_values(row: &str) -> u64 {
    columns(row)
        .iter()
        .map(|cell| values(cell).len() as u64)
        .sum()
}

/// Score one run. Rows that do not line up make the file unread.
pub fn score(output: &PairOutput) -> Score {
    let tshark = rows(&output.tshark_stdout);
    let fin = rows(&output.fin_stdout);
    let mut s = Score {
        files: 1,
        frames: tshark.len() as u64,
        tshark_values: tshark.iter().map(|row| count_values(row)).sum(),
        ..Score::default()
    };
    if tshark.len() != fin.len() {
        s.unread = 1;
        return s;
    }
    s.exact_frames = tshark.iter().zip(&fin).filter(|(t, f)| t == f).count() as u64;
    s.fin_values = fin.iter().map(|row| count_values(row)).sum();
    s.counted_frames = counted_frames(&output.fin_stderr)
        .map(|c| c.len() as u64)
        .unwrap_or(0);
    s.violations = match check_pair(output) {
        Ok(report) => report.faults.len() as u64 + report.omitted_faults,
        Err(_) => 1,
    };
    s
}
