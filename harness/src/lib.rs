//! Diff tshark and fin field output.

mod diff;
mod parity;
mod run;

pub use diff::{check_pair, CountError, DiffFault, DiffReport, PairOutput};
pub use parity::{score, Score};
pub use run::{run_pair, RunError, ToolOutput, TsharkSession};
