//! The ML-DSA-65 differential harness.
//!
//! Four implementations (the authoritative verifier, aws-lc-rs, libcrux in two code paths, and
//! fips204), giving six verifiers (see `impls::VERIFIERS`) and two signers, are compared over three
//! kinds of input:
//!
//! - conformant inputs: keys from seeds, messages, signatures from every signer; all verifiers
//!   must accept every signature, and all must derive the same key from a seed;
//! - the published Wycheproof verification vectors with an empty context; the verifiers must
//!   agree with each other and with the vector's label;
//! - mutations of conformant inputs (bit flips, a key with no t1, out-of-bound z, bad hints) and
//!   random bytes: the authoritative verifier must refuse every mutation, and it must never
//!   disagree with the cross-check on any input.
//!
//! The verdicts of the four verifiers after the first two on mutations are counted and shown, not
//! failed on.
//! Every input on which the authoritative verifier and the cross-check disagree, or the
//! authoritative one accepts a mutation, is written to the corpus directory in the layout of the
//! `mldsa_verify` fuzz target. Exit status 0 only when every rule held.

mod cases;
mod impls;
mod wycheproof;

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str =
    "usage: mldsa-diff [--cases N] [--seed N] [--corpus DIR] [--seeds DIR] [--vectors DIR]";

/// The options in `args` (without the program name), or what is wrong with them. A number that is
/// not a plain unsigned integer (`2e4`, `20_000`, `-1`) is an error, never a fall-back to the
/// default, which would run a different check and say every rule held.
fn parse_args(args: impl IntoIterator<Item = String>) -> Result<cases::Options, String> {
    let mut options = cases::Options::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        let number = |name: &str, text: String| {
            text.parse::<u64>()
                .map_err(|_| format!("{name} needs a plain unsigned integer, not {text:?}"))
        };
        match arg.as_str() {
            "--cases" => options.cases = number("--cases", value("--cases")?)?,
            "--seed" => options.seed = number("--seed", value("--seed")?)?,
            "--corpus" => options.corpus = PathBuf::from(value("--corpus")?),
            "--seeds" => options.seeds_out = Some(PathBuf::from(value("--seeds")?)),
            "--vectors" => options.vectors = PathBuf::from(value("--vectors")?),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(options)
}

fn main() -> ExitCode {
    let options = match parse_args(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("mldsa-diff: {error}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if !impls::simd256_available() {
        eprintln!(
            "mldsa-diff: this machine has no AVX2, so libcrux's 256-bit SIMD code cannot be \
             called; run it where it can (the comparison needs both of libcrux's code paths)"
        );
        return ExitCode::from(2);
    }
    if cases::run(&options) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<cases::Options, String> {
        parse_args(args.iter().map(|a| (*a).to_owned()))
    }

    #[test]
    fn plain_numbers_are_taken() {
        let options = parse(&["--cases", "20000", "--seed", "7"]).unwrap();
        assert_eq!((options.cases, options.seed), (20000, 7));
        assert_eq!(parse(&[]).unwrap().cases, 1000);
        assert_eq!(parse(&["--cases", "0"]).unwrap().cases, 0);
    }

    #[test]
    fn a_number_that_is_not_a_plain_integer_is_refused_not_replaced_by_the_default() {
        for bad in ["2e4", "20_000", "-1", "1.5", "", "ten", "0x10"] {
            assert!(parse(&["--cases", bad]).is_err(), "{bad:?}");
            assert!(parse(&["--seed", bad]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_missing_value_and_an_unknown_argument_are_refused() {
        assert!(parse(&["--cases"]).is_err());
        assert!(parse(&["--corpus"]).is_err());
        assert!(parse(&["--frobnicate"]).is_err());
    }
}
