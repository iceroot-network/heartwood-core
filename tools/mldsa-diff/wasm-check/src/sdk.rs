//! The native side of the SDK cross-language check: `mldsa-sdk-check <sdk-check dir> <vectors dir>
//! <cases>`.
//!
//! Node runs the JavaScript library over the self-test vectors and the Wycheproof signing vectors
//! (`run.js vectors`). Then `cases` seeds, messages and native signatures go to the library (`run.js
//! cases`), which derives the keys and signs, and this checks: its key for every seed equals the
//! native one; its signatures verify natively and, with a bit changed, do not; it accepts the native
//! signature and refuses the same signature with a bit changed; two signatures it makes for one
//! input differ. Exit status 0 only when every part held.

use std::io::Write;
use std::process::{Command, ExitCode};

use mldsa_wasm_check::{public_key, sign, verify_signature};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .filter_map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok())
        .collect()
}

fn node(dir: &str, args: &[&str]) -> Result<(String, bool), String> {
    let output = Command::new("node")
        .current_dir(dir)
        .arg("run.js")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run node: {e}"))?;
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    Ok((
        String::from_utf8_lossy(&output.stdout).into_owned(),
        output.status.success(),
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let (Some(dir), Some(vectors), Some(cases)) = (
        args.get(1),
        args.get(2),
        args.get(3).and_then(|n| n.parse::<u64>().ok()),
    ) else {
        eprintln!("usage: mldsa-sdk-check <sdk-check dir> <vectors dir> <cases>");
        return ExitCode::from(2);
    };
    let mut failures: Vec<String> = Vec::new();
    // Node runs in the library's directory, so the paths it is given are absolute.
    let (Ok(dir), Ok(vectors)) = (std::fs::canonicalize(dir), std::fs::canonicalize(vectors))
    else {
        eprintln!("mldsa-sdk-check: a directory does not exist");
        return ExitCode::from(2);
    };
    let (dir, vectors) = (dir.to_string_lossy(), vectors.to_string_lossy());
    let (dir, vectors) = (dir.as_ref(), vectors.as_ref());

    match node(dir, &["vectors", vectors]) {
        Ok((out, passed)) => {
            print!("{out}");
            if !passed {
                failures.push("the library's vectors".to_string());
            }
        }
        Err(e) => {
            eprintln!("mldsa-sdk-check: {e}");
            return ExitCode::FAILURE;
        }
    }

    let scratch = std::env::temp_dir().join(format!("mldsa-sdk-check-{}.txt", std::process::id()));
    let mut native = Vec::new();
    let mut text = String::new();
    let mut state = 0x2545_f491_4f6c_dd1du64;
    for i in 0..cases {
        let mut seed = [0u8; 32];
        for chunk in seed.chunks_mut(8) {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15).rotate_left(11) ^ i;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        let message: Vec<u8> = (0..(i % 131)).map(|b| (b as u8) ^ (i as u8)).collect();
        let key = public_key(&seed);
        text.push_str(&format!(
            "{} {} {} {}\n",
            hex(&seed),
            hex(&message),
            hex(&key),
            hex(&sign(&seed, &message))
        ));
        native.push((message, key));
    }
    if std::fs::File::create(&scratch)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .is_err()
    {
        eprintln!("mldsa-sdk-check: cannot write {}", scratch.display());
        return ExitCode::from(2);
    }
    let run = node(dir, &["cases", &scratch.to_string_lossy()]);
    let _ = std::fs::remove_file(&scratch);
    let out = match run {
        Ok((out, true)) => out,
        Ok(_) => {
            eprintln!("mldsa-sdk-check: node failed on the cases");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("mldsa-sdk-check: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (mut keys, mut sigs, mut refused, mut accepts, mut refuses, mut distinct) =
        (0, 0, 0, 0, 0, 0);
    let mut seen = 0u64;
    for ((message, key), line) in native.iter().zip(out.lines()) {
        seen += 1;
        let f: Vec<&str> = line.split(' ').collect();
        let &[sdk_key, sdk_sig, verdict, mutated, differ] = f.as_slice() else {
            failures.push(format!("case {seen}: unreadable line"));
            continue;
        };
        keys += usize::from(sdk_key == hex(key));
        let signature = unhex(sdk_sig);
        sigs += usize::from(verify_signature(key, message, &signature));
        let mut bad = signature.clone();
        let middle = bad.len() >> 1;
        bad[middle] ^= 1;
        refused += usize::from(!verify_signature(key, message, &bad));
        accepts += usize::from(verdict == "1");
        refuses += usize::from(mutated == "0");
        distinct += usize::from(differ == "1");
    }
    let n = usize::try_from(cases).unwrap_or(0);
    println!(
        "cases {n}: SDK key equals native {keys}, SDK signature verifies natively {sigs}, native refuses it with a bit changed {refused}, SDK accepts the native signature {accepts}, SDK refuses it with a bit changed {refuses}, two SDK signatures differ {distinct}"
    );
    if seen != cases {
        failures.push(format!("the library answered {seen} cases of {cases}"));
    }
    for (name, count) in [
        ("keys", keys),
        ("native verification of SDK signatures", sigs),
        ("native refusal of a changed SDK signature", refused),
        ("SDK acceptance of native signatures", accepts),
        ("SDK refusal of a changed signature", refuses),
        ("distinct hedged signatures", distinct),
    ] {
        if count != n {
            failures.push(format!("{name}: {count} of {n}"));
        }
    }
    for failure in &failures {
        println!("FAIL {failure}");
    }
    if failures.is_empty() {
        println!("mldsa-sdk-check: every part held");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
