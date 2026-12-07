//! The native side of the WebAssembly cross-path check: `mldsa-wasm-check <module dir> <cases>`.
//!
//! Makes `cases` seeds, messages and native signatures, has the module (in Node) derive the keys
//! and sign, and checks: the module's self-test passes; its key for every seed equals the native
//! one; its signatures verify natively; it accepts the native signature and refuses the same
//! signature with a bit changed; two signatures it makes for one input differ. Exit status 0 only
//! when every case held.

use std::io::Write;
use std::process::{Command, ExitCode};

use mldsa_wasm_check::{public_key, selftest_line, sign, verify_signature};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let (Some(dir), Some(cases)) = (args.get(1), args.get(2).and_then(|n| n.parse::<u64>().ok()))
    else {
        eprintln!("usage: mldsa-wasm-check <wasm-bindgen output dir> <cases>");
        return ExitCode::from(2);
    };
    let runner = concat!(env!("CARGO_MANIFEST_DIR"), "/run.js");
    let scratch = std::env::temp_dir().join(format!("mldsa-wasm-check-{}.txt", std::process::id()));

    // The cases: a seed and a message from a counter, the native key and signature.
    let mut native = Vec::new();
    let mut text = String::new();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for i in 0..cases {
        let mut seed = [0u8; 32];
        for chunk in seed.chunks_mut(8) {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15).rotate_left(7) ^ i;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        let message: Vec<u8> = (0..(i % 97)).map(|b| (b as u8) ^ (i as u8)).collect();
        let key = public_key(&seed);
        let signature = sign(&seed, &message);
        text.push_str(&format!(
            "{} {} {} {}\n",
            hex(&seed),
            hex(&message),
            hex(&key),
            hex(&signature)
        ));
        native.push((message, key));
    }
    if std::fs::File::create(&scratch)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .is_err()
    {
        eprintln!("mldsa-wasm-check: cannot write {}", scratch.display());
        return ExitCode::from(2);
    }
    let output = Command::new("node")
        .arg(runner)
        .arg(dir)
        .arg(&scratch)
        .output();
    let _ = std::fs::remove_file(&scratch);
    let output = match output {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            eprintln!(
                "mldsa-wasm-check: node failed: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("mldsa-wasm-check: cannot run node: {e}");
            return ExitCode::FAILURE;
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines();
    let mut failures: Vec<String> = Vec::new();
    let selftest = lines
        .next()
        .unwrap_or("")
        .strip_prefix("SELFTEST ")
        .unwrap_or("missing")
        .to_string();
    println!("module self-test: {selftest}");
    println!("native self-test: {}", selftest_line());
    if !selftest.starts_with("pass") {
        failures.push(format!("the module's self-test: {selftest}"));
    }
    let (mut keys, mut sigs, mut accepts, mut refuses, mut distinct) = (0, 0, 0, 0, 0);
    let mut seen = 0u64;
    for ((message, key), line) in native.iter().zip(lines) {
        seen += 1;
        let f: Vec<&str> = line.split(' ').collect();
        let &[wasm_key, wasm_sig, verdict, mutated, differ] = f.as_slice() else {
            failures.push(format!("case {seen}: unreadable line"));
            continue;
        };
        keys += usize::from(wasm_key == hex(key));
        let sig_bytes: Vec<u8> = (0..wasm_sig.len() / 2)
            .filter_map(|i| u8::from_str_radix(&wasm_sig[2 * i..2 * i + 2], 16).ok())
            .collect();
        sigs += usize::from(verify_signature(key, message, &sig_bytes));
        accepts += usize::from(verdict == "1");
        refuses += usize::from(mutated == "0");
        distinct += usize::from(differ == "1");
    }
    let n = usize::try_from(cases).unwrap_or(0);
    println!(
        "cases {n}: wasm key equals native {keys}, wasm signature verifies natively {sigs}, wasm accepts the native signature {accepts}, wasm refuses it with a bit changed {refuses}, two wasm signatures differ {distinct}"
    );
    if seen != cases {
        failures.push(format!("the module answered {seen} cases of {cases}"));
    }
    for (name, count) in [
        ("keys", keys),
        ("native verification of wasm signatures", sigs),
        ("wasm acceptance of native signatures", accepts),
        ("wasm refusal of a changed signature", refuses),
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
        println!("mldsa-wasm-check: every case held");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
