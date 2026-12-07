//! The route corpus of the node API against the in-process router.
//!
//! Each stored chain of the corpus is replayed through the block processor and served to the routes
//! of `heartwood-api`; every case of `tools/difftest/api-corpus-v2/<chain>.jsonl` (a well-formed
//! request or an ordinary refusal of one, with the answer the Python reference gives) is called
//! through the API's in-process gateway (`heartwood_api::seam`, a request and an answer as plain
//! values over the router the server uses) and judged. No socket is opened and no process is
//! started.

use heartwood_difftest::id_vectors;
use heartwood_difftest::subjects::api_v2::{
    CHAINS, CorpusFile, SLOT_CHAINS, default_dir, fin_dir, run_corpus,
};

/// Run every case of `chain` (a stored chain of `vectors/id`) and answer the differences.
async fn run_chain(chain: &str) -> (usize, Vec<String>) {
    run_corpus(chain, chain, &id_vectors::default_dir()).await
}

async fn assert_chain(chain: &str) {
    let (count, differences) = run_chain(chain).await;
    assert!(count > 100, "{chain}: only {count} cases");
    assert!(
        differences.is_empty(),
        "{chain}: {} of {count} cases differ from the reference; the first {}:\n{}",
        differences.len(),
        differences.len().min(25),
        differences
            .iter()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn the_tour_chain_answers_as_the_reference_does() {
    assert_chain("tour").await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_devnet_53_chain_answers_as_the_reference_does() {
    assert_chain("devnet-53").await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_donations_chain_answers_as_the_reference_does() {
    assert_chain("donations").await;
}

#[test]
fn the_corpus_lists_the_three_stored_chains() {
    assert_eq!(CHAINS, ["tour", "devnet-53", "donations"]);
    for chain in CHAINS {
        let file = CorpusFile::load(&default_dir(), chain).expect("the corpus file");
        assert_eq!(file.meta["chain"], chain);
    }
}

/// The chain by slot of `vectors/fin`: the corpus rows that every route answers. The rows of
/// `/round/validators` are in `slots-round.jsonl` and judged by `api_v2_slot_round`.
#[tokio::test(flavor = "current_thread")]
async fn the_slots_chain_answers_as_the_reference_does() {
    assert_eq!(SLOT_CHAINS, ["slots"]);
    let (count, differences) = run_corpus("slots", "slots", &fin_dir()).await;
    assert!(count > 250, "slots: only {count} cases");
    assert!(
        differences.is_empty(),
        "slots: {} of {count} cases differ from the reference; the first {}:\n{}",
        differences.len(),
        differences.len().min(25),
        differences
            .iter()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn the_slots_corpus_files_name_the_stored_chain_by_slot() {
    for file in ["slots", "slots-round"] {
        let corpus = CorpusFile::load(&default_dir(), file).expect("the corpus file");
        assert_eq!(corpus.meta["chain"], "slots", "{file}");
    }
}
