//! What a forger's hello states of the protocol and what a relay's own hello states: the two are
//! computed apart (the forger cannot reach the relay's computation) and must agree at every tip.

use heartwood_forger::LinkFacts;
use heartwood_p2p::handshake::announced;
use heartwood_p2p::view::ChainView;

use crate::app::forger::activations;
use crate::app::testing::FakeChain;

#[test]
fn the_facts_a_forger_states_are_those_the_relay_states_of_the_same_tip() {
    let table = [(10, 2), (20, 3), (30, 4)];
    let chain = FakeChain::with_activations(&table);
    let identity = chain.chain_identity().unwrap();
    let found = activations(chain.milestones());
    assert_eq!(found, table);
    let mut tips = vec![1];
    tips.extend(table.iter().flat_map(|(h, _)| [h - 1, *h, h + 1]));
    for tip in tips {
        let relay = announced(&chain, tip);
        let forger = LinkFacts::at(&found, identity, tip);
        assert_eq!(
            (forger.protocol_version, forger.next),
            relay,
            "at tip {tip}"
        );
    }
}
