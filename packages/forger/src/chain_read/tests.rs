use std::sync::Mutex;

use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::peer::StatusReply;
use heartwood_p2p_wire::internal::{CurrentRound, LastBlockData, NetworkState};
use serde_json::{Map, Value};

use heartwood_crypto::blocks::BlockId;
use heartwood_p2p_wire::internal::OwnLatest;
use heartwood_p2p_wire::internal::finality_view::FinalityView;

use super::*;
use crate::seams::{ForgerEvent, ForgingTransactions};

const TIP: u32 = 7;
const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// A relay with scripted answers: the network states in the order they are asked.
struct Scripted {
    round_id: Option<&'static str>,
    states: Mutex<Vec<NetworkState>>,
    view: Option<FinalityView>,
    own_latest: u32,
    /// The block at the validator's latest height; none: the relay has no block there.
    block: Option<Vec<u8>>,
    asked_blocks: Mutex<Vec<u32>>,
}

fn state_at(height: u32, id: &str) -> NetworkState {
    NetworkState {
        status: NetworkStateStatus::Default,
        node_height: Some(height),
        last_block_id: Some(id.to_owned()),
        ..NetworkState::default()
    }
}

fn unserved<T>(route: RouteId) -> Result<T, RelayError> {
    Err(RelayError::not_served(route))
}

impl RelayLink for Scripted {
    async fn get_round(&self) -> Result<CurrentRound, RelayError> {
        let mut fields = Map::new();
        fields.insert("height".to_owned(), Value::from(TIP));
        if let Some(id) = self.round_id {
            fields.insert("id".to_owned(), Value::from(id));
        }
        Ok(CurrentRound {
            all_validators: Vec::new(),
            can_forge: true,
            current: 1,
            current_forger: None,
            validators: Vec::new(),
            last_block: LastBlockData::new(fields).expect("a block"),
            next_forger: None,
            reward: "0".to_owned(),
            timestamp: 0,
        })
    }

    async fn get_slot_number(&self, _: Option<i64>, _: Deadline) -> Result<i64, RelayError> {
        unserved(RouteId::GetSlotNumber)
    }

    async fn get_network_state(&self, _: bool, _: Deadline) -> Result<NetworkState, RelayError> {
        Ok(self.states.lock().unwrap().remove(0))
    }

    async fn get_status(&self, _: Deadline) -> Result<StatusReply, RelayError> {
        unserved(RouteId::GetStatus)
    }

    async fn get_transactions(
        &self,
        _: Deadline,
    ) -> Result<Option<ForgingTransactions>, RelayError> {
        unserved(RouteId::GetUnconfirmedTransactions)
    }

    async fn get_own_latest(&self, _: &Address, _: Deadline) -> Result<u32, RelayError> {
        Ok(self.own_latest)
    }

    async fn get_block(&self, height: u32, _: Deadline) -> Result<Option<Vec<u8>>, RelayError> {
        self.asked_blocks.lock().unwrap().push(height);
        Ok(self.block.clone())
    }

    async fn finality_view(
        &self,
        validators: &[Address],
        _: Deadline,
    ) -> Result<FinalityView, RelayError> {
        let Some(view) = &self.view else {
            return unserved(RouteId::GetFinalityView);
        };
        let own_latest = (validators.iter())
            .map(|validator| OwnLatest {
                validator: *validator,
                height: self.own_latest,
            })
            .collect();
        let (tip, id, expected) = (
            view.tip_height(),
            view.tip_id(),
            view.expected_max_height_prevoted(),
        );
        Ok(FinalityView::new(tip, id, expected, 0, own_latest).expect("a view"))
    }

    async fn broadcast_block(&self, _: &[u8], _: Deadline) {}

    async fn sync_with_network(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn emit_event(&self, _: ForgerEvent) {}

    fn dispose(&self) {}
}

/// A view of the tip at `height` with the id `id` and the expected prevoted height `expected`.
fn view_at(height: u32, id: &str, expected: u32) -> FinalityView {
    let id = BlockId::from_bytes(hex::decode_array(id).expect("an id"));
    FinalityView::new(height, id, expected, 0, Vec::new()).expect("a view")
}

fn relay(round_id: Option<&'static str>, states: Vec<NetworkState>) -> Scripted {
    Scripted {
        round_id,
        states: Mutex::new(states),
        view: Some(view_at(TIP, ID_A, 4)),
        own_latest: 5,
        block: Some(vec![1, 2, 3]),
        asked_blocks: Mutex::new(Vec::new()),
    }
}

async fn asked(relay: &Scripted, with_block: bool) -> Result<ChainRead, ReadError> {
    let validator = Address::from_bytes([1; 32]);
    read_chain(relay, &validator, with_block, None, |_| {
        Deadline::after(ASK_WITHIN)
    })
    .await
}

async fn asked_below(relay: &Scripted, ceiling: u32) -> Result<ChainRead, ReadError> {
    let validator = Address::from_bytes([1; 32]);
    read_chain(relay, &validator, true, Some(ceiling), |_| {
        Deadline::after(ASK_WITHIN)
    })
    .await
}

fn facts() -> ChainFacts {
    ChainFacts {
        own_latest: 5,
        tip: TIP,
        expected_mhp: 4,
    }
}

#[tokio::test]
async fn the_facts_of_one_tip_are_read_whole() {
    let relay = relay(Some(ID_A), vec![state_at(TIP, ID_A), state_at(TIP, ID_A)]);
    assert_eq!(
        asked(&relay, false).await,
        Ok(ChainRead {
            facts: facts(),
            block: None
        })
    );
    assert!(relay.asked_blocks.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_validators_latest_block_is_read_with_the_facts_when_asked_for() {
    let relay = relay(Some(ID_A), vec![state_at(TIP, ID_A), state_at(TIP, ID_A)]);
    assert_eq!(
        asked(&relay, true).await,
        Ok(ChainRead {
            facts: facts(),
            block: Some(vec![1, 2, 3])
        })
    );
    assert_eq!(*relay.asked_blocks.lock().unwrap(), vec![5]);
}

#[tokio::test]
async fn a_validator_with_no_block_has_none_to_read() {
    let mut relay = relay(Some(ID_A), vec![state_at(TIP, ID_A), state_at(TIP, ID_A)]);
    relay.own_latest = 0;
    let read = asked(&relay, true).await.unwrap();
    assert_eq!((read.facts.own_latest, read.block), (0, None));
    assert!(relay.asked_blocks.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_latest_block_the_relay_does_not_have_is_not_read() {
    let mut relay = relay(Some(ID_A), vec![state_at(TIP, ID_A)]);
    relay.block = None;
    assert_eq!(
        asked(&relay, true).await,
        Err(ReadError::NoBlockAtHeight(5))
    );
}

#[tokio::test]
async fn a_network_state_on_another_tip_id_than_the_round_is_not_read() {
    let relay = relay(Some(ID_A), vec![state_at(TIP, ID_B)]);
    let failure = asked(&relay, false).await.unwrap_err();
    assert_eq!(failure, ReadError::DifferentTips);
    assert!(failure.is_waiting());
}

#[tokio::test]
async fn a_round_without_an_id_is_not_read() {
    let relay = relay(None, vec![state_at(TIP, ID_A)]);
    let failure = asked(&relay, false).await.unwrap_err();
    assert_eq!(failure, ReadError::NoTipId);
    assert!(!failure.is_waiting());
}

#[tokio::test]
async fn a_tip_that_moved_while_the_facts_were_read_is_refused() {
    let moved_id = vec![state_at(TIP, ID_A), state_at(TIP, ID_B)];
    let failure = asked(&relay(Some(ID_A), moved_id), true).await.unwrap_err();
    assert_eq!(failure, ReadError::TipMoved);
    assert!(failure.is_waiting());
    let moved_height = vec![state_at(TIP, ID_A), state_at(TIP + 1, ID_A)];
    let failure = asked(&relay(Some(ID_A), moved_height), false)
        .await
        .unwrap_err();
    assert_eq!(failure, ReadError::TipMoved);
}

#[tokio::test]
async fn a_relay_that_is_not_synced_is_not_read() {
    let mut behind = state_at(TIP - 1, ID_A);
    behind.status = NetworkStateStatus::Default;
    let failure = asked(&relay(Some(ID_A), vec![behind]), true)
        .await
        .unwrap_err();
    assert_eq!(failure, ReadError::NotSynced);
    assert!(failure.is_waiting());
}

#[tokio::test]
async fn a_view_for_another_tip_is_not_read() {
    // Another height, or the same height with another id.
    for view in [view_at(TIP - 1, ID_A, 4), view_at(TIP, ID_B, 4)] {
        let mut relay = relay(Some(ID_A), vec![state_at(TIP, ID_A)]);
        relay.view = Some(view);
        assert_eq!(
            asked(&relay, false).await,
            Err(ReadError::ViewForAnotherTip)
        );
    }
}

#[tokio::test]
async fn a_relay_that_gives_no_view_reads_an_expected_prevoted_height_of_zero() {
    let mut relay = relay(Some(ID_A), vec![state_at(TIP, ID_A), state_at(TIP, ID_A)]);
    relay.view = None;
    let read = asked(&relay, false).await.expect("a read");
    assert_eq!(read.facts.expected_mhp, 0);
    assert_eq!(read.facts.own_latest, 5);
}

#[tokio::test]
async fn from_the_lift_a_relay_that_gives_no_view_is_not_read() {
    let validator = Address::from_bytes([1; 32]);
    let within = |_| Deadline::after(ASK_WITHIN);
    let mut relay = relay_of_tip();
    relay.view = None;
    let failure = read_chain_at(&relay, &validator, false, true, None, within, None)
        .await
        .unwrap_err();
    assert_eq!(failure, ReadError::NoView);
    assert!(!failure.is_waiting());
    // With a view of the tip, the lifted pass reads its expected prevoted height.
    let relay = relay_of_tip();
    let read = read_chain_at(&relay, &validator, false, true, None, within, None).await;
    assert_eq!(read.map(|read| read.facts), Ok(facts()));
}

fn relay_of_tip() -> Scripted {
    relay(Some(ID_A), vec![state_at(TIP, ID_A), state_at(TIP, ID_A)])
}

#[tokio::test]
async fn a_tip_above_the_hosts_ceiling_is_refused_and_nothing_else_is_asked() {
    let relay = relay(Some(ID_A), vec![state_at(TIP, ID_A), state_at(TIP, ID_A)]);
    assert_eq!(
        asked_below(&relay, TIP - 1).await,
        Err(ReadError::AboveClock(AboveClock {
            what: "the tip height",
            value: TIP,
            ceiling: TIP - 1
        }))
    );
    // The answers stay unread: the network states are all still there.
    assert_eq!(relay.states.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_latest_block_above_the_hosts_ceiling_is_refused_before_its_block_is_read() {
    let mut relay = relay(Some(ID_A), vec![state_at(TIP, ID_A), state_at(TIP, ID_A)]);
    relay.own_latest = 1_000_000;
    let ceiling = TIP + 3;
    assert_eq!(
        asked_below(&relay, ceiling).await,
        Err(ReadError::AboveClock(AboveClock {
            what: "the validator's latest block height",
            value: 1_000_000,
            ceiling
        }))
    );
    assert!(relay.asked_blocks.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_tip_at_the_ceiling_is_read_whole() {
    let relay = relay(Some(ID_A), vec![state_at(TIP, ID_A), state_at(TIP, ID_A)]);
    let read = asked_below(&relay, TIP).await.expect("an honest answer");
    assert_eq!(read.facts, facts());
}
