//! Independent header tally. A changed key is checked but cannot vote itself final.
use heartwood_crypto::blocks::BlockHeader;
use heartwood_state::State;
use heartwood_state::tally_glue::{HeaderVotes, Tally};
use std::collections::BTreeMap;
type Result<T> = std::result::Result<T, String>;

pub(super) struct Proof {
    pub(super) tally: Tally,
    // Height that must already be final BEFORE using this seat's next header.
    held: BTreeMap<[u8; 32], u32>,
}

impl Proof {
    pub(super) fn start(state: &State) -> Result<Self> {
        let params = state.tally().ok_or("missing finality rules")?.params();
        let seats = state.round().seated();
        if seats.len() != usize::from(params.seats) {
            return Err("incomplete trusted roster".into());
        }
        Ok(Self {
            tally: Tally::anchored(params, state.height(), seats)
                .map_err(|_| "invalid trusted roster")?,
            held: BTreeMap::new(),
        })
    }

    /// Ordered replay checked prior-account signatures, the enacted key table,
    /// scheduled signer and set hash. Even fully signed changes are silent
    /// until the proof itself covers all their dependencies.
    fn opening(&mut self, state: &State) -> Result<()> {
        let seats = state.round().seated();
        let departed: Vec<_> = self
            .tally
            .validators()
            .map(|(a, _)| *a)
            .filter(|a| !seats.contains(a))
            .collect();
        let arrived: Vec<_> = seats
            .iter()
            .copied()
            .filter(|a| self.tally.validator(a).is_none())
            .collect();
        match (departed.as_slice(), arrived.as_slice()) {
            ([], []) => {}
            ([old], [new]) => {
                self.tally
                    .seat_change(*old, *new, state.height())
                    .map_err(|_| "bad seat change")?;
                self.held.remove(old.as_bytes());
                self.held.insert(*new.as_bytes(), state.height());
            }
            _ => return Err("unexpected roster transition".into()),
        }
        for seat in seats {
            let record = state
                .ledger()
                .validators()
                .get(seat)
                .ok_or("missing consensus key")?;
            let since = record.keys.consensus.since;
            if since > self.tally.finalized_height() {
                let at = self.held.entry(*seat.as_bytes()).or_default();
                *at = (*at).max(since);
            }
        }
        Ok(())
    }

    pub(super) fn count(&mut self, state: &State, header: &BlockHeader, opens: bool) -> Result<()> {
        if opens {
            self.opening(state)?;
        }
        let votes = HeaderVotes {
            height: state.height(),
            producer: state
                .round()
                .seated()
                .iter()
                .find(|a| a.as_bytes() == &header.producer)
                .copied()
                .ok_or("producer not seated")?,
            max_height_previously_forged: header.max_height_previously_forged,
            max_height_prevoted: header.max_height_prevoted,
            block_id: state.tip().id,
        };
        if self.held.contains_key(votes.producer.as_bytes()) {
            self.tally
                .pass_over(&votes)
                .map_err(|_| "invalid silent header")?;
        } else {
            self.tally.apply(&votes).map_err(|_| "invalid proof vote")?;
            self.held
                .retain(|_, height| *height > self.tally.finalized_height());
        }
        Ok(())
    }
}
