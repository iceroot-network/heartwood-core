#!/usr/bin/env python3
"""recovery_check.py: the release team's checks of a recovery record before a release (FIN-4 group 4.1, section 8
of the design). Run by the people who prepare a release, never by a node; Python 3, standard library, and the
finality reference's own functions (finality_ref.recovery, finality_ref.signingrecord, finality_ref.hashing).

    tools/release/recovery_check.py --entry ENTRY.json --facts FACTS.json --counted COUNTED.json
                                    --records DIR [--records DIR ...] [--fresh ACCOUNT ...] [--lead-rounds N]
                                    [--out FILE]

It reads files and writes one JSON report to the standard output (and to --out); it starts no process, contacts
nothing and writes nothing else. Exit 0: every check holds. Exit 2: the report lists the refusals (nothing is to
be released). Exit 1: an input could not be read.

Inputs.

ENTRY.json   the proposed milestone entry as it would stand in milestones.json:
             {"height": H_e, "protocolVersion": P + 1, "finality.recovery": {"round", "setId",
              "anchor": {"height", "blockId"}, "validators": [64 hex digits, ascending]}}
             `p2p.minimumVersions` may stand beside the record; no other key may (config.md, recovery_not_alone).
FACTS.json   the stalled chain's facts, read from a node (/finality/status, /finality/election, the tip):
             chainId, genesisHash, seats (the first entry's activeValidators), tip, tipRound, tipSlot (the slot of the
             tip in its round, 0 to seats - 1), finalizedHeight, sequence (the set's sequence at the tip),
             protocolVersion (in force at the tip), anchorBlockId (the id of the block at the record's anchor height
             on the stalled chain), releaseRound (the round in which the release will be in the operators' hands, at
             the stalled rate) and stalledBlocksPerRound (blocks per round at the stalled rate, 0 for a chain that
             makes none). Optional: releaseFinalizedHeight (the release's checkpoint; the chain's finalizedHeight
             when absent), expectedMhp (the stalled chain's expected prevoted height once it has not moved for a
             full round), safeBound (the height of the last block before fewer than T seats kept forging), ranking
             (the eligible validators in the election's order), registered (every registered account),
             earlierRecords ([[round, setId], ...] of earlier entries of the same milestones file). An optional
             fact that is not given is named in the report's `notChecked`: what reads it was not checked. A fact
             given as null, or of the wrong kind, is an input error.
COUNTED.json the validators whose operators confirm that they will forge on the release: a list of accounts.
--records    a directory of `<validator>.json` files, the signing record of each counted validator as its forger
             keeps it (`signing-record-by-validator/`), read with the reference's own reader. A counted validator
             that never forged has no file: name it with --fresh (it is then bound by nothing, and its forger starts
             with --never-signed, finality.md 12). A counted validator with neither is refused.
--lead-rounds the rounds between the release date and the record's round (default 2).

The checks, in the order the report gives them (each refusal is a code; an advisory never refuses):

  shape                 the entry's keys and the record's members in config.md's ranges (bad_value:<member>,
                        entry_not_alone), exactly `seats` distinct validators in ascending order
  counted_*             at least T = 2 * seats / 3 + 1 counted validators, each once, each in the record's set
  record_*              every counted validator's record is read, is of this chain and of that validator
  anchor_bound          the anchor is at or above the highest prevoted height (`maxHeightPrevoted`) in the
                        counted validators' records (record_above_anchor), and no counted record's height bound
                        (the larger of its `height` and its `maxHeightPreviouslyForged`) lies above the tip
                        (record_above_tip): such a validator skips every slot until the chain passes it
  anchor_range          the anchor is the tip of the halted chain, which every counted validator's relay must hold
                        (finality.md 14.2, "Anchor bound": no height above it can reach T prevotes while fewer than
                        T validators forge, so no record passes it before the record is applied), at or above the
                        release's finalized height and the chain's, and the block there is the one the record names
                        (anchor_below_finalized, anchor_below_tip, anchor_above_tip, anchor_id_mismatch)
  round                 at least `lead` rounds after the release round, above the tip's round (round_too_early)
  set_id                at least the tip's sequence plus 2 (finality.md 14.2, "Set id bound") and above every
                        earlier record's round and set id (set_id_below_sequence_plus_2, recovery_not_increasing)
  top_eligible          with the ranking: at least T counted validators among the top `seats` eligible accounts
                        (too_few_counted_in_top_eligible): the election checks after the record put the top
                        eligible back one seat per check, lost validators included, and only a seat among them stays
  protocol              `protocolVersion` is the one in force plus 1, and the entry's height is above the tip and
                        reached by the stalled chain before the record's round, or, when the stalled chain makes no
                        block before that round, the tip plus 1, the block that opens it (protocol_*)
  hash, entry           the record's hash `TH("heartwood/recovery/v1", ...)`, the entry's canonical text and its
                        fingerprint, to publish with the release

Advisories: the set differs from the top `seats` eligible accounts of the ranking; the anchor is below the stalled
chain's expected prevoted height or the safe bound; a counted validator holds no record.
"""

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))

from finality_ref import recovery as rc  # noqa: E402
from finality_ref import signingrecord as sr  # noqa: E402
from finality_ref.hashing import th  # noqa: E402
from finality_ref.params import threshold  # noqa: E402

HEX64 = re.compile(r"^[0-9a-f]{64}$")
U32_MAX = 0xFFFFFFFF
NETWORK_SCOPE = ("p2p.minimumVersions", "protocolVersion")
BESIDE_THE_RECORD = {"height", "finality.recovery", "protocolVersion", "p2p.minimumVersions"}
TAG_MILESTONE_ENTRY = b"heartwood/milestone-entry"
RECORD_MEMBERS = {"round", "setId", "anchor", "validators"}
FACTS_REQUIRED = ("chainId", "genesisHash", "seats", "tip", "tipRound", "tipSlot", "finalizedHeight", "sequence",
                  "protocolVersion", "anchorBlockId", "releaseRound", "stalledBlocksPerRound")
FACTS_OPTIONAL = ("releaseFinalizedHeight", "expectedMhp", "safeBound", "ranking", "registered", "earlierRecords")
CHECKLIST = (
    "every counted validator's relay holds the block the record names at the anchor height (the halted chain's tip)",
    "install the release before round R, on every counted validator's relay and forger",
    "restart the relay and the forger together; keep the signing record file of every forger",
    "a validator that never forged starts its forger with --never-signed",
    "a node that is past round R without the release rolls back below the height the record names",
)


class InputError(Exception):
    """An input that could not be read at all (exit 1)."""


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def in_range(value, low, high):
    return is_int(value) and low <= value <= high


def read_json(path, what):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as error:
        raise InputError(f"{what} {path}: {error}") from None


def canonical_text(entry):
    """config.md, Fingerprint: the consensus-scope keys, sorted bytewise at every level, `,` and `:` with no
    whitespace, ASCII only (the network-scope keys are never fingerprinted)."""
    doc = {key: value for key, value in entry.items() if key not in NETWORK_SCOPE}
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def fingerprint(entry):
    return th(TAG_MILESTONE_ENTRY, canonical_text(entry).encode("ascii")).hex()


# ---- the checks, each a function of plain values that returns refusal codes ------------------------------------

def check_shape(entry, seats):
    """The entry's keys and the record's members (config.md, finality.recovery). Returns (codes, record or None)."""
    if not isinstance(entry, dict):
        return ["bad_value:entry"], None
    out = []
    if set(entry) - BESIDE_THE_RECORD:
        out.append("entry_not_alone")
    if not in_range(entry.get("height"), 2, U32_MAX):
        out.append("bad_value:height")
    record = entry.get("finality.recovery")
    if not isinstance(record, dict) or set(record) != RECORD_MEMBERS:
        return out + ["bad_value:finality.recovery"], None
    if not in_range(record["round"], 2, U32_MAX):
        out.append("bad_value:round")
    if not in_range(record["setId"], 1, U32_MAX):
        out.append("bad_value:setId")
    anchor = record["anchor"]
    if not isinstance(anchor, dict) or set(anchor) != {"height", "blockId"}:
        out.append("bad_value:anchor")
    else:
        if not in_range(anchor["height"], 1, U32_MAX - 1):
            out.append("bad_value:anchor.height")
        if not (isinstance(anchor["blockId"], str) and HEX64.match(anchor["blockId"])):
            out.append("bad_value:anchor.blockId")
    validators = record["validators"]
    if not (isinstance(validators, list) and all(isinstance(v, str) and HEX64.match(v) for v in validators)):
        out.append("bad_value:validators")
    elif len(validators) != seats or any(a >= b for a, b in zip(validators, validators[1:])):
        out.append("bad_value:validators")
    if "protocolVersion" in entry and not in_range(entry["protocolVersion"], 1, 65535):
        out.append("bad_value:protocolVersion")
    unusable = [c for c in out if c.split(":")[-1] in ("round", "setId", "validators", "finality.recovery")
                or c.startswith("bad_value:anchor")]
    return out, (None if unusable else record)


def check_counted(counted, record_set, seats):
    """At least T counted validators, each once, each in the record's set."""
    out = []
    if not (isinstance(counted, list) and all(isinstance(v, str) and HEX64.match(v) for v in counted)):
        return ["bad_value:counted"]
    if len(set(counted)) != len(counted):
        out.append("counted_duplicate")
    if len(set(counted)) < threshold(seats):
        out.append("too_few_counted")
    if any(v not in record_set for v in counted):
        out.append("counted_not_in_set")
    return out


def read_records(counted, directories, fresh, facts):
    """The counted validators' signing records, read with the reference's reader: (records by validator, codes,
    advisories). A record is judged here for its own form, its chain and its validator."""
    records, codes, advisories = {}, [], []
    for validator in sorted(set(counted)):
        found = []
        for directory in directories:
            path = os.path.join(directory, sr.file_name(validator))
            if os.path.exists(path):
                with open(path, "rb") as handle:
                    found.append(handle.read())
        if len(set(found)) > 1:
            codes.append(f"record_ambiguous:{validator}")
            continue
        if not found:
            if validator in fresh:
                advisories.append(f"no_record:{validator}")
            else:
                codes.append(f"record_missing:{validator}")
            continue
        try:
            rec = sr.decode(found[0])
        except sr.RecordError as error:
            codes.append(f"record_unreadable:{validator}:{error.reason}")
            continue
        if rec["validator"] != validator:
            codes.append(f"record_other_validator:{validator}")
        elif rec["chainId"] != facts["chainId"] or rec["genesisHash"] != facts["genesisHash"]:
            codes.append(f"record_other_chain:{validator}")
        else:
            records[validator] = rec
    for validator in sorted(fresh):
        if validator not in counted:
            codes.append(f"fresh_not_counted:{validator}")
        elif validator in records:
            codes.append(f"fresh_has_record:{validator}")
    return records, codes, advisories


def check_anchor_bound(record, records, tip):
    """Anchored at or above the highest prevoted height of the counted validators' records, and no counted record
    with a height bound above the tip: its forger skips every slot until the chain passes that height."""
    out, height = [], record["anchor"]["height"]
    mhps = {v: r["maxHeightPrevoted"] for v, r in records.items()}
    if not rc.anchor_bound_ok(height, list(mhps.values())):
        out.append("record_above_anchor:" + ",".join(v for v in sorted(mhps) if mhps[v] > height))
    bounds = {v: max(r["height"], r["maxHeightPreviouslyForged"]) for v, r in records.items()}
    above = [v for v in sorted(bounds) if bounds[v] > tip]
    if above:
        out.append("record_above_tip:" + ",".join(above))
    return out


def check_anchor_range(record, facts):
    out, anchor = [], record["anchor"]
    if anchor["height"] < max(facts.get("releaseFinalizedHeight", 0), facts["finalizedHeight"]):
        out.append("anchor_below_finalized")
    if anchor["height"] < facts["tip"]:
        out.append("anchor_below_tip")
    if anchor["height"] > facts["tip"]:
        out.append("anchor_above_tip")
    if anchor["blockId"] != facts["anchorBlockId"]:
        out.append("anchor_id_mismatch")
    return out


def check_round(record, facts, lead):
    out = []
    if record["round"] < facts["releaseRound"] + lead or record["round"] <= facts["tipRound"]:
        out.append("round_too_early")
    return out


def check_set_id(record, facts):
    out = []
    if record["setId"] < facts["sequence"] + 2:
        out.append("set_id_below_sequence_plus_2")
    for earlier_round, earlier_set in facts.get("earlierRecords", []):
        if record["round"] <= earlier_round or record["setId"] <= earlier_set:
            out.append("recovery_not_increasing")
            break
    if "registered" in facts and any(v not in set(facts["registered"]) for v in record["validators"]):
        out.append("listed_not_registered")
    return out


def check_top_eligible(counted, facts):
    """With the ranking: at least T counted validators among the top `seats` eligible accounts. The election checks
    after the record compare the seats with them and move one seat per check: a seat outside them leaves, live or
    not, and the best eligible account outside the set enters, lost or not. A lost validator that the record leaves
    out holds no seat, so no inactivity is counted for it and it stays eligible (finality.md 11); only the counted
    seats among the top `seats` stay."""
    if "ranking" not in facts or not isinstance(counted, list):
        return []
    seats = facts["seats"]
    top = set(facts["ranking"][:seats])
    if len(top & set(counted)) < threshold(seats):
        return ["too_few_counted_in_top_eligible"]
    return []


def reachable_blocks(facts, record_round):
    """The blocks the stalled chain forges from the tip to the first slot of the record's round."""
    seats, rate = facts["seats"], facts["stalledBlocksPerRound"]
    rest_of_round = (seats - 1 - facts["tipSlot"]) * rate // seats
    return rest_of_round + max(0, record_round - facts["tipRound"] - 1) * rate


def check_protocol(entry, record, facts):
    """The protocol bump of the entry. With no block before the record's round, the first block above the tip is
    the one that opens the round, and the entry's height is that block's."""
    out = []
    if entry.get("protocolVersion") != facts["protocolVersion"] + 1:
        out.append("protocol_version_not_next")
    if not in_range(entry.get("height"), 2, U32_MAX):
        return out                                  # refused by the shape (bad_value:height)
    if entry["height"] <= facts["tip"]:
        out.append("protocol_height_not_above_tip")
    elif entry["height"] > facts["tip"] + max(1, reachable_blocks(facts, record["round"])):
        out.append("protocol_height_not_reached")
    return out


def advisories_of(record, facts):
    out = []
    seats = facts["seats"]
    if "ranking" in facts:
        top = sorted(facts["ranking"][:seats])
        if top != record["validators"]:
            out.append("set_differs_from_top_eligible")
    anchor = record["anchor"]["height"]
    for name, key in (("anchor_below_expected_mhp", "expectedMhp"), ("anchor_below_safe_bound", "safeBound")):
        if key in facts and anchor < facts[key]:
            out.append(name)
    return out


def is_accounts(value):
    return isinstance(value, list) and all(isinstance(v, str) and HEX64.match(v) for v in value)


def check_facts(facts):
    if not isinstance(facts, dict):
        raise InputError("the facts are an object")
    missing = [k for k in FACTS_REQUIRED if k not in facts]
    if missing:
        raise InputError("the facts lack " + ", ".join(missing))
    ints = [k for k in FACTS_REQUIRED if k not in ("genesisHash", "anchorBlockId")]
    if not all(is_int(facts[k]) and facts[k] >= 0 for k in ints):
        raise InputError("the facts' numbers are whole numbers of 0 or more")
    if not all(isinstance(facts[k], str) and HEX64.match(facts[k]) for k in ("genesisHash", "anchorBlockId")):
        raise InputError("genesisHash and anchorBlockId are 64 lowercase hexadecimal digits")
    if facts["seats"] < 1 or facts["tipSlot"] >= facts["seats"]:
        raise InputError("seats and tipSlot are out of range")
    for key in ("releaseFinalizedHeight", "expectedMhp", "safeBound"):
        if key in facts and not (is_int(facts[key]) and facts[key] >= 0):
            raise InputError(f"the fact {key} is a whole number of 0 or more (leave it out when it is not known)")
    for key in ("ranking", "registered"):
        if key in facts and not is_accounts(facts[key]):
            raise InputError(f"the fact {key} is a list of accounts of 64 lowercase hexadecimal digits "
                             "(leave it out when it is not known)")
    if "earlierRecords" in facts and not (
            isinstance(facts["earlierRecords"], list)
            and all(isinstance(pair, list) and len(pair) == 2 and all(is_int(v) for v in pair)
                    for pair in facts["earlierRecords"])):
        raise InputError("the fact earlierRecords is a list of [round, setId] pairs of whole numbers "
                         "(leave it out when there is none)")


def run(entry, facts, counted, directories, fresh=(), lead=2):
    """The whole check. Returns the report: ok, refusals, advisories, and (when the record is well formed) the
    record's hash, the entry's canonical text and fingerprint and the runbook checklist."""
    check_facts(facts)
    seats = facts["seats"]
    refusals, advisories = [], []
    not_checked = [k for k in FACTS_OPTIONAL if k not in facts]
    shape, record = check_shape(entry, seats)
    refusals += shape
    if record is None:
        return {"ok": False, "refusals": refusals, "advisories": advisories, "notChecked": not_checked}
    refusals += check_counted(counted, set(record["validators"]), seats)
    records = {}
    if not any(c.startswith("bad_value:counted") for c in refusals):
        records, codes, notes = read_records(counted, directories, set(fresh), facts)
        refusals += codes
        advisories += notes
        refusals += check_anchor_bound(record, records, facts["tip"])
        refusals += check_top_eligible(counted, facts)
    refusals += check_anchor_range(record, facts)
    refusals += check_round(record, facts, lead)
    refusals += check_set_id(record, facts)
    refusals += check_protocol(entry, record, facts)
    advisories += advisories_of(record, facts)
    digest = rc.recovery_hash(facts["chainId"], bytes.fromhex(facts["genesisHash"]), record["round"], record["setId"],
                              record["anchor"]["height"], bytes.fromhex(record["anchor"]["blockId"]),
                              [bytes.fromhex(v) for v in record["validators"]])
    return {"ok": not refusals, "refusals": refusals, "advisories": advisories, "recoveryHash": digest.hex(),
            "entryText": canonical_text(entry), "entryFingerprint": fingerprint(entry),
            "countedRecords": {v: records[v]["maxHeightPrevoted"] for v in sorted(records)},
            "notChecked": not_checked, "checklist": list(CHECKLIST) if not refusals else []}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="recovery_check.py", description=__doc__.split("\n")[0])
    parser.add_argument("--entry", required=True)
    parser.add_argument("--facts", required=True)
    parser.add_argument("--counted", required=True)
    parser.add_argument("--records", action="append", default=[])
    parser.add_argument("--fresh", action="append", default=[])
    parser.add_argument("--lead-rounds", type=int, default=2)
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    try:
        report = run(read_json(args.entry, "entry"), read_json(args.facts, "facts"), read_json(args.counted, "counted"),
                     args.records, args.fresh, args.lead_rounds)
    except InputError as error:
        print(f"recovery_check: {error}", file=sys.stderr)
        return 1
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    sys.stdout.write(text)
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError as error:
            print(f"recovery_check: {args.out}: {error}", file=sys.stderr)
            return 1
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
