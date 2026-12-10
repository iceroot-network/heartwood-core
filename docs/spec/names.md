# Names

An account can hold one name. Validators and every other account share one namespace: a validator
uses the name of its account, and a vote names validators by those names. A name is a label, not
proof of identity: wallets and explorers always show the address next to it, with the name's age and
how often and when it last changed hands.

This file defines the syntax of a name, the rules a new name must meet, the lists those rules use,
the name record and the invariants of the registry. The operations that create or move names are in
`operations.md` (`NAME_REGISTER`, `NAME_CLAIM`, `VALIDATOR_REGISTER`).

Text marked PROVISIONAL (banned-words) rests on a decision that is still pending: the text of the
lists. The mechanism is fixed; the recommendation for the lists is written.

## 1. Syntax

A name is 1 to 20 bytes, each a lowercase ASCII letter `a` to `z` (bytes `0x61` to `0x7a`). It is
encoded `u8 len ‖ [len] bytes`. Any other length or byte is `bad_name`, refused while the body is
read. No digit, capital or symbol is allowed, so no digit can stand in for a look-alike letter.

A `VALIDATOR_REGISTER` may carry `len` 0, which means "use the name the account already holds"
(`operations.md`); every other place that carries a name needs `len` of 1 to 20.

```text
"alice"  →  05 61 6c 69 63 65
```

## 2. Rules for a new name

A name offered to `NAME_REGISTER`, or given in a `VALIDATOR_REGISTER`, is checked in this order after
the syntax. The first failure names the refusal.

| # | Rule | Refusal |
|---:|---|---|
| 1 | The name does not contain `iceroot` or `heartwood` as a substring, except in the genesis block (section 5) | `name_forbidden_substring` |
| 2 | The name is not exactly one of the reserved names (section 3) | `name_reserved` |
| 3 | The name does not contain any banned root of the list in force (section 4) as a substring | `name_banned` |
| 4 | No account holds the name | `name_taken` |

`NAME_CLAIM` does not repeat rules 1 to 3: the name already exists, and a name registered before a list
change stays valid. A claim needs the name to be held by the stated holder (`operations.md`).

## 3. Reserved names (PROVISIONAL (banned-words))

A reserved name is refused only when the whole name equals it. There are eleven:

| | | | | | |
|---|---|---|---|---|---|
| `admin` | `support` | `official` | `team` | `moderator` | `security` |
| `root` | `validator` | `system` | `help` | `staff` | |

`iceroot` and `heartwood` are covered by the substring rule of section 2, which is why the reserved
list does not repeat them. A name that merely contains a reserved name (`administrator`, `rootbeer`) is
not refused by this rule.

## 4. Banned words (PROVISIONAL (banned-words))

The banned list is part of this specification and ships as `banned-words-v1.txt`: one lowercase word
root per line, 50 to 150 roots; empty lines and lines that begin with `#` are comments. The list
text of version 1 is in force on the public test network from height 1 (`names.listVersion` 1) and is still
marked a draft awaiting review; a change to it is a new version (see "Versions" below), never an edit of
version 1. This file does not repeat it. The vectors of class
`I07` use it.

- **Matching.** A name is refused if some root of the list is a substring of the name: the root's
  bytes appear contiguously in the name's bytes. Case does not arise (names are lowercase). A root
  matches wherever it occurs, at the start, the end or the middle.
- **Versions.** The list, together with the reserved names of section 3, is versioned by the milestone
  key `names.listVersion` (1 at the fresh genesis). A change of the list, or of the reserved names, is a
  new version file and a release that sets the new version from an activation height. The rules apply
  with the version in force at the block's height. A name registered before a change stays valid, and
  the change never moves or frees a name.
- **The aim, not a claim.** The list is chosen so that no word of a standard English dictionary of
  about 100,000 words contains a root by accident. The reference ships a checker
  (`python3 -m idref.banned --dict FILE`, in `tools/idref`) that tests a list against a dictionary file
  the reader supplies: it reports the roots that sit inside some word, and the list's own problems
  (50 to 150 roots, lowercase letters, 4 to 20 long, none repeated or inside another). Version 1 has not been checked against a standard
  dictionary, and a root can still sit inside an ordinary word or a place name; each such hit is
  decided by the reviewers before the list is final.
- **Outside consensus.** Wallets and explorers show verified labels from a label list, hide
  offensive names with a display blocklist, flag look-alikes of verified names and warn before sending
  to an unverified name. Those lists are shipped in releases and updated over HTTPS without a signing
  key; they have no effect on any rule of this file.

## 5. The genesis block

Inside the genesis block (height 1) the substring rule of section 2 (rule 1) is lifted, so the team's
own names may contain `iceroot` or `heartwood`. It is lifted for `NAME_REGISTER` and for
`VALIDATOR_REGISTER`. Rules 2 to 4 and the syntax apply as at any height. After height 1 the
substring rule applies without exception, and no later block can register such a name.

## 6. Moving a name

A name never becomes free: there is no renewal, no expiry and no operation that gives a name up. It
moves in exactly one way, `NAME_CLAIM` (`operations.md`):

- The holder signs an authorization off chain. It names the recipient and an expiry height and is
  bound to the holder's current nonce.
- The recipient is a fresh account: the claim is its first transaction (nonce 1), so a name never
  moves onto an account with a history.
- The claim advances the holder's nonce, so any transaction by the holder (the claim included) voids
  every other open authorization of that holder.
- The name of an account that is or ever was a validator never moves.
- After a transfer the old account holds no name and may register a new one.
- Sales and any market for names are outside consensus.

## 7. The name record and the registry

| Field | Size | Meaning |
|---|---:|---|
| name | 1 + len | the name |
| holder | 32 | the account's address |
| registration height | 4 | the height of the `NAME_REGISTER` or `VALIDATOR_REGISTER`, or 1 for a genesis name |
| transfer count | 4 | the number of claims; 0 at registration |
| last claim height | 4 | the height of the latest claim; 0 if the name was never claimed |

About 16 bytes beyond the name. The registry keeps these invariants after every transaction:

1. each name is held by exactly one account, and each account holds at most one name;
2. the holder recorded in the name record is the account that holds the name;
3. a validator's name is its account's name; a validator registered with a held name does not change
   the name record;
4. the name record of a name that moved keeps its registration height.

## 8. Examples

Results for a name offered to `NAME_REGISTER` by an account that holds no name, at a height above 1,
with version 1 of the list in force. "Held" means another account already holds the name.

| Name | Result |
|---|---|
| `alice` | accepted |
| `a` | accepted |
| `abcdefghijklmnopqrst` (20 letters) | accepted |
| `abcdefghijklmnopqrstu` (21 letters) | `bad_name` |
| empty (length 0) | `bad_name` |
| `Alice` | `bad_name` |
| `alice1` | `bad_name` |
| `al-ice` | `bad_name` |
| `al ice` | `bad_name` |
| `iceroot` | `name_forbidden_substring` |
| `myheartwoodpool` | `name_forbidden_substring` |
| `iceroo` | accepted |
| `admin` | `name_reserved` |
| `administrator` | accepted |
| `rootbeer` | accepted |
| `validatoraa` | accepted |
| `xscammerx` | `name_banned` (the root `scammer` is on version 1) |
| `alice` when held | `name_taken` |

The same names at height 1: `iceroot` and `myheartwoodpool` are accepted; every other row is as above.

## 9. Refusal codes of this file

`bad_name` (stage 1, with the body decoding of `operations.md`), `name_forbidden_substring`,
`name_reserved`, `name_banned`, `name_taken` (stage 3). The operations add `already_has_name`,
`name_given_but_held` and `name_missing` (`operations.md`).
