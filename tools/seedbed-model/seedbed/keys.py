"""The key provider: where every public key and every signature of a built transaction or offer comes from.

    key(label) -> 1,952 bytes        sign(key, message) -> 3,309 bytes        verify(key, message, signature) -> bool

`sign` takes the key a `key(label)` call returned; a provider that signs by label remembers which label each key belongs to.
`sign_other(key, message)` is the signature of a description entry marked `valid: false`: one made over another message.

`StandIn` is the default and writes `vectors/ac`: the synthetic key and signature streams that the README of that set
defines, verified by recomputation. `Fake` is a second pair of streams under other prefixes, for the tests that show that
every key and signature of a record comes through the provider.

`Fixture` is the provider of the signed set (`vectors/ac-signed`): real ML-DSA-65 keys and signatures, read from a fixture
that `tools/sign-fixtures` makes from public seeds. This model has no ML-DSA: it plans the keys and the messages it needs,
the tool signs them, and the next plan reads the result, until nothing is missing.

`Pipe` is the provider of the driver's key pool (op `pool` of `driver.py`): the caller holds the secret keys and the model asks
it, on the driver's own pipe, for the public key of each pool index it needs and for each signature, as the identity stage's
model server does. It is the provider of the random sequences of the harness's differential level and of its headless chains.

`base.synth_key`, `base.synth_sig` and `base.signature_ok` call the provider in use; `base.filler_sig` is always the
stand-in stream, for the places that need a signature only as bytes of the right length.
"""

import contextlib

from . import base


class StandIn:
    """Synthetic keys and signatures of exact length (vectors/ac/README.md): streams of SHA-256 blocks."""

    name = "stand-in"
    KEY_PREFIX = b"idref/synthetic-key/"
    SIG_PREFIX = b"idref/synthetic-signature/"

    def key(self, label):
        k = base.stream(self.KEY_PREFIX + label.encode(), base.PUBLIC_KEY_LEN)
        assert any(k[32:])
        return k

    def sign(self, key, message):
        return base.stream(self.SIG_PREFIX + base.sha256(key) + message, base.SIGNATURE_LEN)

    def sign_other(self, key, message):
        """A signature over another message (the message and one zero byte): a model-level stand-in for a signature that
        does not verify."""
        return self.sign(key, message + b"\x00")

    def verify(self, key, message, signature):
        return key is not None and signature == self.sign(key, message)


class Fake(StandIn):
    """A second pair of streams, and a log of every call: tests only."""

    name = "fake"
    KEY_PREFIX = b"seedbed/fake-key/"
    SIG_PREFIX = b"seedbed/fake-signature/"

    def __init__(self):
        self.keys = {}            # label -> key
        self.signed = []          # (key, message, signature)

    def handed_out(self):
        return dict(sorted(self.keys.items()))

    def key(self, label):
        self.keys[label] = super().key(label)
        return self.keys[label]

    def sign(self, key, message):
        sig = super().sign(key, message)
        self.signed.append((key, message, sig))
        return sig


SEED_PREFIX = b"heartwood ac vector seed/"
SEED_LABEL_PREFIX = "ac/"
REQUESTS_FORMAT = "heartwood-sign-requests/1"
FIXTURE_FORMAT = "heartwood-sign-fixture/1"


def seed_of(label):
    """The public 32-byte seed of the key label `label` (for example `account/alice`), in hex: SHA-256 of a fixed prefix and
    the label."""
    return base.sha256(SEED_PREFIX + label.encode("ascii")).hex()


class SignedModeError(Exception):
    """The signed mode was asked for something it does not write."""


class Fixture:
    """Keys and signatures from a signature fixture (`heartwood-sign-fixture/1`), and the requests for the ones it lacks.

    A key label `x` is the seed label `ac/x` of the fixture. `key` and `sign` answer from the fixture; a miss is recorded
    and answered with a placeholder of the right length that verifies as itself, so that a planning run reaches the same
    verdicts, and that is never written: a set is written only when nothing is missing (`complete`). `verify` accepts a
    signature only if the fixture holds exactly that signature, made over that message by the seed of that key: no
    signature that the signing tool's two verifiers did not accept can be accepted here. There is no way to ask this
    provider for a signature over another message, and a key it did not hand out cannot sign."""

    name = "fixture"

    def __init__(self, fixture=None):
        self.keys = {}                 # seed label -> key
        self.sigs = {}                 # (seed label, SHA-256 of the message) -> signature
        self.by_signature = {}         # (SHA-256 of the message, signature) -> the key that made it
        self.label_of = {}             # key -> seed label, for every key handed out
        self.fixture_signatures = set()    # (seed label, message) of every signature the fixture holds
        if fixture:
            if fixture.get("format") != FIXTURE_FORMAT:
                raise SignedModeError("not a " + FIXTURE_FORMAT + " file")
            for label, key in fixture.get("keys", {}).items():
                self.keys[label] = bytes.fromhex(key)
            for s in fixture.get("signatures", []):
                msg, sig = bytes.fromhex(s["message"]), bytes.fromhex(s["signature"])
                self.sigs[(s["seed"], base.sha256(msg))] = sig
                self.by_signature[(base.sha256(msg), sig)] = self.keys.get(s["seed"])
                self.fixture_signatures.add((s["seed"], msg))
        self.used_labels = set()
        self.requests = {}             # (seed label, message) of every signature asked for
        self.missing_keys = set()
        self.missing_sigs = set()

    @property
    def complete(self):
        return not self.missing_keys and not self.missing_sigs

    def key(self, label):
        seed_label = SEED_LABEL_PREFIX + label
        self.used_labels.add(seed_label)
        k = self.keys.get(seed_label)
        if k is None:
            self.missing_keys.add(seed_label)
            k = base.stream(b"seedbed/pending-key/" + seed_label.encode(), base.PUBLIC_KEY_LEN)     # never written
        self.label_of[k] = seed_label
        return k

    def sign(self, key, message):
        seed_label = self.label_of.get(key)
        if seed_label is None:
            raise SignedModeError("a key that the provider did not hand out cannot sign")
        self.requests[(seed_label, message)] = None
        digest = base.sha256(message)
        sig = self.sigs.get((seed_label, digest))
        if sig is None:
            self.missing_sigs.add((seed_label, message))
            sig = base.stream(b"seedbed/pending-signature/" + seed_label.encode() + b"/" + message, base.SIGNATURE_LEN)   # never written
            self.by_signature[(digest, sig)] = key
        return sig

    def sign_other(self, key, message):
        raise SignedModeError("the signed mode writes no signature over another message (a `valid: false` entry)")

    def verify(self, key, message, signature):
        return key is not None and self.by_signature.get((base.sha256(message), signature)) == key

    def handed_out(self):
        """{key label: key} of every key asked for."""
        return {label[len(SEED_LABEL_PREFIX):]: self.keys[label] for label in sorted(self.used_labels) if label in self.keys}

    def request_document(self):
        """The requests of this run (`heartwood-sign-requests/1`): the seed of every label used, and every (label, message)
        signed, sorted."""
        labels = sorted(self.used_labels)
        return {"format": REQUESTS_FORMAT,
                "seeds": {label: seed_of(label[len(SEED_LABEL_PREFIX):]) for label in labels},
                "requests": [{"seed": label, "message": m.hex()} for label, m in sorted(self.requests)]}

    def unused(self):
        """What the fixture holds and this run did not ask for: (key labels, (label, message) pairs)."""
        return sorted(set(self.keys) - self.used_labels), sorted(self.fixture_signatures - set(self.requests))


class Recorded:
    """The provider of stored bytes whose signatures this model cannot check (`"signatures": "recorded"` in a driver request): a
    transaction of a chain that another tool signed, which every node that took its block already judged with the production
    verifier. Keys and signatures to be made go to the provider underneath; `verify` accepts a signature of the length of a signature
    for a key of the length of a key that the provider underneath does not accept, and counts it. It is never the default, and the
    answer that used it says how many signatures it took as recorded."""

    name = "recorded"

    def __init__(self, inner):
        self.inner = inner
        self.unchecked = 0

    def key(self, label):
        return self.inner.key(label)

    def sign(self, key, message):
        return self.inner.sign(key, message)

    def sign_other(self, key, message):
        return self.inner.sign_other(key, message)

    def verify(self, key, message, signature):
        if key is None or len(key) != base.PUBLIC_KEY_LEN or len(signature) != base.SIGNATURE_LEN:
            return False
        if self.inner.verify(key, message, signature):
            return True
        self.unchecked += 1
        return True


class Verified:
    """The provider of stored bytes whose signatures the CALLER judges (`"signatures": "verified"` in a driver request): the same
    chain as `Recorded`, but a signature that the provider underneath does not accept is sent to the caller on the driver's pipe
    (`("verify", {"key": hex, "message": hex, "signature": hex})`, answered by `{"ok": bool}`), which answers with the production
    verifier. The model then judges signature validity through a verifier it does not contain; a signature the caller refuses is
    refused here (`bad_signature` as ever), and the answer counts how many signatures went to the caller
    (`caller_verified_signatures`). Never the default."""

    name = "verified"

    def __init__(self, inner, call):
        self.inner = inner
        self.call = call
        self.asked = 0

    def key(self, label):
        return self.inner.key(label)

    def sign(self, key, message):
        return self.inner.sign(key, message)

    def sign_other(self, key, message):
        return self.inner.sign_other(key, message)

    def verify(self, key, message, signature):
        if key is None or len(key) != base.PUBLIC_KEY_LEN or len(signature) != base.SIGNATURE_LEN:
            return False
        if self.inner.verify(key, message, signature):
            return True
        self.asked += 1
        answer = self.call("verify", {"key": key.hex(), "message": message.hex(), "signature": signature.hex()})
        if not isinstance(answer, dict) or not isinstance(answer.get("ok"), bool):
            raise PipeError(f"the caller's answer to a verify call has no boolean ok: {answer!r}")
        return answer["ok"]


POOL_MAX = 100_000


class PipeError(Exception):
    """The key pool on the pipe was asked for something it does not give, or the caller did not answer as the protocol says."""


class Pipe:
    """Keys and signatures asked of the caller on the driver's pipe (`pool`).

    `call(name, args)` writes one request line and returns the caller's one answer line as an object: `("key", {"index": i})`
    is answered by `{"key": hex}` and `("sign", {"key": i, "message": hex})` by `{"sig": hex}`. A key label is given the next
    pool index the first time it is asked for, so one run of the same scenario takes the same indexes; the caller's reply to a
    `key` call is kept, and so is its reply to a `sign` call (the signing is deterministic: the same key and message give the
    same signature, and nothing is asked twice). A `sign` for a key that this provider did not hand out stops the model. A
    signature over another message (`sign_other`) is never asked for: the pool signs only honestly built message bytes and the
    model edits nothing after a signature. `verify` accepts a signature only if the caller made exactly that signature, for
    that key and message, on this pipe: the model has no ML-DSA, and what the caller signed it checked with the production
    verifier before it answered."""

    name = "pipe"

    def __init__(self, call, size=POOL_MAX):
        if not 1 <= size <= POOL_MAX:
            raise PipeError(f"the pool size is 1 to {POOL_MAX}")
        self.call = call
        self.size = size
        self.index_of_label = {}       # key label -> pool index, in the order the labels were first asked for
        self.key_of_index = {}         # pool index -> public key, as the caller answered
        self.index_of_key = {}         # public key -> pool index, for every key handed out
        self.sig_of = {}               # (pool index, message) -> signature
        self.by_signature = {}         # (SHA-256 of the message, signature) -> the key whose holder made it
        self.calls = {"key": 0, "sign": 0}

    def _ask(self, name, args, member, length):
        self.calls[name] += 1
        answer = self.call(name, args)
        if not isinstance(answer, dict) or member not in answer:
            raise PipeError(f"the caller's answer to a {name} call has no {member}: {answer!r}")
        try:
            raw = bytes.fromhex(answer[member])
        except (TypeError, ValueError):
            raise PipeError(f"the caller's {member} is not hexadecimal") from None
        if len(raw) != length:
            raise PipeError(f"the caller's {member} is {len(raw)} bytes, not {length}")
        return raw

    def key(self, label):
        index = self.index_of_label.get(label)
        if index is None:
            index = len(self.index_of_label)
            if index >= self.size:
                raise PipeError("the key pool is used up")
            self.index_of_label[label] = index
        key = self.key_of_index.get(index)
        if key is None:
            key = self._ask("key", {"index": index}, "key", base.PUBLIC_KEY_LEN)
            if key in self.index_of_key:
                raise PipeError(f"the caller gave one public key for the pool indexes {self.index_of_key[key]} and {index}")
            self.key_of_index[index] = key
            self.index_of_key[key] = index
        return key

    def sign(self, key, message):
        index = self.index_of_key.get(key)
        if index is None:
            raise PipeError("a key that the pool did not hand out cannot sign")
        sig = self.sig_of.get((index, message))
        if sig is None:
            sig = self._ask("sign", {"key": index, "message": message.hex()}, "sig", base.SIGNATURE_LEN)
            self.sig_of[(index, message)] = sig
            self.by_signature[(base.sha256(message), sig)] = key
        return sig

    def sign_other(self, key, message):
        raise PipeError("the pool makes no signature over another message (a `valid: false` entry)")

    def verify(self, key, message, signature):
        return key is not None and self.by_signature.get((base.sha256(message), signature)) == key

    def handed_out(self):
        """{key label: key} of every key asked for, in pool order."""
        return {label: self.key_of_index[i] for label, i in sorted(self.index_of_label.items(), key=lambda kv: kv[1]) if i in self.key_of_index}


_CURRENT = [StandIn()]


def current():
    return _CURRENT[-1]


@contextlib.contextmanager
def use(provider):
    """Run a block of code with `provider` as the provider in use."""
    _CURRENT.append(provider)
    try:
        yield provider
    finally:
        _CURRENT.pop()
