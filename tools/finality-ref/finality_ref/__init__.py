"""Reference implementation of the finality rules, in Python 3 with the standard library only.

Signatures are opaque bytes here: this code judges structure, order, sets and tallies. Every
signature verdict belongs to the Rust side.
"""

VERSION = "1"
