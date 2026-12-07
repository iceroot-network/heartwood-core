# The key file, version 1

A key file holds one seed under a passphrase. It is a new, local file: no block, transaction or
message of any network reads it, and nothing on a chain depends on its bytes. `heartwood key`
makes and changes it (see [operating.md](operating.md), section 12).

## Primitives

- **Key derivation:** Argon2id (RFC 9106), version 0x13, 32 bytes of output, no secret key and no
  associated data, from the passphrase's bytes and the file's 16-byte salt, with the cost in the
  header.
- **Seal:** XChaCha20-Poly1305 with the derived key, the file's 24-byte nonce and the **whole
  header** as the associated data.
- The implementations are RustCrypto's `argon2` 0.6.0 and `chacha20poly1305` 0.11.0 (pure Rust).

The passphrase is the bytes given, with no normalisation of text. The same characters composed or
typed another way are another passphrase.

## Layout

A file is exactly 146 bytes. Numbers are big-endian.

| Offset | Size | Field | Value |
| ---: | ---: | --- | --- |
| 0 | 8 | magic | `HWKEYSTR` |
| 8 | 2 | version | 1 |
| 10 | 1 | key kind | 1 = ML-DSA-65 seed |
| 11 | 1 | key derivation | 1 = Argon2id 0x13, 32 bytes out |
| 12 | 1 | cipher | 1 = XChaCha20-Poly1305 |
| 13 | 1 | reserved | 0 |
| 14 | 4 | memory | KiB |
| 18 | 4 | passes | Argon2id `t` |
| 22 | 4 | lanes | Argon2id `p` |
| 26 | 16 | salt | random for each file |
| 42 | 24 | nonce | random for each seal |
| 66 | 32 | key id | the id of the key the seed makes (public) |
| 98 | 32 | ciphertext | the seed, sealed |
| 130 | 16 | tag | Poly1305 |

The file records what the seed is a seed of (the key kind) and not what the key is used for: a
relay's node key and a delegate's consensus key are both kind 1, and the file that names the key
file (`node-key.json`, `delegates-v2.json`) says which it is. A reader checks the kind it wants, and
that the id in the header is the id its own file names. The node key needed no change of the format.

The header is bytes 0 to 97. The key id is `tagged_hash(KeyId, scheme byte, public key)` as the
chain computes the id of a key (for an ML-DSA-65 seed the 1,952-byte public key). It is in the header so that a file can say which key it holds
without the passphrase; it is only the file's own statement until the file is opened, when the
seed's key id must equal it.

## Reading

A reader refuses, before it derives anything:

- a file that is not exactly 146 bytes (a truncated file, or one with bytes after the tag);
- a wrong magic, an unknown key kind, key derivation or cipher, and a non-zero reserved byte;
- a version other than 1;
- a cost outside what it will run: lanes outside 1 to 16, memory below 8 KiB per lane or above
  1 GiB, passes outside 1 to 32.

Then it derives the key and decrypts. A wrong passphrase and any changed byte of the header or the
sealed seed fail the same way, with the same message: they cannot be told apart, by design. If the
seed decrypts but does not make the key id in the header, the file is refused.

## Writing

A writer seals only with a passphrase of at least 8 and at most 1,024 bytes and a cost of at
least 19 MiB (19,456 KiB) and 2 passes. The default is 256 MiB, 3 passes and 1 lane. Every seal
draws a fresh salt and a fresh nonce from the operating system's randomness, so changing the
passphrase never reuses either. A seed of all zero bytes is refused.

A new file is written to a temporary file beside the target (mode 0600, synced) and then hard-linked
into place, which fails if the target exists; a changed file is renamed over the old one. The
directory is synced. The target is therefore the old file or the new one, never a part of either.

A reader opens a key file only through a checked descriptor: the path must not be a link, it must
be a regular file owned by the user the command runs as (or by root), the file opened must be the file the path named (device and inode), and neither
its group nor others may have any permission over it (no bit of mode 0077 set; 0600 and 0400 are the modes the commands write and expect). A command that reads a key file and writes it back (`key change-passphrase`) holds an advisory lock on `.<name>.lock` beside it, so two such commands never run at once.

## Known answer

The file below was made by this implementation and decrypted again with libsodium's Argon2id and
XChaCha20-Poly1305. It holds an ML-DSA-65 seed of 32 bytes of `5a`, under the passphrase
`correct horse battery`, with 19,456 KiB, 2 passes and 1 lane.

```text
48574b455953545200010101010000004c000000000200000001223178376d634dd3101cc2d261f1cfb6fd1c1a7ef5b8e0d8f693ae85e68e754956a35e420e24808c1d69aff862f596b5fd4bb11130957bd7c992ca7c1eca1112827beac63791ec6141ca09b9166ff14abcd92874cb9b48d8b4aafbc3e947d3bd60ec9571e9d8c059d83b7f22900895e41160b2c35d5fa032
```

To check it by hand: take bytes 26 to 41 as the salt and bytes 42 to 65 as the nonce, derive 32 bytes
with Argon2id (memory 19,456 KiB, 2 passes, 1 lane) from the passphrase, and open bytes 98 to 145
with XChaCha20-Poly1305, the nonce and bytes 0 to 97 as the associated data.

## Threat model

Someone who copies the key file alone must guess the passphrase. Each guess costs the Argon2id work
specified by that file's authenticated header. New files default to 256 MiB and 3 passes. When the
node opens a file below the minimum for new files (less than 19 MiB of memory or fewer than 2
passes), it reports the file as weak and suggests `heartwood key change-passphrase`. It does not protect against a
process that can read the unlocked seed from memory, against a passphrase kept next to the file, or
against a weak passphrase. A changed file is detected, not repaired. The format does not hide that
a file is a key file, its kind, or its key id.
