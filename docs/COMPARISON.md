# Klyvren compared with other tools

Status: 0.1.0-rc.1, release candidate, not audited. This page says where Klyvren is the right choice and where another tool is better. The other tools are described from their public documentation and from how they are normally used; check each project for its current state before you decide.

## 1. At a glance

| Tool | Encrypts with | Signs | For other people | Large files | Track record |
|---|---|---|---|---|---|
| **Klyvren** | Key file or passphrase | Yes | No | 4 GiB, in memory | New, not audited |
| **age** | Recipient keys, SSH keys or passphrase | No | Yes | Any size | Widely used |
| **GnuPG** | Recipient keys or passphrase | Yes | Yes | Any size | Decades of use |
| **libsodium** | Building blocks you assemble | Yes | Yes | Your choice | Widely reviewed |
| **`openssl enc`** | Passphrase or raw key | No | No | Any size | Old, weak defaults |

What each one is:

- **Klyvren** is a toolkit with one file format, for Rust, Python and the command line.
- **age** is a small file encryption tool and format.
- **GnuPG** is a large tool for encryption, signing and key management, built on the OpenPGP standard.
- **libsodium** is a library of cryptographic building blocks, with bindings for many languages. It defines functions, not a file format.
- **`openssl enc`** is one command of the general OpenSSL toolkit. It does not support authenticated encryption modes.

"For other people" means encrypting a file so that someone who shares no secret with you can open it, using their public key.

## 2. When Klyvren is a good choice

- **You encrypt a file, a backup or a configuration secret at rest** with a key file or a passphrase, and you want the same sealed file to open from Rust, Python and the command line.
- **You store a value inside an application** (a token, a database field, a queued message) and want the purpose of the value bound to it. The `context` you pass must match when the value is opened, so a value sealed for one purpose cannot be opened as another.
- **You want one obvious way to do each job.** There is no algorithm to pick, no nonce to supply and no mode to configure, and every failure gives the same short error.
- **You want signing and sealing from one small tool,** for example to sign a release file and to seal its configuration.
- **You want to check the work yourself.** The test vectors are published and a second program, which shares no code with Klyvren, checks them (section 5).

## 3. When another tool is better

| You need | Use instead | Why |
|---|---|---|
| To send a file to someone who shares no secret with you | age or GnuPG | Klyvren has no key exchange. Both of these encrypt to a recipient's public key. |
| Files larger than 4 GiB, or data that does not fit in memory | age or GnuPG | They work in chunks. Klyvren seals one whole piece of data at a time. |
| Email encryption, or a team that already uses OpenPGP keys | GnuPG | It is the established tool for that, with the key servers and mail programs around it. |
| Network connections between programs | A TLS library (OpenSSL, rustls and others) | Klyvren protects data at rest. It is not a network protocol. |
| Low-level building blocks, or a language Klyvren does not cover | libsodium | It is a general library with bindings for most languages, and you design the format yourself. |
| Keys that must live in a hardware token or a key management service | The token or the service | Klyvren keeps keys in files. |
| A tool that has been independently audited today | A tool with a long public record, such as libsodium, age or GnuPG | Klyvren has had no independent review yet. |

If you only need to encrypt files to other people, age is the closest in spirit to Klyvren: a small design with few choices. It is much older and more widely used. Klyvren is not trying to replace it.

## 4. How the design differs

| Question | Klyvren | The usual alternative |
|---|---|---|
| Who chooses the nonce? | Nobody. Every seal draws a new random one, and no function accepts one. | libsodium and most low-level libraries take the nonce from the caller, and a repeated nonce breaks the encryption. |
| Who chooses the algorithms? | Nobody. There is one choice per job and nothing is negotiated. | GnuPG supports many algorithms and settings, which increases the chance of a weak choice. |
| What does a failure say? | One short error for a wrong key, a wrong context and a changed file. | Many tools report the reason, which can reveal more than intended. |
| Is there a file format? | Yes, fully specified byte by byte (`FORMAT.md`) and the same in all three forms. | libsodium defines functions, not a file format. You store the nonce and the version yourself. |
| Can a file lower its own protection? | No. The header is authenticated, and passphrase settings outside the allowed range are refused. | Depends on the tool. Check how it treats settings read from the file. |
| Is the data authenticated? | Always. Opening fails if one byte changed. | `openssl enc` with its older default modes encrypts without authentication, and it does not support authenticated modes. |

Fewer choices also mean less flexibility: if you need a different algorithm, Klyvren is the wrong tool.

## 5. What is not yet proven

Klyvren has had no independent security review. The algorithms are existing, widely reviewed ones, used as published, but the way Klyvren combines them and the code around them have not been looked at by outside experts. This is the largest difference from the tools above.

What exists in place of an audit:

- The claims it makes, and the ones it does not make, are in the [threat model](THREAT_MODEL.md), and each claim names the test that checks it.
- `klyvren self-test` checks your build against published test vectors.
- `tools/verify_vectors.py` checks the same vectors with different software (libsodium and Python's standard library), so a mistake in Klyvren's own code does not hide itself.
- The parsers are fuzzed on a schedule, and the reviewer's guide says where an outside reviewer should start: [the reviewer's guide](REVIEW_GUIDE.md).

Until a review is published, do not use Klyvren to protect real secrets. [Verify a release](VERIFY.md) shows how to check what you installed.

## 6. Quantum computers

The 256-bit symmetric encryption keeps about 128 bits of security against a quantum computer, which is generally considered enough. Ed25519 signatures do not survive one, as with most signature schemes in use today. A hybrid suite is planned after 1.0.0, and the file format already reserves room for it. See [the roadmap](ROADMAP.md).
