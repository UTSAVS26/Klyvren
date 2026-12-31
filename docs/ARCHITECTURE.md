# How Klyvren is built

Status: 0.1.0-rc.1, release candidate, not audited. This page shows the parts of Klyvren and the path data takes through them, as diagrams. The exact bytes are in [FORMAT.md](FORMAT.md), the claims in [THREAT_MODEL.md](THREAT_MODEL.md), every limit in [LIMITS.md](LIMITS.md) and the life of each key in [KEY_LIFECYCLE.md](KEY_LIFECYCLE.md).

## 1. The parts

There are four Rust crates and one Python package. Each arrow means "uses".

```mermaid
flowchart TD
    application["Your program or script"]

    subgraph interfaces["Ways to use Klyvren"]
        command_line["klyvren-cli<br/>the klyvren program"]
        python_package["klyvren-python<br/>the Python package"]
        facade["klyvren<br/>the crate to depend on"]
    end

    core["klyvren-core<br/>sealing, hashing, key derivation,<br/>signatures, random numbers, self-test"]
    format["klyvren-format<br/>bytes only: header, blob layout,<br/>limits, no cryptography"]
    libraries["Audited libraries<br/>XChaCha20-Poly1305, Argon2id,<br/>HKDF-SHA-256, SHA-256, Ed25519,<br/>operating system random source"]

    application --> command_line
    application --> python_package
    application --> facade
    command_line --> core
    command_line --> format
    python_package --> core
    facade --> core
    core --> format
    core --> libraries
```

- `klyvren-format` never does cryptography and never panics on bad input. It only reads and writes bytes.
- `klyvren-core` does all the cryptography, with one algorithm for each job, and calls the audited libraries.
- The command line and the Python package add what a program needs around that: files, passphrase prompts, Unicode normalisation of text passphrases and Python types. They add no cryptography of their own.

## 2. Inside each crate

```mermaid
flowchart LR
    subgraph format_crate["klyvren-format"]
        header_folder["header/<br/>Header and PasswordParams<br/>checks the Argon2 limits"]
        blob_folder["blob/<br/>parse_blob, parse_header,<br/>build_blob, associated data"]
        format_constants["constants.rs<br/>every fixed number"]
    end

    subgraph core_crate["klyvren-core"]
        keys_folder["keys/<br/>Key and derive_key"]
        sealing_folder["sealing/<br/>cipher, sealing with a key,<br/>sealing with a passphrase"]
        signing_file["signing.rs<br/>Ed25519 with a context"]
        hashing_file["hashing.rs<br/>SHA-256, also streaming"]
        random_file["random.rs<br/>operating system random bytes,<br/>fails closed"]
        self_test_file["self_test.rs<br/>the published test vectors"]
    end

    sealing_folder --> blob_folder
    sealing_folder --> header_folder
    sealing_folder --> keys_folder
    sealing_folder --> random_file
    keys_folder --> random_file
    signing_file --> random_file
    self_test_file --> sealing_folder
    self_test_file --> signing_file
    self_test_file --> hashing_file
```

## 3. Sealing: from plaintext to a blob

```mermaid
flowchart TD
    start(["seal with a key or a passphrase"]) --> size_check{"Plaintext at most<br/>2^32 - 1 bytes?"}
    size_check -- "no" --> refuse_argument["Refused: invalid argument<br/>no secret is involved"]
    size_check -- "yes" --> nonce["Draw a fresh 24-byte nonce<br/>from the operating system<br/>the caller cannot supply one"]
    nonce --> which_mode{"Which mode?"}

    which_mode -- "key" --> use_key["The 32-byte key<br/>is the encryption key"]
    which_mode -- "passphrase" --> salt["Draw a 16-byte random salt"]
    salt --> cost_check{"Argon2 settings within<br/>the format limits?"}
    cost_check -- "no" --> refuse_argument
    cost_check -- "yes" --> argon["Argon2id turns the passphrase<br/>and salt into a 32-byte key"]

    use_key --> header["Write the header:<br/>magic, version, suite, mode,<br/>settings and salt in passphrase mode"]
    argon --> header
    header --> associated_data["Associated data =<br/>header + length of context + context"]
    associated_data --> encrypt["XChaCha20-Poly1305 encrypts<br/>and adds a 16-byte tag"]
    encrypt --> blob(["Blob = header + nonce + ciphertext + tag<br/>the context is not stored"])
```

If the random source fails at any draw, sealing stops with an error. No weaker fallback exists.

## 4. Opening: from a blob back to plaintext

Every refusal on this page gives the same single error, with no detail about the cause.

```mermaid
flowchart TD
    start(["open with a key or a passphrase"]) --> parse{"Header valid?<br/>magic, version 1, suite 1,<br/>mode 1 or 2, reserved field 0,<br/>full nonce and tag present,<br/>Argon2 settings within the format limits"}
    parse -- "no" --> same_error["Refused: operation failed<br/>always the same error"]
    parse -- "yes" --> mode_check{"Blob mode matches<br/>the way it is being opened?"}
    mode_check -- "no" --> same_error
    mode_check -- "key" --> size_check
    mode_check -- "passphrase" --> policy_check{"Within the open policy?<br/>default 256 MiB,<br/>10 passes, 4 lanes"}
    policy_check -- "no" --> same_error
    policy_check -- "yes" --> argon["Argon2id turns the passphrase<br/>and the stored salt into a key"]
    argon --> size_check{"Ciphertext at most<br/>2^32 - 1 bytes?"}
    size_check -- "no" --> same_error
    size_check -- "yes" --> decrypt{"XChaCha20-Poly1305<br/>tag valid for this key, header,<br/>context and nonce?"}
    decrypt -- "no" --> same_error
    decrypt -- "yes" --> plaintext(["Plaintext returned"])
```

The open policy is checked before Argon2 runs, so a hostile blob cannot make an application spend more memory or time than the policy allows. The command-line `inspect` command reads only the header and the nonce, and it checks nothing else.

## 5. Signing and verifying

```mermaid
flowchart LR
    message["Message"] --> signature_input
    context["Context"] --> signature_input
    signature_input["Signed bytes =<br/>KLYVREN-SIG-V1, a zero byte,<br/>length of context, context, message"]
    signature_input --> sign["Ed25519 signs<br/>with the signing key"]
    sign --> signature["64-byte signature"]

    signature --> verify
    signature_input -. "rebuilt from the same<br/>message and context" .-> verify
    verify{"Strict Ed25519<br/>verification with the<br/>verifying key"}
    verify -- "valid" --> accepted(["Accepted"])
    verify -- "anything else" --> rejected(["Rejected: operation failed"])
```

A signature made under one context does not verify under another, because the context is part of the signed bytes.

## 6. What the command line adds around the library

```mermaid
flowchart TD
    arguments["Command-line arguments"] --> limits_check{"Input within<br/>--max-input-mib?"}
    limits_check -- "no" --> file_error["Refused: file error<br/>nothing is written"]
    limits_check -- "yes" --> read_input["Read the input file<br/>or standard input"]
    read_input --> passphrase_step{"Passphrase mode?"}
    passphrase_step -- "yes" --> normalise["Normalise the text to Unicode NFKC"]
    passphrase_step -- "no" --> library_call
    normalise --> library_call["Call klyvren-core"]
    library_call --> result{"Succeeded?"}
    result -- "no" --> failure["Print one error line<br/>exit code 1, no output file"]
    result -- "yes" --> temporary["Write to a temporary file<br/>next to the target"]
    temporary --> link["Link it into place<br/>never overwrites, never follows a link,<br/>owner-only for decrypted output"]
    link --> done(["Output file appears<br/>all at once or not at all"])
```
