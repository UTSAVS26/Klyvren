# Real uses

Six jobs Klyvren does well, each with the commands to do it. The commands are for the command line; the Python and Rust forms are in [Seal and open a file](seal-and-open.md) and [Use a passphrase](use-a-passphrase.md), and the result is the same file.

Klyvren has had no independent review yet, so do not use it for real secrets until that is published. See [Klyvren compared with other tools](../COMPARISON.md) for when another tool is the better choice.

## 1. Keep a .env file out of the repository

A `.env` file holds passwords and tokens, so it must not sit in the repository in plain text. Seal it, commit the sealed file, and keep the key somewhere else.

```cli
$ klyvren generate-key --output app.key
$ klyvren seal --key-file app.key --input .env --output .env.sealed --context production
```

Add the plain file and the key to `.gitignore`, then commit only `.env.sealed`:

```text
.env
app.key
```

When the application is deployed, open the file with the same key and context:

```cli
$ klyvren open --key-file app.key --input .env.sealed --output .env --context production
```

Keep `app.key` in a password manager or in the secret store of the system that deploys the application, never in the repository. If someone changes `.env.sealed`, or the key or context is wrong, opening fails with the same single error and writes nothing.

## 2. Back up a folder with a passphrase

Pack the folder into one archive, seal the archive, and delete the plain copy. With `--passphrase` alone, Klyvren asks for the passphrase at the terminal and hides what you type.

```cli
$ tar -czf backup.tar.gz documents
$ klyvren seal --passphrase --input backup.tar.gz --output backup.tar.gz.sealed --context backup
$ rm backup.tar.gz
```

To restore:

```cli
$ klyvren open --passphrase --input backup.tar.gz.sealed --output backup.tar.gz --context backup
$ tar -xzf backup.tar.gz
```

For a scheduled job that cannot answer a prompt, put the passphrase in a file that only the job can read and give `--passphrase-file` instead.

> **A lost passphrase cannot be recovered.** Write it down and keep that copy apart from the backup. The sealed file shows how much work opening needs: `klyvren inspect --input backup.tar.gz.sealed`.

A backup larger than 4 GiB is refused. For those, use a tool that works in chunks, such as age; see [the comparison](../COMPARISON.md).

## 3. Protect a value inside an application

A token, an access key for a service or a private field can be stored sealed in a database. The context names the purpose, so a value sealed for one user cannot be opened as another user's.

```python
import os
import klyvren
from klyvren import Key

# Made once, with Key.generate().export().hex(), and kept in the secret store.
key = Key.from_bytes(bytes.fromhex(os.environ["APP_KEY_HEX"]))

stored = klyvren.seal_with_key(key, b"sk_live_example", b"user:42:api-token")

token = klyvren.open_with_key(key, stored, b"user:42:api-token")
```

Opening with `b"user:43:api-token"` raises `klyvren.KlyvrenError` ("operation failed"), the same error as a wrong key or a changed value. Store the sealed bytes in a binary column. Add a version to the context if you may need to change what is sealed, such as `b"api-token:v2:user:42"`.

Python cannot wipe a secret from memory once it holds a copy; the [threat model](../THREAT_MODEL.md) says what that means.

## 4. Sign a release and let others check it

A signature proves that a file came from the holder of the secret key and has not changed. Keep the secret key private and publish the public key, for example on your website.

```cli
$ klyvren generate-signing-key --secret-output secret.key --public-output public.key
$ klyvren sign --signing-key-file secret.key --input release.tar.gz --output release.sig --context release
```

Publish `release.tar.gz`, `release.sig` and `public.key` together. Anyone can check them:

```cli
$ klyvren verify --verifying-key-file public.key --signature-file release.sig --input release.tar.gz --context release
signature ok
```

If one byte of the file, the signature or the context is different, `verify` prints `klyvren: operation failed` and exits with 1. Someone who can change the file on your website can change the public key there too, so also publish the public key through a second route, such as your repository.

## 5. Give each purpose its own key

One key file can produce a separate key for each job, so a leak of one does not open the others.

```cli
$ klyvren derive-key --key-file app.key --label database --output database.key
$ klyvren derive-key --key-file app.key --label backups --output backups.key
```

The same parent key and label always give the same derived key, so you can make it again when it is needed and keep only `app.key`. Different labels give unrelated keys.

## 6. Check a download and read a file's label

When a project publishes the SHA-256 hash of a file, check yours against it:

```cli
$ klyvren hash --input release.tar.gz --check 1f4c9e0a…
hash matches
```

Paste the full 64 digits of the published hash in place of the shortened one. If the file is different, the command fails with the usual single error. Without `--check`, `hash` prints the hash.

To see what a sealed file is without opening it, ask for its header:

```cli
$ klyvren inspect --input backup.tar.gz.sealed
Klyvren sealed blob, format version 1, classical suite
mode: passphrase (Argon2id)
  memory: 65536 KiB, iterations: 3, lanes: 1
total size: 247 bytes
```

`inspect` reads only the first 64 bytes, so it is instant on a large file. It checks nothing about the contents.

## 7. What to do next

- Read what Klyvren does and does not protect against: [the threat model](../THREAT_MODEL.md).
- Learn how failures look and what each exit code means: [Errors](../ERRORS.md).
- See every limit in one table: [Limits and defaults](../LIMITS.md).
