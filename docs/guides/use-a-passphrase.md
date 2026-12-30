# Use a passphrase

No key file to look after: the passphrase is the key. Opening is slow on purpose, so guessing a passphrase is slow too.

## 1. Choose a passphrase

Use a long one. Klyvren cannot make a weak passphrase strong: four random words beat one clever word.

```cli
$ printf 'a long passphrase' > passphrase.txt
```

```python
import klyvren

passphrase = "a long passphrase"
```

```rust
let passphrase = b"a long passphrase";
```

> **Keep it out of your shell history.** On the command line the passphrase comes from a file (`--passphrase-file`), never from an argument.

## 2. Seal with the passphrase

The passphrase is stretched into a key with Argon2id, using 64 MiB of memory and 3 passes unless you ask for more. The settings are stored in the file header, which is public.

```cli
$ klyvren seal --passphrase --passphrase-file passphrase.txt \
    --input .env --output .env.sealed \
    --context production
```

```python
blob = klyvren.seal_with_passphrase(passphrase, data, b"production")
```

```rust
use klyvren::seal_with_passphrase;

let blob = seal_with_passphrase(passphrase, &data, b"production")?;
```

## 3. Open it again

```cli
$ klyvren open --passphrase --passphrase-file passphrase.txt \
    --input .env.sealed --output .env \
    --context production
```

```python
same = klyvren.open_with_passphrase(passphrase, blob, b"production")
```

```rust
use klyvren::open_with_passphrase;

let same = open_with_passphrase(passphrase, &blob, b"production")?;
```

A wrong passphrase gives the same single error as a changed file.

## 4. Choose the cost

Raise the settings when sealing for data that needs more protection. The file records them. When opening, the most that is accepted is limited, so a hostile file cannot ask for gigabytes of memory: raise the limit to match.

```cli
$ klyvren seal --passphrase --passphrase-file passphrase.txt \
    --memory-mib 128 --iterations 4 \
    --input .env --output .env.sealed --context production
$ klyvren open --passphrase --passphrase-file passphrase.txt \
    --max-memory-mib 128 \
    --input .env.sealed --output .env --context production
```

```python
blob = klyvren.seal_with_passphrase(passphrase, data, b"production", memory_mib=128, iterations=4)
same = klyvren.open_with_passphrase(passphrase, blob, b"production", max_memory_mib=128)
```

```rust
use klyvren::{
    OpenPolicy, PassphraseCost, open_with_passphrase_and_policy, seal_with_passphrase_and_cost,
};

let cost = PassphraseCost::new().with_memory_kib(128 * 1024).with_iterations(4);
let blob = seal_with_passphrase_and_cost(passphrase, &data, b"production", cost)?;

let policy = OpenPolicy::new().with_max_memory_kib(128 * 1024);
let same = open_with_passphrase_and_policy(passphrase, &blob, b"production", policy)?;
```

The header is public. See how a file was locked, without any secret:

```cli
$ klyvren inspect --input .env.sealed
```

Every limit and its default is in [LIMITS.md](LIMITS.md).
