# Seal and open a file

Protect a file so it is unreadable without the key, and refused if anyone changes it. About two minutes.

## 1. Make a key

A key is 32 random bytes. Make it once and keep it apart from the files it protects: anyone who has both can open them.

```cli
$ klyvren generate-key --output app.key
```

```python
import klyvren

key = klyvren.generate_key()
```

```rust
use klyvren::Key;

let key = Key::generate()?;
```

> **Keep the key apart from the file.** A key that sits next to the sealed file protects nothing. The command line never overwrites an existing key file.

## 2. Seal the file

The context is a label that says what the data is for, such as `production`. It is not stored in the file, so the same text must be given again to open it. A file sealed for one context cannot be opened for another.

```cli
$ klyvren seal --key-file app.key \
    --input .env --output .env.sealed \
    --context production
```

```python
data = open(".env", "rb").read()
blob = klyvren.seal_with_key(key, data, b"production")
```

```rust
use klyvren::seal_with_key;

let blob = seal_with_key(&key, &data, b"production")?;
```

Look inside the sealed file and nothing readable is there: the bytes start with the format marker `KLV1`, and the rest looks random.

## 3. Open it again

The same key and the same context give the original file back.

```cli
$ klyvren open --key-file app.key \
    --input .env.sealed --output .env \
    --context production
```

```python
same = klyvren.open_with_key(key, blob, b"production")
assert same == data
```

```rust
use klyvren::open_with_key;

let same = open_with_key(&key, &blob, b"production")?;
assert_eq!(same, data);
```

## 4. If it fails

A wrong key, a wrong context, a damaged file and a file that was changed all give the same single error, and nothing about the reason. This is deliberate: a message that said why would help an attacker.

```cli
$ klyvren open --key-file app.key --input .env.tampered --output x.env
klyvren: operation failed
```

The command line exits with code 1. Python raises `klyvren.KlyvrenError`. Rust returns `klyvren::Error`. See [ERRORS.md](ERRORS.md) for every exit code.
