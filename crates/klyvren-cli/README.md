# klyvren-cli

The `klyvren` command-line tool: `generate-key`, `seal`, `open`, `hash`, `derive-key`, `generate-signing-key`, `sign`, `verify`, `inspect` and `self-test`.

```
cargo install klyvren-cli
klyvren generate-key --output my.key
klyvren seal --key-file my.key --input notes.txt --output notes.sealed
klyvren open --key-file my.key --input notes.sealed
klyvren self-test
```

Files are never overwritten, passphrases are never taken from arguments, and every failure to open or verify prints the same message and exits with code 1.

> **Experimental. Not independently audited.**

Licence: MIT or Apache-2.0, at your option.
