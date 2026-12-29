# Speed and memory

Status: 0.1, experimental. This page records how long the command-line tool takes and how much memory it holds, so a program that uses Klyvren can plan for it. The numbers come from one machine and one run; yours will differ. The figures show the size of the cost, not a promise.

## 1. How the numbers were made

- **Program:** `klyvren` built with `cargo build --release -p klyvren-cli`, version 0.1.0-alpha.3.
- **Machine:** Windows 11, Intel 12 cores / 14 threads, 32 GiB of memory.
- **Method:** `python tools/measure_performance.py target/release/klyvren.exe` runs the real program, takes the median time of 3 runs and records the most memory the program held at any moment, polled every 2 ms. The data is random bytes in a file on disk.
- **What a time includes:** starting the program, reading the file, the work, and writing the output file. For small files this is mostly the cost of starting a program, so the speed column is only meaningful for 10 MiB and above.
- Run the same script on your machine and compare. Criterion benchmarks of the library alone (no program start, no file) run with `cargo bench -p klyvren-core`.

## 2. Sealing and opening with a key

| Data | Operation | Time | Speed | Peak memory |
|---|---|---|---|---|
| 1 MiB | hash | 48 ms | 21 MiB/s | 9 MiB |
| 1 MiB | seal | 65 ms | 15 MiB/s | 14 MiB |
| 1 MiB | open | 60 ms | 17 MiB/s | 13 MiB |
| 10 MiB | hash | 57 ms | 177 MiB/s | 9 MiB |
| 10 MiB | seal | 116 ms | 86 MiB/s | 46 MiB |
| 10 MiB | open | 113 ms | 89 MiB/s | 36 MiB |
| 100 MiB | hash | 166 ms | 601 MiB/s | 9 MiB |
| 100 MiB | seal | 618 ms | 162 MiB/s | 338 MiB |
| 100 MiB | open | 568 ms | 176 MiB/s | 238 MiB |

What this means:

- **Time grows in step with the size** once the program start no longer dominates: about 160 to 180 MiB per second for sealing and opening on this machine, and 600 MiB per second for hashing.
- **Hashing streams.** `hash` reads the file in pieces and holds about 9 MiB however large the file is.
- **Sealing and opening hold the whole file.** The data is read into memory, the result is built in memory, and then it is written. Plan for about 3.4 times the data size when sealing and 2.4 times when opening (338 MiB and 238 MiB for 100 MiB). The 4 GiB limit of the format and the `--max-input-mib` limit of the command line (default 4096 MiB) keep a single operation bounded, but a 4 GiB file needs well over 8 GiB of free memory to seal.

## 3. Sealing and opening with a passphrase

The cost is set by Argon2, not by the data. The data here is one byte. The time and memory are close to the Argon2 memory setting, because Argon2 fills that much memory.

| Setting | Operation | Time | Peak memory |
|---|---|---|---|
| least (19 MiB, 2 passes, 1 lane) | seal | 118 ms | 28 MiB |
| least | open | 94 ms | 28 MiB |
| default (64 MiB, 3 passes, 1 lane) | seal | 259 ms | 73 MiB |
| default | open | 264 ms | 73 MiB |
| heavy (256 MiB, 3 passes, 1 lane) | seal | 982 ms | 265 MiB |
| heavy | open | 998 ms | 265 MiB |

What this means:

- **Opening costs the same as sealing.** Whoever guesses a passphrase pays the same time and memory for each guess as you pay to open the file. The default (64 MiB, and a time that depends on the computer: about a quarter of a second on a fast one) is what each guess costs an attacker on one core, before any speed-up from specialised hardware.
- **Memory is the Argon2 memory plus about 9 MiB** for the program itself.
- **More passes and more lanes** raise the time and, for lanes, use more cores. The format limits them (2 to 100 passes, 1 to 16 lanes) and [LIMITS.md](LIMITS.md) lists every limit.
- **What the open policy protects.** A blob that asks for more than the policy allows (default 256 MiB, 10 passes, 4 lanes) is refused before Argon2 runs. A refusal costs almost nothing, while a blob that fits the policy costs up to about a second and 265 MiB.

## 4. Many threads

The library has no shared state besides the operating system's random generator, so several threads can seal and open at once. `crates/klyvren-core/tests/concurrency.rs` runs 8 threads sealing and opening 200 times each with one shared key and checks that every blob opens and no nonce repeats.

## 5. Choosing settings

- Use the default passphrase settings unless you have measured. Raise memory before passes: memory is what makes each guess expensive for an attacker with many cores.
- When you raise the settings, raise the open policy to match (`--max-memory-mib`, `--max-iterations` and `--max-lanes`, `max_memory_mib` and the other two in Python, `OpenPolicy` in Rust), or opening refuses the blob.
- For data that does not fit in memory, split it into parts and seal each part with its own `context` that names its position.
