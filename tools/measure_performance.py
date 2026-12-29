# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Measure how long the command-line tool takes and how much memory it uses.

Usage: python tools/measure_performance.py PATH_TO_RELEASE_BINARY

Needs `psutil` (pip install psutil). Build the binary first with
`cargo build --release -p klyvren-cli`.

Each measurement runs the real program, takes the median of several runs of the
wall-clock time, and records the highest memory the program held at any moment
(its peak resident memory, polled every few milliseconds). The numbers go to
standard output as a table; docs/PERFORMANCE.md records a run with the machine
it was made on.
"""

import os
import platform
import itertools
import statistics
import subprocess
import sys
import tempfile
import time

import psutil

MEBIBYTE = 1024 * 1024
RUNS_PER_MEASUREMENT = 3
POLL_SECONDS = 0.002
UNIQUE_NUMBERS = itertools.count()
DATA_SIZES_MEBIBYTES = [1, 10, 100]
PASSPHRASE_SETTINGS = [
    ("least (19 MiB, 2 passes, 1 lane)", ["--memory-mib", "19", "--iterations", "2", "--lanes", "1"]),
    ("default (64 MiB, 3 passes, 1 lane)", []),
    ("heavy (256 MiB, 3 passes, 1 lane)", ["--memory-mib", "256", "--iterations", "3", "--lanes", "1"]),
]


def run_and_measure(arguments):
    """Run the program once. Return (seconds, peak memory in bytes)."""
    started = time.perf_counter()
    process = subprocess.Popen(arguments, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    handle = psutil.Process(process.pid)
    peak = 0
    while process.poll() is None:
        try:
            info = handle.memory_info()
            peak = max(peak, getattr(info, "peak_wset", 0), info.rss)
        except psutil.Error:
            break
        time.sleep(POLL_SECONDS)
    process.wait()
    seconds = time.perf_counter() - started
    if process.returncode != 0:
        raise SystemExit(f"command failed: {arguments}\n{process.stderr.read().decode()}")
    return seconds, peak


def unique_path(folder, name):
    """A path in `folder` that no earlier call returned, so every run writes a new file."""
    return os.path.join(folder, f"{name}-{next(UNIQUE_NUMBERS)}")


def median_of_runs(make_arguments):
    """Run a measurement several times. `make_arguments()` gives the command,
    so each run can write a new output file."""
    times, peaks = [], []
    for _ in range(RUNS_PER_MEASUREMENT):
        seconds, peak = run_and_measure(make_arguments())
        times.append(seconds)
        peaks.append(peak)
    return statistics.median(times), max(peaks)


def format_row(name, size_mebibytes, seconds, peak):
    speed = f"{size_mebibytes / seconds:,.0f} MiB/s" if size_mebibytes else "-"
    return f"| {name} | {seconds * 1000:,.0f} ms | {speed} | {peak / MEBIBYTE:,.0f} MiB |"


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    program = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory() as folder:
        key = os.path.join(folder, "key")
        subprocess.run([program, "generate-key", "--output", key], check=True)
        passphrase_file = os.path.join(folder, "passphrase")
        with open(passphrase_file, "w") as handle:
            handle.write("a passphrase for measuring\n")

        print(f"Machine: {platform.platform()}, {platform.processor()}, "
              f"{psutil.cpu_count(logical=False)} cores / {psutil.cpu_count()} threads, "
              f"{psutil.virtual_memory().total / 1024 ** 3:.0f} GiB memory")
        print(f"Median of {RUNS_PER_MEASUREMENT} runs; memory is the highest the program held.\n")
        print("| Operation | Time | Speed | Peak memory |")
        print("|---|---|---|---|")

        for size in DATA_SIZES_MEBIBYTES:
            plain = os.path.join(folder, f"plain-{size}")
            with open(plain, "wb") as handle:
                handle.write(os.urandom(size * MEBIBYTE))
            sealed = os.path.join(folder, f"kept-sealed-{size}-mebibytes")

            seconds, peak = median_of_runs(lambda: [program, "hash", "--input", plain])
            print(format_row(f"hash, {size} MiB", size, seconds, peak))
            seconds, peak = median_of_runs(lambda: [
                program, "seal", "--key-file", key, "--input", plain,
                "--output", unique_path(folder, "sealed")])
            print(format_row(f"seal with a key, {size} MiB", size, seconds, peak))
            subprocess.run([program, "seal", "--key-file", key, "--input", plain, "--output", sealed], check=True)
            seconds, peak = median_of_runs(lambda: [
                program, "open", "--key-file", key, "--input", sealed,
                "--output", unique_path(folder, "opened")])
            print(format_row(f"open with a key, {size} MiB", size, seconds, peak))

        small = os.path.join(folder, "small")
        with open(small, "wb") as handle:
            handle.write(b"x")
        for name, options in PASSPHRASE_SETTINGS:
            seconds, peak = median_of_runs(lambda: [
                program, "seal", "--passphrase", "--passphrase-file", passphrase_file,
                "--input", small, "--output", unique_path(folder, "small-sealed"), *options])
            print(format_row(f"seal with a passphrase, {name}", 0, seconds, peak))
            reference = unique_path(folder, "reference")
            subprocess.run([program, "seal", "--passphrase", "--passphrase-file", passphrase_file,
                            "--input", small, "--output", reference, *options], check=True)
            open_options = ["--max-memory-mib", "1024", "--max-iterations", "100"]
            seconds, peak = median_of_runs(lambda: [
                program, "open", "--passphrase", "--passphrase-file", passphrase_file,
                "--input", reference, "--output", unique_path(folder, "opened-small"), *open_options])
            print(format_row(f"open with a passphrase, {name}", 0, seconds, peak))


if __name__ == "__main__":
    main()
