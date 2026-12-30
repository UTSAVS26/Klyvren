"""Runs the real klyvren program on a realistic .env file and writes what happened
to data.js, which the video page (demo.html) shows. Stops if a step does not
behave as the video says."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ENV_TEXT = (
    "DATABASE_URL=postgres://app@db.internal/prod\n"
    "PAYMENTS_API_KEY=live_k4t9-demo-only\n"
    "SESSION_SECRET=demo-session-value-1f8a\n"
)
CONTEXT = "production"


def run(program, folder, arguments, expected):
    result = subprocess.run([program] + arguments, cwd=folder, capture_output=True, text=True, timeout=120)
    if result.returncode != expected:
        raise SystemExit(f"error: {arguments} exited {result.returncode}, expected {expected}\n{result.stdout}{result.stderr}")
    return (result.stdout + result.stderr).rstrip("\n")


def wrap(arguments, width=40):
    """Writes a command over short lines, with a backslash at each break, so it
    stays readable when the video zooms in. A flag and its value stay together."""
    pieces = []
    for argument in arguments:
        if argument.startswith("--") or not pieces:
            pieces.append(argument)
        else:
            pieces[-1] += " " + argument
    lines = ["klyvren " + pieces[0]]
    for piece in pieces[1:]:
        if len(lines[-1]) + 1 + len(piece) <= width:
            lines[-1] += " " + piece
        else:
            lines.append("  " + piece)
    return " \\\n".join(lines)


def hexdump(data, rows):
    lines = []
    for row in range(rows):
        chunk = data[row * 16 : row * 16 + 16]
        groups = " ".join(chunk[i : i + 2].hex() for i in range(0, len(chunk), 2))
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{row * 16:08x}: {groups:<39}  {text}")
    return lines


def main():
    program = str(Path(sys.argv[1]).resolve())
    output = Path(sys.argv[2])
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        (folder / ".env").write_text(ENV_TEXT, encoding="utf-8", newline="\n")
        version = run(program, folder, ["--version"], 0)
        run(program, folder, ["generate-key", "--output", "app.key"], 0)
        seal = ["seal", "--key-file", "app.key", "--input", ".env", "--output", ".env.sealed", "--context", CONTEXT]
        seal_output = run(program, folder, seal, 0)
        sealed = (folder / ".env.sealed").read_bytes()

        open_arguments = ["open", "--key-file", "app.key", "--input", ".env.sealed", "--output", ".env.restored", "--context", CONTEXT]
        open_output = run(program, folder, open_arguments, 0)
        restored = (folder / ".env.restored").read_text(encoding="utf-8")
        if restored != ENV_TEXT:
            raise SystemExit("error: the opened file differs from the original")

        flipped = bytearray(sealed)
        flipped[len(flipped) // 2] ^= 0x01
        (folder / ".env.tampered").write_bytes(bytes(flipped))
        tamper_arguments = ["open", "--key-file", "app.key", "--input", ".env.tampered", "--output", "x.env", "--context", CONTEXT]
        error_text = run(program, folder, tamper_arguments, 1)

    data = {
        "version": version,
        "env_lines": ENV_TEXT.splitlines(),
        "seal_command": wrap(seal),
        "seal_output": seal_output,
        "sealed_size": len(sealed),
        "hex_lines": hexdump(sealed, 4),
        "open_command": wrap(open_arguments),
        "open_output": open_output,
        "restored_lines": restored.splitlines(),
        "tamper_command": wrap(tamper_arguments),
        "error_text": error_text,
    }
    output.write_text("window.DEMO = " + json.dumps(data, indent=2) + ";\n", encoding="utf-8")
    print("recorded:", json.dumps({k: data[k] for k in ("version", "seal_output", "open_output", "error_text", "sealed_size")}))


main()
