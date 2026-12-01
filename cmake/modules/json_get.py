#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Read a JSON value by its path of object keys and array indices."""
import argparse
import json
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cmake", action="store_true", help="use CMake boolean and null representations")
    parser.add_argument("file", type=Path)
    parser.add_argument("path", nargs="*")
    args = parser.parse_args()
    try:
        value = json.loads(args.file.read_text(encoding="utf-8"))
        for part in args.path:
            if isinstance(value, dict):
                value = value[part]
            elif isinstance(value, list) and part.isascii() and part.isdecimal():
                value = value[int(part)]
            else:
                raise ValueError("expected an object key or non-negative array index")
    except (OSError, ValueError, KeyError, IndexError) as exc:
        parser.exit(1, f"{args.file}: {args.path}: {exc}\n")

    if isinstance(value, str):
        result = value
    elif args.cmake and isinstance(value, bool):
        result = "ON" if value else "OFF"
    elif args.cmake and value is None:
        result = ""
    else:
        result = json.dumps(value, ensure_ascii=False)
    sys.stdout.buffer.write(result.encode("utf-8"))


if __name__ == "__main__":
    main()
