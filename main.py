#!/usr/bin/env python3
from __future__ import annotations

import sys

from src.cli_parser import CliError, parse_args


def main(argv: list[str] | None = None) -> int:
    try:
        config = parse_args(argv)
    except CliError as exc:
        print(f"cryptocore: error: {exc}", file=sys.stderr)
        return 2

    print("validated arguments (dry run; encryption is not implemented yet)")
    print(f"  algorithm: {config.algorithm}")
    print(f"  mode:      {config.mode}")
    print(f"  operation: {config.operation}")
    print(f"  input:     {config.input_path}")
    print(f"  output:    {config.output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
