"""Top-level `python -m verigate` entrypoint alias for VeriGate."""

from vericheck.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
