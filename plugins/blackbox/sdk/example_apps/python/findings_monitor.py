"""A live findings monitor: prints every finding Blackbox makes, as it happens.

    python3 -m pip install plugins/blackbox/sdk/python   # in a virtual environment (python3 -m venv)
    python3 findings_monitor.py                    # Ctrl-C to stop; --max N stops after N findings

It follows the engine's events from "now", fetches each new finding and prints one line. If the engine
goes away it waits and resumes from the same place; if events were lost meanwhile it says so (a gap).
"""

import argparse

import blackbox


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--max", type=int, default=0, help="stop after this many findings (0: never)")
    args = parser.parse_args()

    bb = blackbox.connect()
    try:   # where "now" is, taken before saying we watch: nothing that comes after is missed
        start = bb.events.read(cursor="now").next_cursor
    except blackbox.errors.EngineUnavailable:
        print("Blackbox is not running yet; waiting for it.", flush=True)
        start = "now"
    print("watching for findings", flush=True)
    seen = 0
    for event in bb.events.stream(cursor=start, kinds=["finding"]):
        if event.kind == "gap":
            print(f"some events could not be read ({event.gap_from} to {event.gap_to})", flush=True)
            continue
        finding = bb.findings.get(event.ref)
        print(f"{finding.severity:>8}  {finding.tier:<9}  {finding.title}", flush=True)
        seen += 1
        if args.max and seen >= args.max:
            break


if __name__ == "__main__":
    main()
