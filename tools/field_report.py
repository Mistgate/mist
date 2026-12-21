"""Aggregate one anonymized measurement series. No network access or file writes."""
import argparse
import collections
import json
import math
from pathlib import Path


def summarize(rows, lab=False):
    groups = collections.defaultdict(list)
    for line, row in enumerate(rows, 1):
        try:
            if not isinstance(row, dict):
                raise ValueError
            fault, direction = row["fault"], row["direction"]
            if direction not in ("upload", "download") or fault not in ("pause", "closed", "silence", "control"):
                raise ValueError
            ms = row["first_fresh_ms"]
            if ms is not None and (type(ms) not in (int, float) or not math.isfinite(ms) or ms < 0):
                raise ValueError
            if lab:
                # The local test emits a row after checking the payload and marker.
                # Use this option only with a passing TestF3TransferPair series.
                ok = row["origins"] == 1 and row["fresh_epoch"] == row["proof_epoch"] == row["epoch"]
                switched = row["epoch"] != 1
            else:
                if set(row) != {"fault", "direction", "first_fresh_ms", "switched", "payload_ok", "origins"}:
                    raise ValueError
                switched = row["switched"]
                if type(switched) is not bool or type(row["payload_ok"]) is not bool:
                    raise ValueError
                if type(row["origins"]) is not int or row["origins"] < 0:
                    raise ValueError
                ok = row["payload_ok"] and row["origins"] == 1
            recovered = ok and ms is not None
            groups[fault, direction].append((switched, recovered, ms))
        except (KeyError, ValueError, TypeError, OverflowError) as error:
            raise ValueError(f"invalid measurement on line {line}") from error
    if not groups:
        raise ValueError("empty series")
    result = []
    for (fault, direction), group in sorted(groups.items()):
        required = fault in ("silence", "closed")
        # Never discard failures from the denominator. Quantiles cover only
        # transfers with a verified payload and the expected path outcome.
        times = sorted(ms for switched, ok, ms in group if ok and switched == required)
        def percentile(p):
            return times[math.ceil(p * len(times)) - 1] if times else None
        result.append(dict(fault=fault, direction=direction, trials=len(group),
                           integrity_or_delivery_failures=sum(not ok for _, ok, _ in group),
                           unexpected_path=sum(switched != required for switched, _, _ in group),
                           verified=len(times), within_800_ms=sum(ms <= 800 for ms in times),
                           p50_ms=percentile(.50), p95_ms=percentile(.95), p99_ms=percentile(.99)))
    return result


def self_test():
    sample = dict(fault="silence", direction="upload", first_fresh_ms=795,
                  payload_ok=True, switched=True, origins=1)
    result = summarize([sample, dict(sample, first_fresh_ms=None),
                        dict(sample, origins=2), dict(sample, switched=False)])[0]
    assert (result["trials"], result["verified"], result["within_800_ms"]) == (4, 1, 1)
    assert result["integrity_or_delivery_failures"] == 2 and result["unexpected_path"] == 1
    result = summarize([dict(sample, fault="pause")])[0]
    assert result["unexpected_path"] == 1 and result["p95_ms"] is None
    for bad in (dict(sample, first_fresh_ms=-1), dict(sample, switched=1),
                dict(sample, extra="x"), dict(sample, first_fresh_ms=float("nan"))):
        try:
            summarize([bad])
        except ValueError:
            continue
        raise AssertionError("invalid row accepted")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, nargs="?")
    parser.add_argument("--lab", action="store_true", help="read verified f5-pair.jsonl")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        print("PASS")
    if args.file:
        try:
            with args.file.open(encoding="utf-8-sig") as src:
                for summary in summarize((json.loads(s) for s in src), lab=args.lab):
                    print(json.dumps(summary, allow_nan=False))
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
    elif not args.self_test:
        parser.error("provide a JSONL file or --self-test")
