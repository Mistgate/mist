"""Measure one application stream over Hysteria2. All services use loopback."""

import argparse
import hashlib
import json
import os
import platform
import secrets
import subprocess
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from lab.certs import make_cert
from lab.fetch_hysteria import windows_asset
from lab.hy2 import HOST, LINK_PROFILES, client_paths, hy2_paths, server_at
from lab.probe import Origin, Probe, _FRAME_SIZE, _NUMBER
from lab.session_client import DEFAULT_CONFIRM_FLOOR, SessionClient


ROOT = Path(__file__).resolve().parent
PRE_FRAMES = 5
POST_FRAMES = 5
INTERVAL = 0.05
BASELINE = ("control", "entry_loss", "nat_rebinding")
PROTOTYPE = ("mist_control", "mist_entry_loss")
DELAYS = {
    "upstream_180ms": ("to_exit", 0.18),
    "replies_420ms": ("from_exit", 0.42),
    "replies_420ms_backup_down": ("from_exit", 0.42),
    "upstream_420ms": ("to_exit", 0.42),
    "duplex_pause_420ms": ("both", 0.42),
    "duplex_hold_420ms": ("both", 0.42),
}
FAILOVER = ("healthy", "hard_cut", *DELAYS)
STANDBY_HOLDS = {"upstream_hold_200ms": ("to_exit", 0.20), "replies_hold_200ms": ("from_exit", 0.20),
                 "duplex_hold_180ms": ("both", 0.18), "duplex_hold_280ms": ("both", 0.28)}
STANDBY = ("healthy", "hard_cut", *STANDBY_HOLDS)
BACKUP_DOWN_HOLD = "replies_hold_420ms_backup_down"
MEASURED_FAULTS = (*FAILOVER, *STANDBY_HOLDS, BACKUP_DOWN_HOLD)
WALL_HOLDS = {"duplex_hold_420ms", *STANDBY_HOLDS, BACKUP_DOWN_HOLD}
DELAYS.update(STANDBY_HOLDS)
DELAYS[BACKUP_DOWN_HOLD] = ("from_exit", 0.42)
INJECTION_WINDOW = 0.05


def delay_window(scenario):
    if scenario in WALL_HOLDS:
        return DELAYS[scenario][1]
    return 0.15 if scenario == "duplex_pause_420ms" else INJECTION_WINDOW


def affected_queues(direction):
    if direction == "both":
        return ("request_queue", "reply_queue")
    return ("request_queue",) if direction == "to_exit" else ("reply_queue",)


def trial_order(scenarios, suite, policy, repetition, selected=None, standby_mode=None):
    if suite == "standby":
        policies = (standby_mode,) if standby_mode else ("cold", "warm")
        defaults = STANDBY
    elif suite == "failover":
        policies = (policy,) if policy else ("fixed", "adaptive")
        defaults = FAILOVER
    else:
        return [(scenario, policy or "adaptive") for scenario in scenarios]
    if repetition % 2:
        policies = policies[::-1]
    return [(scenario, strategy) for scenario in (selected or defaults) for strategy in policies]


def client_settings(policy):
    if policy in ("cold", "warm"):
        return {"adaptive": True, "standby": policy}
    return {"adaptive": policy == "adaptive"}


def apply_fault(route, standby, scenario):
    if scenario in ("control", "mist_control", "healthy"):
        return None
    if scenario not in DELAYS:
        return route()
    direction, delay = DELAYS[scenario]
    if scenario in WALL_HOLDS:
        change = route.pause(delay, direction=direction)
    else:
        change = route.delay(delay, duration=delay_window(scenario), direction=direction)
        change["mode"] = "per_datagram_delay"
    if scenario in ("replies_420ms_backup_down", BACKUP_DOWN_HOLD):
        change["backup_cut"] = standby()
    return change


def elapsed_ms(start, end):
    return round((end - start) * 1000, 3)


def observe(app, route, scenario, *, standby=None, client=None, profile_phases=False):
    sequences = []
    timings = []
    origin_id = None
    last_reply = None
    error = None
    outcome = "continued"
    warmup_start = time.monotonic()
    for seq in range(PRE_FRAMES):
        start = time.monotonic()
        try:
            origin_id = app.exchange(seq)  # Probe also enforces a stable origin ID.
        except OSError as exc:
            outcome = "deadline" if isinstance(exc, TimeoutError) else "error"
            error = {"sequence": seq, "kind": type(exc).__name__, "detail": str(exc), "phase": "warmup",
                     "elapsed_ms": elapsed_ms(warmup_start, time.monotonic())}
            break
        last_reply = time.monotonic()
        timings.append(elapsed_ms(start, last_reply))
        sequences.append(seq)
        if seq + 1 < PRE_FRAMES:
            time.sleep(INTERVAL)

    before = route.snapshot()
    standby_before = standby.snapshot() if standby is not None else None
    client_at_event = client.snapshot() if client is not None and error is None else None
    link_before = {"A": route.link_snapshot(), "B": standby.link_snapshot()} if profile_phases else None
    event_time = time.monotonic()
    applied = error is None
    change = apply_fault(route, standby, scenario) if applied else None
    first_reply = None
    for seq in range(PRE_FRAMES, PRE_FRAMES + POST_FRAMES) if applied else ():
        try:
            start = time.monotonic()
            app.exchange(seq)
        except OSError as exc:
            outcome = "deadline" if isinstance(exc, TimeoutError) else "error"
            error = {"sequence": seq, "kind": type(exc).__name__, "detail": str(exc), "phase": "post_event",
                     "elapsed_ms": elapsed_ms(event_time, time.monotonic())}
            break
        received = time.monotonic()
        timings.append(elapsed_ms(start, received))
        sequences.append(seq)
        if first_reply is None:
            first_reply = received
        if seq + 1 < PRE_FRAMES + POST_FRAMES:
            time.sleep(INTERVAL)

    after = route.snapshot()
    if applied and scenario in ("entry_loss", "mist_entry_loss") and after["active_port"] is not None:
        raise RuntimeError("entry A was still active")
    if applied and scenario == "nat_rebinding":
        if change["before_port"] == change["after_port"]:
            raise RuntimeError("UDP source port did not change")
        leg = next(r for r in after["legs"] if r["source_port"] == change["after_port"])
        if error is None and (leg["to_exit"] == 0 or leg["from_exit"] == 0):
            raise RuntimeError("no two-way traffic on replacement UDP path")
    report = {
        "scenario": scenario,
        "outcome": outcome,
        "main_origin_id": origin_id,
        "verified_main_sequences": sequences,
        "echo_rtt_ms_by_sequence": timings,
        "first_post_event_echo_ms": elapsed_ms(event_time, first_reply) if first_reply else None,
        "application_echo_gap_ms": elapsed_ms(last_reply, first_reply) if first_reply else None,
        "error": error,
        "route_before": before,
        "route_after": after,
        "route_change": change,
        "event_reached": applied,
    }
    if client is not None:
        report["client_at_event"] = client_at_event
    if profile_phases:
        report["link_counts_at_event"] = link_before if applied else None
        report["link_counts_after_application"] = {"A": route.link_snapshot(), "B": standby.link_snapshot()}
    if standby is not None:
        report.update(b_before=standby_before, b_after=standby.snapshot())
    if applied and scenario in DELAYS:
        direction, delay = DELAYS[scenario]
        queues = affected_queues(direction)
        # This check runs only after the last measured application reply or error.
        window_end = event_time + delay_window(scenario)
        if time.monotonic() < window_end:
            time.sleep(max(0, window_end - time.monotonic()))
        drained = route.snapshot()
        # Each direction is FIFO. Once the enqueue watermark at window close has been
        # released, later background QUIC packets may remain in the link-delay queue.
        watermark = {q: drained[q]["enqueued"] - before[q]["discarded_on_cut"] for q in queues}
        end = time.monotonic() + delay + 1
        while time.monotonic() < end and any(drained[q]["released"] < watermark[q] for q in queues):
            time.sleep(0.005)
            drained = route.snapshot()
        report["fault_release_watermark"] = watermark
        report["route_after_drain"] = drained
    return report


def check_origin(trial, records, expected_connections):
    trial["origin_connections"] = records
    if len(records) != expected_connections:
        raise RuntimeError(f"unexpected number of accepted application sockets: {len(records)}")
    main = next((r for r in records if r["connection_id"] == trial["main_origin_id"]), None)
    if not main or not main["contiguous"] or main["first_seq"] != 0:
        raise RuntimeError("origin received duplicates, gaps, or an invalid first frame")
    if trial["outcome"] == "continued" and main["count"] != PRE_FRAMES + POST_FRAMES:
        raise RuntimeError("verified replies and origin frame count disagree")


def check_failover(trial, records, peer=None, *, allow_silent_duplex_reply=False):
    scenario = trial["scenario"]
    client, state = trial["client"], trial["exit"]
    epochs = state["attachments"]
    switched = 2 in epochs
    errors = []
    trial["validation_errors"] = errors
    def attempted(snapshot):
        return bool(snapshot and (snapshot.get("failover_attempts") or snapshot.get("resume_attempts")
                    or any(e["event"] == "attempt" and e["epoch"] == 2 for e in snapshot["events"])))

    pre_attempt = attempted(trial.get("client_at_event"))
    switch_attempt = attempted(client) or switched
    healthy_or_transient = scenario != "hard_cut" or not trial.get("event_reached", True)
    trial["switch_attempted"] = switch_attempt
    trial["pre_event_switch_attempted"] = pre_attempt
    trial["false_switch_attempt"] = switch_attempt if healthy_or_transient else pre_attempt
    trial["false_switch_committed"] = switched if healthy_or_transient else bool(
        trial.get("client_at_event") and trial["client_at_event"]["epoch"] == 2)
    trial["false_switch"] = trial["false_switch_attempt"] if healthy_or_transient or pre_attempt else None
    try:
        check_origin(trial, records, 1)
    except RuntimeError as exc:
        errors.append(str(exc))
    count = PRE_FRAMES + POST_FRAMES
    if trial["outcome"] != "continued" or trial["verified_main_sequences"] != list(range(count)):
        errors.append("application did not verify every numbered reply")
    if epochs not in ([1], [1, 2]) or client["epoch"] != state["epoch"]:
        errors.append("invalid or inconsistent attachment epochs")
    if state["terminal_reason"] != "client_close" or client["error"]:
        errors.append("stream did not close cleanly")
    if (state["up_bytes"] != client["upstream_acked"] or state["up_bytes"] != count * _FRAME_SIZE
            or state["down_bytes"] != state["down_acked"] or state["down_acked"] != client["downstream_delivered"]
            or state["down_bytes"] != count * (_FRAME_SIZE + _NUMBER.size)):
        errors.append("acknowledged byte counts differ from the complete application stream")
    if peer and state["attach_sources"] != [peer["windows_peer"], peer["udp_host"]][:len(epochs)]:
        errors.append("Linux exit did not observe the expected ingress source for every owner")
    if scenario == "hard_cut" and (not switched or trial["route_after"]["active_port"] is not None):
        errors.append("permanent A cut did not move the session to B")
    exploratory = (scenario in ("duplex_pause_420ms", "duplex_hold_420ms") and client["adaptive"]
                   and client["confirm_floor_seconds"] < DEFAULT_CONFIRM_FLOOR)
    if trial["false_switch_attempt"] and not exploratory:
        errors.append("unexpected switch attempt away from a working or transiently delayed A")
    if switched:
        before, after = trial["b_before"]["legs"][0], trial["b_after"]["legs"][0]
        if any(after[k] <= before[k] for k in ("to_exit", "from_exit")):
            errors.append("no two-way B traffic accompanied the switch")
    if scenario in ("replies_420ms_backup_down", BACKUP_DOWN_HOLD) and trial["b_after"]["active_port"] is not None:
        errors.append("B remained active during the unavailable-backup control")
    if not trial.get("event_reached", True):
        errors.append("application warmup failed before fault injection")
    elif scenario in DELAYS:
        direction, _ = DELAYS[scenario]
        for queue in affected_queues(direction):
            before, after = trial["route_before"][queue], trial["route_after_drain"][queue]
            required = True
            if direction == "both" and queue == "reply_queue":
                # A silent fixed client may elicit no return packets during a duplex pause.
                required = client["adaptive"] and any(
                    e["event"] == "standby_query" and e.get("phase") == "before" and e.get("result") == "ok"
                    for e in client["events"]
                )
            if (direction == "both" and queue == "reply_queue"
                    and (scenario in STANDBY_HOLDS or (allow_silent_duplex_reply and scenario in WALL_HOLDS))):
                # A peer can remain silent until A's outbound packets are released.
                required = False
            exercised = (after["hold"]["held"] > 0 if scenario in WALL_HOLDS else
                         after["delayed_by_policy"] > before["delayed_by_policy"])
            watermark = trial.get("fault_release_watermark", {}).get(queue, after["enqueued"])
            if ((required and not exercised) or after["released"] < watermark
                    or after["enqueued"] != after["released"] + after["discarded_on_cut"] + after["pending"]
                    or after["discarded_on_cut"] != before["discarded_on_cut"]):
                errors.append(f"A delay was not exercised or its datagrams did not drain intact ({queue})")
            if scenario in WALL_HOLDS:
                hold = after["hold"]
                trial.setdefault("fault_packets_by_direction", {})[queue] = {
                    "held": hold["held"], "released": hold["released"], "programmed_ms": hold["programmed_ms"],
                }
                if hold["held"] != hold["released"]:
                    errors.append(f"wall-clock hold did not release every captured datagram ({queue})")
                if hold["held"] and not (hold["first_arrival_ms"] is not None and hold["first_release_ms"] is not None
                                         and 0 <= hold["first_arrival_ms"] <= hold["programmed_ms"] + 0.001
                                         and hold["programmed_ms"] - 0.001 <= hold["first_release_ms"]
                                         <= hold["last_release_ms"]):
                    errors.append(f"measured arrival/release times contradict the programmed hold ({queue})")


def experiment(binary, directory, scenario, deadline):
    with Origin() as origin, hy2_paths(
        binary, directory, origin.port, switch_route=scenario == "nat_rebinding"
    ) as (port_a, port_b, route):
        with Probe(port_a, timeout=deadline) as app, Probe(port_b, timeout=deadline) as witness:
            # Separate stream: its replies never count as progress of the main stream.
            witness_id = witness.exchange(0)
            trial = observe(app, route, scenario)
            if witness.exchange(1) != witness_id or witness_id == trial["main_origin_id"]:
                raise RuntimeError("independent B stream failed")
            trial.update(witness_origin_id=witness_id, witness_before_and_after_ok=True)
            check_origin(trial, origin.snapshot(), 2)
            return trial


@contextmanager
def record_links(paths, link):
    if link is not None:
        for name, (_, route) in zip(("A", "B"), paths):
            route.set_link_profile(link["name"], link["seed"], name)
    try:
        yield
    finally:
        if link is not None:
            link["paths"] = {name: route.link_snapshot() for name, (_, route) in zip(("A", "B"), paths)}


def prototype_experiment(binary, directory, scenario, deadline, path_timeout, policy="adaptive",
                         confirm_floor=DEFAULT_CONFIRM_FLOOR, link_report=None):
    from lab.session_exit import SessionExit

    token = secrets.token_bytes(32)
    password = secrets.token_urlsafe(32)
    with Origin() as origin, SessionExit(origin.port, directory, token) as exit_server:
        with server_at(binary, directory, HOST, None, exit_server.port, password) as port, client_paths(
            binary, directory, (HOST, port), exit_server.port, password
        ) as paths, record_links(paths, link_report):
            (port_a, route), (port_b, standby) = paths
            with SessionClient((port_a, port_b), directory, token, path_timeout=path_timeout,
                               confirm_floor=confirm_floor, **client_settings(policy)) as client:
                with Probe(client.port, timeout=deadline) as app:
                    trial = observe(app, route, scenario, standby=standby, client=client,
                                    profile_phases=policy in ("cold", "warm"))
                if trial["outcome"] == "continued":
                    # The final echo can reach the app before the proxy publishes its
                    # counters. Wait for the exit to process the app's orderly close.
                    end = time.monotonic() + deadline
                    while exit_server.snapshot()["terminal_reason"] is None and time.monotonic() < end:
                        time.sleep(0.01)
                trial.update(client=client.snapshot(), exit=exit_server.snapshot())
                if scenario in MEASURED_FAULTS:
                    check_failover(trial, origin.snapshot())
                    return trial
                check_origin(trial, origin.snapshot(), 1)
                if trial["outcome"] == "continued":
                    epochs = [1, 2] if scenario == "mist_entry_loss" else [1]
                    if trial["exit"]["attachments"] != epochs:
                        raise RuntimeError(f"unexpected attachments: {trial['exit']['attachments']}")
                    if trial["exit"]["terminal_reason"] != "client_close":
                        raise RuntimeError("application close was not confirmed by the exit")
                    if trial["exit"]["down_acked"] != trial["exit"]["down_bytes"]:
                        raise RuntimeError("not all downstream bytes were acknowledged at close")
                return trial


def measured_trial(callback, scenario, policy, repetition):
    try:
        trial = callback()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        if scenario not in MEASURED_FAULTS:
            raise
        trial = {"scenario": scenario, "outcome": "harness_error", "false_switch": None,
                 "false_switch_attempt": None, "false_switch_committed": None, "event_reached": False,
                 "first_post_event_echo_ms": None, "validation_errors": [f"{type(exc).__name__}: {exc}"]}
    trial.update(policy="adaptive" if policy in ("cold", "warm") else policy, run=repetition + 1)
    if policy in ("cold", "warm"):
        trial["standby_mode"] = policy
        if "client" in trial and trial["client"].get("standby_mode") != policy:
            trial["validation_errors"].append("observed standby mode differs from the requested policy")
    print(repetition + 1, policy, scenario, trial["outcome"], trial["first_post_event_echo_ms"], flush=True)
    return trial


def check_saved_trials(trials):
    failures = [t for t in trials if t.get("validation_errors")]
    if failures:
        raise SystemExit(f"Validation failed in {len(failures)} trial(s); all outcomes are saved in the report.")


def add_suite_arguments(parser):
    parser.add_argument("--suite", choices=("standard", "failover", "standby"), default="standard")
    parser.add_argument("--scenario", action="append", choices=MEASURED_FAULTS,
                        help="select a fault scenario; repeat for multiple scenarios")
    parser.add_argument("--policy", choices=("fixed", "adaptive"), help="default: paired in failover, adaptive otherwise")
    parser.add_argument("--standby-mode", choices=("cold", "warm"), help="standby suite defaults to a matched cold/warm pair")
    parser.add_argument("--phase", choices=("tuning", "assessment"), default="assessment",
                        help="standby experiment phase; defaults to fresh assessment seeds")
    parser.add_argument("--link-profile", choices=tuple(LINK_PROFILES), help="default: regional for standby, lan otherwise")
    parser.add_argument("--link-seed", type=int, help="base seed for reproducible per-path and per-direction samples")


def resolve_suite(parser, args):
    if args.standby_mode and args.suite != "standby":
        parser.error("--standby-mode requires --suite standby")
    if args.suite == "standby" and args.policy == "fixed":
        parser.error("--suite standby compares two adaptive modes; use --suite failover for fixed")
    matrix = (*STANDBY, BACKUP_DOWN_HOLD) if args.suite == "standby" else FAILOVER
    if args.scenario and (args.suite == "standard" or len(set(args.scenario)) != len(args.scenario)
                          or set(args.scenario) - set(matrix)):
        parser.error(f"use distinct --scenario names in the chosen suite: {', '.join(matrix)}")
    if args.link_profile is None:
        args.link_profile = "regional" if args.suite == "standby" else "lan"
    if args.link_seed is None:
        args.link_seed = 20270112 if args.suite == "standby" and args.phase == "assessment" else 20261112


def standby_settings(args):
    if args.suite != "standby":
        return {}
    return {"phase": args.phase, "standby_modes": [args.standby_mode] if args.standby_mode else ["cold", "warm"],
            "scenarios": args.scenario or list(STANDBY), "paired_order": "order reversed on alternate repetitions",
            "link_profile": {"name": args.link_profile, **LINK_PROFILES[args.link_profile], "base_seed": args.link_seed,
                             "seed_rule": "base_seed + run - 1; independent packet streams per path and direction",
                             "sampling_window": "after both Hysteria clients are ready through trial teardown"},
            "injection_point": "immediately after fifth verified echo; no wait for B preparation",
            "false_switch_definition": "any epoch 2 ownership attempt on a healthy or temporarily impaired A"}


def run(args):
    if args.binary is None and os.name != "nt":
        raise SystemExit("Pass the local Hysteria executable with --binary on this platform.")
    binary = args.binary.resolve() if args.binary else windows_asset()[0]
    if not binary.is_file():
        raise SystemExit(f"Missing {binary}. Run python lab/fetch_hysteria.py or pass --binary.")
    version = subprocess.run([str(binary), "version"], capture_output=True, text=True, encoding="utf-8", check=True)
    build = {}
    for line in (version.stdout or version.stderr).splitlines():
        key, separator, value = line.partition(":")
        if separator and key.isalpha():
            build[key] = value.strip()
    with binary.open("rb") as executable:
        digest = hashlib.file_digest(executable, "sha256").hexdigest()
    timestamp = datetime.now(timezone.utc)
    report = {
        "started_utc": timestamp.isoformat(),
        "environment": {"os": platform.platform(), "python": platform.python_version()},
        "transport": "upstream Hysteria2 on loopback; no Mistgate panel or node agent",
        "hysteria_build": build,
        "hysteria_sha256": digest,
        "settings": {
            "suite": args.suite, "policy": args.policy or ("paired" if args.suite == "failover" else "adaptive"),
            "runs_per_scenario": args.runs,
            "response_deadline_seconds": args.deadline,
            "prototype_path_timeout_seconds": args.path_timeout,
            "confirm_ms": args.confirm_ms,
            "pre_frames": PRE_FRAMES,
            "post_frames": POST_FRAMES,
            "between_frames_seconds": INTERVAL,
            **standby_settings(args),
        },
        "trials": [],
    }
    scenarios = {"all": BASELINE + PROTOTYPE, "baseline": BASELINE, "prototype": PROTOTYPE}[args.mode]
    with tempfile.TemporaryDirectory(prefix="mist-baseline-") as tmp:
        directory = Path(tmp)
        make_cert(directory)
        for index in range(args.runs):
            for scenario, policy in trial_order(scenarios, args.suite, args.policy, index, args.scenario, args.standby_mode):
                link = {"name": args.link_profile, "seed": args.link_seed + index} if args.suite == "standby" else None
                def measure():
                    if scenario in BASELINE:
                        return experiment(binary, directory, scenario, args.deadline)
                    return prototype_experiment(binary, directory, scenario, args.deadline, args.path_timeout,
                                                policy, args.confirm_ms / 1000, link_report=link)
                result = measured_trial(measure, scenario, policy, index)
                if link is not None:
                    result.update(link_profile=link, phase=args.phase)
                report["trials"].append(result)
    target = args.output or ROOT / "results" / (timestamp.strftime("%Y%m%dT%H%M%S%fZ") + ".json")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=target.parent, delete=False, encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=False)
        file.write("\n")
    os.replace(file.name, target)
    print(f"Report: {target}")
    check_saved_trials(report["trials"])
    if any(t["outcome"] != "continued" for t in report["trials"] if t["scenario"] == "control"):
        raise SystemExit("No-fault control failed; do not interpret the fault runs.")
    if any(t["outcome"] != "continued" for t in report["trials"] if t["scenario"] in PROTOTYPE):
        raise SystemExit("Session continuity check failed; see the JSON report.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="Hysteria executable (Windows: pinned release in .tools)")
    parser.add_argument("--runs", type=int, default=3, help="repetitions of each scenario")
    parser.add_argument("--deadline", type=float, default=10.0, help="per-response deadline in seconds")
    parser.add_argument("--mode", choices=("all", "baseline", "prototype"), default="all")
    add_suite_arguments(parser)
    parser.add_argument("--path-timeout", type=float, default=0.6, help="prototype transport timeout in seconds")
    parser.add_argument("--confirm-ms", type=float, default=DEFAULT_CONFIRM_FLOOR * 1000,
                        help="adaptive confirmation floor in milliseconds")
    parser.add_argument("--output", type=Path, help="JSON report (default: timestamped file under results/)")
    args = parser.parse_args()
    resolve_suite(parser, args)
    if args.suite != "standby" and args.link_profile != "lan":
        parser.error("local profile shaping requires --suite standby; use run_vm.py for other shaped suites")
    if args.runs < 1 or not 0 < args.deadline <= 300 or not 0 < args.path_timeout <= 300 or not 0 < args.confirm_ms <= 300000:
        parser.error("use a positive run count and finite positive timing budgets up to 300 seconds")
    run(args)
