"""Validate evidence from a shared Windows/WSL transport trial."""

import hashlib
import math


def _require(condition, message, errors):
    if not condition:
        errors.append(message)


def _resources(before, after, label, errors):
    _require(before["pid"] == after["pid"], f"{label}: resource samples came from different processes", errors)
    for name in ("tcp_live", "udp_total", "python_thread_names"):
        _require(before[name] == after[name], f"{label}: {name} did not return to baseline", errors)
    if before["handle_kind"] == "file_descriptors":
        _require(after["handle_kind"] == before["handle_kind"] and before["handles"] == after["handles"],
                 f"{label}: file descriptors did not return to baseline", errors)
    before_children = {child["pid"] for child in before["child_processes"]}
    after_children = {child["pid"] for child in after["child_processes"]}
    _require(before_children == after_children, f"{label}: child processes remain or changed", errors)


def _empty_pool(pool, label, errors):
    for field in ("issued_sessions", "active_sessions", "channels", "pending_bytes"):
        _require(pool[field] == 0, f"{label}: retained {field}", errors)


def _pause(route, errors):
    held = 0
    for name in ("request_queue", "reply_queue"):
        queue = route[name]
        hold = queue["hold"]
        held += hold["held"]
        _require(queue["pending"] == 0 and hold["released"] == hold["held"],
                 f"pause: {name} did not release every held packet", errors)
        if hold["held"]:
            first = hold["first_release_ms"]
            _require(isinstance(first, (int, float)) and math.isfinite(first)
                     and first + 0.001 >= hold["programmed_ms"],
                     f"pause: {name} released before the configured hold expired", errors)
    _require(held > 0 and route["reply_queue"]["hold"]["held"] > 0,
             "pause did not hold application-path response packets", errors)


def validate(trial, *, both_carriers_on_guest=False):
    """Return all observed violations; malformed/missing evidence also fails validation."""
    errors = []
    try:
        scenario = trial["scenario"]
        _require(scenario in ("healthy", "pause_a", "cut_a"), "unknown trial scenario", errors)
        cut = scenario == "cut_a"
        peer, before, after = trial["peer"], trial["before"], trial["after"]
        flows = peer["flows"]
        count = len(flows)
        _require(count >= 2, "trial did not exercise concurrent independent sessions", errors)
        _require(trial["intended_clients"] == count, "trial omitted a requested client", errors)
        indexes = {flow["index"] for flow in flows}
        ids = {flow["token_id"] for flow in flows}
        _require(indexes == set(range(count)) and len(ids) == count, "flows are not independently identified", errors)
        _require(len({flow["sha256"] for flow in flows}) == len({flow["request_hex"] for flow in flows}) == count,
                 "flows did not use independent request and response content", errors)
        _require(len(trial["clients_before"]) == len(trial["clients_after"]) == len(trial["apps"]) == count,
                 "client/application record count differs from provisioned flows", errors)
        apps = {app["index"]: app for app in trial["apps"]}
        origins = {origin["index"]: origin for origin in after["origins"]}
        _require(set(apps) == indexes and len(apps) == len(trial["apps"]), "application identities are duplicated or missing", errors)
        _require(set(origins) == indexes and len(origins) == len(after["origins"]), "origin identities are duplicated or missing", errors)
        _require(set(before["states"]) == ids and set(after["states"]) == ids,
                 "live or final state evidence is missing for a flow", errors)
        _require(before["pool"]["issued_sessions"] == before["pool"]["active_sessions"] == count,
                 "all sessions were not simultaneously active at the fault barrier", errors)
        _require(before["pool"]["pending_bytes"] <= count * 16384,
                 "active exit retained more than one block per session", errors)
        host_transports = [child for child in trial["resources_host_active"]["child_processes"]
                           if "hysteria" in child["image"].lower()]
        guest_transports = [child for child in before["resources"]["child_processes"]
                            if "hysteria" in child["image"].lower()]
        host_count, guest_count = (2, 2) if both_carriers_on_guest else (3, 1)
        _require(len(host_transports) == host_count and len(guest_transports) == guest_count,
                 "transport process counts do not prove shared A/B across all flows", errors)
        _empty_pool(after["pool"], "before fixture shutdown", errors)
        _require(after["pool"]["sessions_created"] == after["pool"]["sessions_closed"] == count,
                 "shared exit did not create and retire exactly one state per flow", errors)

        for flow in flows:
            index, token_id = flow["index"], flow["token_id"]
            label = f"flow {index}"
            app = apps[index]
            initial = trial["clients_before"][index]
            client = trial["clients_after"][index]
            state_before, state = before["states"][token_id], after["states"][token_id]
            request = bytes.fromhex(flow["request_hex"])
            _require(initial["epoch"] == 1 and initial["failover_attempts"] == 0,
                     f"{label}: did not reach barrier on its original A", errors)
            _require(initial["standby_control"]["ready"] and initial["standby_control"]["prepared"] >= 1
                     and state_before["standby_opens"] >= 1,
                     f"{label}: authenticated warm B was not ready at the barrier", errors)
            _require(initial["downstream_delivered"] == flow["prefix_bytes"]
                     and app["bytes_at_event"] == flow["prefix_bytes"] < flow["size"],
                     f"{label}: fault did not precede the remaining application bytes", errors)
            initial_source = peer["udp_host"] if both_carriers_on_guest else peer["windows_peer"]
            _require(state_before["attachments"] == [1]
                     and state_before["attach_sources"] == [initial_source]
                     and state_before["terminal_reason"] is None,
                     f"{label}: initial entry identity or live state is wrong", errors)
            _require(app["app_connections"] == app["requests"] == 1,
                     f"{label}: application retried or replaced its original socket", errors)
            _require(app["bytes_received"] == flow["size"] and app["sha256"] == flow["sha256"]
                     and app["eof"] and not app["error"] and not client["error"],
                     f"{label}: application response is incomplete, altered or failed", errors)
            first, completion = app["first_byte_after_event_ms"], app["completion_after_event_ms"]
            _require(isinstance(first, (int, float)) and isinstance(completion, (int, float))
                     and math.isfinite(first) and math.isfinite(completion) and 0 <= first <= completion,
                     f"{label}: application recovery timing is missing or inconsistent", errors)
            epoch = 2 if cut else 1
            expected_sources = [initial_source, peer["udp_host"]] if cut else [initial_source]
            _require(client["epoch"] == epoch and client["failover_attempts"] == int(cut)
                     and client["standby_control"]["warm_resumes"] == int(cut),
                     f"{label}: unexpected owner transition or prepared-channel use", errors)
            _require(state["attachments"] == ([1, 2] if cut else [1])
                     and state["attach_sources"] == expected_sources
                     and state["standby_promotions"] == int(cut),
                     f"{label}: exit does not prove the expected Windows/Linux ingress transition", errors)
            _require(state["terminal_reason"] == "stream_eof" and state["up_fin"] and state["down_fin"],
                     f"{label}: normal bidirectional completion was not observed", errors)
            _require(state["up_bytes"] == client["upstream_acked"] == len(request)
                     and state["down_bytes"] == state["down_acked"] == client["downstream_delivered"] == flow["size"],
                     f"{label}: final client/exit byte positions disagree", errors)
            _require(client["upstream_pending"] == client["downstream_buffered"] == state["down_pending_bytes"] == 0,
                     f"{label}: finished stream retained data", errors)
            connections = origins[index]["connections"]
            _require(len(connections) == 1, f"{label}: origin accepted multiple or zero sockets", errors)
            if len(connections) == 1:
                connection = connections[0]
                _require(connection["request_matches"] and connection["request_eof"]
                         and connection["request_bytes"] == len(request)
                         and connection["request_sha256"] == hashlib.sha256(request).hexdigest(),
                         f"{label}: origin request is duplicated, mixed or incomplete", errors)
                _require(connection["prefix_sent"] == flow["prefix_bytes"]
                         and connection["body_bytes_sent"] == flow["size"]
                         and connection["complete"] and not connection["error"],
                         f"{label}: origin did not complete its single response", errors)

        _require(trial["a_before"]["active_port"] is not None,
                 "A was already cut before the common event", errors)
        if cut:
            _require(trial["a_after"]["active_port"] is None, "A was not cut for the complete trial", errors)
            for direction in ("to_exit", "from_exit"):
                previous = sum(leg[direction] for leg in trial["b_before"]["legs"])
                following = sum(leg[direction] for leg in trial["b_after"]["legs"])
                _require(following > previous, f"B did not carry {direction} traffic after the cut", errors)
        else:
            _require(trial["a_after"]["active_port"] == trial["a_before"]["active_port"],
                     "healthy/paused A lost its route", errors)
        if scenario == "pause_a":
            _pause(trial["a_after"], errors)

        stopped = trial["guest_stopped"]
        _require(trial["guest_control"]["returncode"] == 0 and not trial["guest_control"].get("error")
                 and trial["guest_control"]["stderr_bytes"] == 0,
                 "guest control failed or did not exit normally", errors)
        _empty_pool(stopped["pool_after"], "guest shutdown", errors)
        _resources(peer["resources_before"], stopped["resources_after"], "guest", errors)
        _resources(trial["resources_host_before"], trial["resources_host_after"], "host", errors)
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        errors.append(f"incomplete or malformed evidence: {type(exc).__name__}: {exc}")
    return errors
