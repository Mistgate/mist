"""Ensure the cross-OS benchmark rejects incomplete or misleading evidence."""

import copy
import hashlib
import unittest

from lab.multi_vm_checks import validate


def resources(pid):
    return {"pid": pid, "tcp_live": 0, "udp_total": 0, "python_thread_names": {"MainThread": 1},
            "child_processes": [], "handles": 4, "handle_kind": "file_descriptors" if pid == 200 else "handles"}


def complete_trial(scenario):
    cut = scenario == "cut_a"
    idle = {"issued_sessions": 0, "active_sessions": 0, "channels": 0, "pending_bytes": 0,
            "sessions_created": 2, "sessions_closed": 2}
    guest_active = resources(200)
    guest_active["child_processes"] = [{"pid": 201, "image": "hysteria-linux-amd64"}]
    host_active = resources(100)
    host_active["child_processes"] = [{"pid": 101 + i, "image": "hysteria-windows-amd64.exe"} for i in range(3)]
    trial = {
        "scenario": scenario, "intended_clients": 2,
        "peer": {"windows_peer": "172.20.0.1", "udp_host": "172.20.0.2", "flows": [],
                 "resources_before": resources(200)},
        "clients_before": [], "clients_after": [], "apps": [],
        "before": {"pool": {**idle, "issued_sessions": 2, "active_sessions": 2, "channels": 4,
                            "sessions_closed": 0}, "states": {}, "resources": guest_active},
        "after": {"pool": idle.copy(), "states": {}, "origins": []},
        "a_before": {"active_port": 10}, "a_after": {"active_port": None if cut else 10},
        "b_before": {"legs": [{"to_exit": 10, "from_exit": 10}]},
        "b_after": {"legs": [{"to_exit": 20 if cut else 10, "from_exit": 20 if cut else 10}]},
        "guest_stopped": {"pool_after": idle.copy(), "resources_after": resources(200)},
        "guest_control": {"returncode": 0, "stderr_bytes": 0},
        "resources_host_before": resources(100), "resources_host_after": resources(100),
        "resources_host_active": host_active,
    }
    for index in range(2):
        request, payload = f"request-{index}".encode(), bytes([index]) * 32768
        token_id = f"token-{index}"
        digest = hashlib.sha256(payload).hexdigest()
        trial["peer"]["flows"].append({"index": index, "token_id": token_id, "size": len(payload),
                                         "prefix_bytes": 16384, "sha256": digest, "request_hex": request.hex()})
        trial["clients_before"].append({"epoch": 1, "failover_attempts": 0, "downstream_delivered": 16384,
                                        "standby_control": {"ready": True, "prepared": 1}})
        trial["before"]["states"][token_id] = {
            "standby_opens": 1, "attachments": [1], "attach_sources": ["172.20.0.1"], "terminal_reason": None,
        }
        trial["clients_after"].append({"epoch": 2 if cut else 1, "failover_attempts": int(cut), "error": None,
                                       "standby_control": {"warm_resumes": int(cut)}, "upstream_acked": len(request),
                                       "downstream_delivered": len(payload), "upstream_pending": 0,
                                       "downstream_buffered": 0})
        trial["apps"].append({"index": index, "app_connections": 1, "requests": 1,
                               "bytes_received": len(payload), "sha256": digest, "eof": True, "error": None,
                               "bytes_at_event": 16384, "first_byte_after_event_ms": 650,
                               "completion_after_event_ms": 900})
        trial["after"]["states"][token_id] = {
            "attachments": [1, 2] if cut else [1],
            "attach_sources": ["172.20.0.1", "172.20.0.2"] if cut else ["172.20.0.1"],
            "standby_promotions": int(cut), "terminal_reason": "stream_eof", "up_fin": True, "down_fin": True,
            "up_bytes": len(request), "down_bytes": len(payload), "down_acked": len(payload), "down_pending_bytes": 0,
        }
        trial["after"]["origins"].append({"index": index, "connections": [{
            "connection_id": 1, "request_matches": True, "request_eof": True, "request_bytes": len(request),
            "request_sha256": hashlib.sha256(request).hexdigest(), "prefix_sent": 16384,
            "body_bytes_sent": len(payload), "complete": True, "error": None,
        }]})
    if scenario == "pause_a":
        for name in ("request_queue", "reply_queue"):
            held = 0 if name == "request_queue" else 5
            trial["a_after"][name] = {"pending": 0, "hold": {"held": held, "released": held,
                                      "first_release_ms": 281 if held else None, "programmed_ms": 280}}
    return trial


class MultiVMChecksTests(unittest.TestCase):
    def test_complete_evidence_passes_all_scenarios(self):
        for scenario in ("healthy", "pause_a", "cut_a"):
            with self.subTest(scenario=scenario):
                self.assertEqual(validate(complete_trial(scenario)), [])

    def test_changed_evidence_cannot_hide_integrity_or_continuity_failure(self):
        def mutate(trial, field):
            if field == "hash":
                trial["apps"][0]["sha256"] = "wrong"
            elif field == "request":
                trial["after"]["origins"][0]["connections"][0]["request_sha256"] = "wrong"
            elif field == "extra_socket":
                trial["after"]["origins"][0]["connections"] *= 2
            elif field == "app_retry":
                trial["apps"][0]["requests"] = 2
            elif field == "missing_state":
                del trial["after"]["states"]["token-0"]
            elif field == "cold_backup":
                trial["clients_before"][0]["standby_control"]["ready"] = False
            elif field == "unused_warm_backup":
                trial["clients_after"][0]["standby_control"]["warm_resumes"] = 0
            elif field == "wrong_os":
                trial["after"]["states"]["token-0"]["attach_sources"][1] = "172.20.0.1"
            elif field == "unmigrated_flow":
                trial["clients_after"][1]["epoch"] = 1
            elif field == "miscounted_offset":
                trial["after"]["states"]["token-0"]["down_acked"] -= 1
            elif field == "already_done":
                trial["apps"][0]["bytes_at_event"] = 32768
            elif field == "no_b_traffic":
                trial["b_after"] = copy.deepcopy(trial["b_before"])
            elif field == "per_flow_transport":
                trial["resources_host_active"]["child_processes"] *= 2
            elif field == "cleanup_hid_retention":
                trial["after"]["pool"]["active_sessions"] = 1
            elif field == "guest_socket":
                trial["guest_stopped"]["resources_after"]["tcp_live"] = 1
            elif field == "host_thread":
                trial["resources_host_after"]["python_thread_names"]["worker"] = 1
            elif field == "lost_timing":
                trial["apps"][0]["first_byte_after_event_ms"] = None
            elif field == "omitted_client":
                trial["intended_clients"] = 3
            elif field == "guest_error":
                trial["guest_control"]["error"] = "stop control failed"
            elif field == "guest_exit":
                trial["guest_control"]["returncode"] = 1
            elif field == "guest_handler_error":
                trial["guest_control"]["stderr_bytes"] = 64
            elif field == "guest_unix_socket":
                trial["guest_stopped"]["resources_after"]["handles"] += 2
            elif field == "identical_responses":
                trial["peer"]["flows"][1]["sha256"] = trial["peer"]["flows"][0]["sha256"]
                trial["apps"][1]["sha256"] = trial["apps"][0]["sha256"]

        for field in ("hash", "request", "extra_socket", "app_retry", "missing_state", "cold_backup",
                      "unused_warm_backup", "wrong_os", "unmigrated_flow", "miscounted_offset", "already_done",
                      "no_b_traffic", "per_flow_transport", "cleanup_hid_retention", "guest_socket", "host_thread",
                      "lost_timing", "omitted_client", "guest_error", "guest_exit", "guest_handler_error", "guest_unix_socket",
                      "identical_responses"):
            with self.subTest(field=field):
                trial = complete_trial("cut_a")
                mutate(trial, field)
                self.assertTrue(validate(trial), field)

    def test_windows_handle_cache_variation_is_not_a_false_leak(self):
        trial = complete_trial("healthy")
        trial["resources_host_after"]["handles"] += 2
        self.assertEqual(validate(trial), [])

    def test_pause_requires_measured_held_and_released_packets(self):
        for field in ("no_packets", "early_release", "queued_packets", "spurious_failover"):
            with self.subTest(field=field):
                trial = complete_trial("pause_a")
                queue = trial["a_after"]["reply_queue"]
                if field == "no_packets":
                    queue["hold"]["held"] = queue["hold"]["released"] = 0
                elif field == "early_release":
                    queue["hold"]["first_release_ms"] = 279
                elif field == "queued_packets":
                    queue["pending"] = 1
                else:
                    trial["clients_after"][0]["failover_attempts"] = 1
                self.assertTrue(validate(trial), field)
