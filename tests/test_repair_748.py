"""Engineering-only regressions for the 748 repair; no network, Docker or model calls."""
import copy
import hashlib
import io
import pathlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext, redirect_stdout
from unittest.mock import Mock, patch
from uuid import uuid4

from portable import acceptance, delivery, live, native_trajectory, official, readiness, workflow
from portable.harbor_observer import (KERNEL_PROBE, PROJECT_KEY, SERVICE_KEY, engineering_evidence,
                                      observer_policy_digest, paths_match, public_observation, verifier_exec)
from portable.integrity import Blocked, Invalid, identity, read, sha, write
from portable.judge.mode_fixture import PROBE, make_view
from portable.judge.public_boundary import host_routes, nft_policy, restricted_ranges
from portable.network_controls import HOST_CLOCK, CONTAINER_CLOCK, METHOD, PROTOCOLS, TARGETS, dns_selection, host_request_batch, pinned_tls, validate_pair_set
from portable.profiles import OFFICIAL, PROFILES
from portable.reproduce import OFFICIAL_TASK
from portable.scientific_policy import assessment
from portable.task_modes import task_modes

ROOT = OFFICIAL_TASK.parents[3]


def fixture_run(root, *, name="original", title=None, missing_canary=False, lock=True, seed="a", example_name=None):
    run = root / name
    (run / "private").mkdir(parents=True)
    write(run / "private/manifest.json", {})
    draft = run / "draft/task"
    shutil.copytree(OFFICIAL_TASK, draft)
    if title:
        path = draft / "task.toml"
        path.write_text(path.read_text().replace("terminal-bench-science/spatial-domain", title))
    if missing_canary:
        path = draft / "instruction.md"
        path.write_text("\n".join(line for line in path.read_text().splitlines() if "harbor-canary" not in line) + "\n")
    task_modes(draft, prepare=True)
    unsigned = {"name": example_name or name, "seed_commitment": seed * 64}
    if lock:
        unsigned["data_lock_sha256"] = sha(ROOT / "examples/spatial-domain/data.lock.json")
    seal = workflow.seal_task(run, example=unsigned, profile_name=OFFICIAL)
    return run, seal


def state_for(run, seal):
    return {"schema": 1, "state": "task_frozen", "id": "sealed-fixture-state", "profile": seal["profile"],
            "task_identity": seal["task_identity"], "seal_sha256": sha(run / "frozen/seal.json"), "proof": {},
            "execution_origin": "live_controller"}


class TrustAndLifecycleTests(unittest.TestCase):
    def test_all_axes_forgery_and_scientific_identity(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            run, seal = fixture_run(root)
            result = delivery.export_task(run, root / "export")
            path = root / "export" / delivery.EXPORT
            record = read(path)
            fake = copy.deepcopy(record)
            for row in fake["readiness"]["axes"].values():
                row.update(status="passed", evidence_sha256=["a"*64])
            for key in fake["readiness"]:
                if key.endswith("_ready") or key == "benchmark_admission":
                    fake["readiness"][key] = True
            write(path, fake)
            with self.assertRaises(Invalid):
                delivery.verify_export(Path(result["task_root"]))
            self.assertTrue(workflow.scientific_example_excluded(run / "frozen/task", seal))
            for title in ("terminal-bench-science/renamed-spatial", "terminal-bench-science/independent-display"):
                variant, changed = fixture_run(root, name=title.split("/")[-1], title=title, seed="b")
                self.assertEqual(changed["hashes"]["public"], seal["hashes"]["public"])
                self.assertEqual(assessment(changed)["reason"], "blocked_public_label_recovery")
                self.assertTrue(workflow.scientific_example_excluded(variant / "frozen/task", changed))
            unrelated, other = fixture_run(root, name="unsigned-data", lock=False)
            self.assertEqual(assessment(other)["state"], "pending")
            self.assertTrue(workflow.scientific_example_excluded(unrelated / "frozen/task", other))

    def test_real_official_commands_on_blank_draft_and_canary_negative(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            run, seal = fixture_run(root)
            state = state_for(run, seal)
            with self.assertRaises(Blocked):
                live.require_official(run, state, run / "frozen/task", seal)
            result = live.validate_official(run, state, ROOT / ".runtime")
            self.assertEqual(result["status"], "user_author_draft")
            raw = run / "official-validation/0001/checks"
            proof = live.require_official(run, state, run / "frozen/task", seal)
            self.assertEqual(proof.status, "passed_with_author_draft")
            bundle = readiness.operational_readiness(seal=seal, task=run / "frozen/task",
                                                     run_id=state["id"], evidence=[proof])
            self.assertEqual(bundle["axes"]["author_metadata"]["status"], "user_author_draft")
            self.assertFalse(bundle["submission_ready"])
            valid = read(raw / "RESULT.json")
            for field, replacement in (("producer", "arbitrary"), ("source", {}), ("profile", {}),
                                       ("subject", {**valid["subject"], "run_id": "other"}),
                                       ("task_identity", "a" * 64)):
                write(raw / "RESULT.json", {**valid, field: replacement})
                with self.assertRaises(Invalid):
                    official.verify_official_receipt(raw, seal, run / "frozen/task", state["id"],
                                                     sha(raw / "RESULT.json"))
            write(raw / "RESULT.json", valid)
            (raw / "check-canary/stdout.txt").write_text("other output")
            with self.assertRaises(Invalid):
                official.verify_official_receipt(raw, seal, run / "frozen/task", state["id"], sha(raw / "RESULT.json"))
            bad, bad_seal = fixture_run(root, name="canary", missing_canary=True)
            bad_state = state_for(bad, bad_seal)
            with self.assertRaisesRegex(Invalid, "official check failure"):
                live.validate_official(bad, bad_state, ROOT / ".runtime")
            with patch.object(live, "baselines", side_effect=AssertionError("must block before Harbor")):
                bad_state["state"] = "image_audited"
                with self.assertRaises(Blocked):
                    live.build_accept_export(bad, bad_state, "accept", ROOT / ".runtime")
                bad_state["state"] = "accepted"
                with self.assertRaises(Blocked):
                    live.build_accept_export(bad, bad_state, "public-export", ROOT / ".runtime")
            report = read(bad / "official-validation/0001/checks/RESULT.json")
            canary = next(x for x in report["raw_checks"] if x["script"].endswith("check-canary.sh"))
            self.assertEqual(canary["classification"], "failed")


def job_config():
    env_nil = ("import_path","override_cpus", "override_memory_mb", "override_gpus", "override_tpu", "override_storage_mb", "mounts")
    agent_nil = ("import_path", "override_timeout_sec", "override_setup_timeout_sec", "max_timeout_sec",
                 "n_concurrent", "load_trajectory")
    time_nil = ("agent_timeout_multiplier", "verifier_timeout_multiplier", "agent_setup_timeout_multiplier",
                "environment_build_timeout_multiplier", "user_agent")
    return {"schema_version": 2, "n_samples": 1, "n_concurrent_trials": 1, "retry": {"max_retries": 0},
            "job_name": "oracle", "tasks": [{"path": "/fixture/task"}],
            "agents": [{"name": "oracle", "kwargs": {}, **dict.fromkeys(agent_nil), "resume_trajectory": False,
                        "extra_allowed_hosts": []}],
            "environment": {"type": "docker", **dict.fromkeys(env_nil), "delete": True, "kwargs": {},
                            "extra_allowed_hosts": [], "extra_docker_compose": [],
                            "cpu_enforcement_policy": "auto", "memory_enforcement_policy": "auto"},
            "verifier": {"override_timeout_sec": None, "max_timeout_sec": None, "disable": False},
            "timeout_multiplier": 1.0, **dict.fromkeys(time_nil), "install_only": False, "override_error_policy": {},
            "datasets": [], "source_jobs": [], "extra_instructions": [], "extra_instruction_paths": []}


class HarborContractTests(unittest.TestCase):
    def test_exact_job_schema_and_no_overrides(self):
        params = {"job_name": "oracle", "agent": "oracle", "task_path": "/fixture/task", "kwargs": {}}
        good = job_config()
        self.assertEqual(acceptance.native_job_config(good, **params), good)
        for key, value in (("schema_version", 999), ("n_samples", True), ("n_concurrent_trials", 2),
                           ("retry", {"max_retries": 3}), ("verifier", {"disable": True}),
                           ("environment", {**good["environment"], "override_gpus": 2}),
                           ("environment", {**good["environment"], "import_path":"anonymous.unloaded:Environment"}),
                           ("agent_timeout_multiplier", 0.5), ("tasks", [{"path": "/other"}])):
            with self.subTest(key=key), self.assertRaises(Invalid):
                acceptance.native_job_config({**good, key: value}, **params)
        missing = copy.deepcopy(good)
        del missing["n_samples"]
        with self.assertRaises(Invalid):
            acceptance.native_job_config(missing, **params)

    def test_missing_observer_preserves_harbor_reward_with_engineering_failure(self):
        from portable.evidence_origin import offline_io
        with offline_io(), tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            run, seal = fixture_run(root)
            destination = root / "baseline"
            def fake_command(executable, args, path, **kwargs):
                path.write_text("[]")
            def fake_trial(*args, **kwargs):
                return {"trial": "oracle-fixture", "reward": 1, "reward_valid": True, "exception_info": None}

            def fake_launch(*args,**kwargs):
                receipt=destination/"oracle-command-result.json"
                write(receipt,{"exit":0})
                return {"observer_sha256":None,"command_result_sha256":sha(receipt)}

            with (patch.object(acceptance, "require_engine"), patch.object(acceptance, "harbor_cli", return_value=Path("/fixture/harbor")),
                  patch.object(acceptance, "task_receipt", return_value={"checksum": "b"*64, "name": "fixture"}),
                  patch.object(acceptance, "verifier_serial", return_value=nullcontext()),
                  patch.object(acceptance, "command", side_effect=fake_command),
                  patch.object(acceptance, "run_trial", side_effect=fake_launch) as launch,
                  patch.object(acceptance, "trial_result", side_effect=fake_trial)):
                with self.assertRaisesRegex(Invalid, "engineering evidence_incomplete"):
                    acceptance.baselines(run, root, destination, engine_id="engine")
            self.assertEqual(launch.call_count, 1)
            raw = read(destination / "receipt.json")
            self.assertEqual(raw["status"], "evidence_incomplete")
            self.assertEqual(raw["remaining_phases"]["nop"], "not_run")
            self.assertEqual(raw["trials"]["oracle"]["reward"], 1)

    def test_valid_explicit_copy_mode_and_hidden_copy_negative(self):
        denied = ("/data/private", "/run/docker.sock", "/var/run/docker.sock", "/state/auth.json", "/root/.codex",
                  "/home/solver/.codex", "/tests", "/tests/truth", "/solution", "/solution/solve.sh")
        paths = {path: {"present": False} for path in denied}
        paths["/task"] = {"readable": True, "executable": True, "present": True}
        self.assertTrue(paths_match(paths, "learner", False))
        self.assertFalse(paths_match({**paths, "/tests/truth": {"present": True}}, "learner", False))


class NativeInputTests(unittest.TestCase):
    def test_locked_native_reward_preconditions_preserve_raw_files(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            trial = root / "trial"
            (trial / "agent").mkdir(parents=True)
            raw = {"schema_version":1,"id":str(uuid4()),"trial_name":trial.name,"task_name":"fixture",
                   "trial_uri":trial.as_uri(),"task_id":{"path":str(root / "task")},"task_checksum":"a"*64,
                   "config":{"trial_name":trial.name,"trials_dir":str(root),"task":{"path":str(root/"task")}},
                   "agent_info":{"name":"codex","version":"0.174.0","model_info":{"name":"fixture-model"}},
                   "started_at":"2026-12-07T00:00:00Z","finished_at":"2026-12-07T00:01:00Z",
                   "reward_valid":True,"exception_info":None,"step_results":None,"verifier_result":{"rewards":{"reward":1}}}
            trace = {"schema_version":"ATIF-v1.6","agent":{"name":"codex","version":"0.174.0"},
                     "steps":[{"step_id":1,"source":"agent","message":"synthetic without any model call"}]}
            result, trajectory = trial / "result.json", trial / "agent/trajectory.json"
            write(trajectory, trace)
            def invoke(expected=None):
                return native_trajectory.analysis_input(trial, expected or sha(result), sha(trajectory),
                                                        "analysis-agent", "analysis-model", root, root / "output")
            write(result, raw)
            digests = (sha(result), sha(trajectory))
            with patch.object(native_trajectory, "validate_native_schema") as schema:
                self.assertFalse(invoke()["analysis_executed"])
                schema.assert_called_once()
                self.assertEqual((sha(result), sha(trajectory)), digests)
                for override in ({"reward": 1}, {"verifier_result": None},
                                 {"verifier_result": {"rewards": {"reward": True}}},
                                 {"trial_name": "other"}, {"started_at": None}):
                    write(result, {**raw, **override})
                    with self.assertRaises(Invalid):
                        invoke()
                with self.assertRaises(Invalid):
                    invoke("a" * 64)
                trajectory.unlink()
                trajectory.symlink_to(result)
                with self.assertRaises(Invalid):
                    invoke()


def synthetic_pins():
    choices = []
    for host in TARGETS:
        response = {"Status":0,"TC":False,"Question":[{"name":host+".","type":1}],
                    "Answer":[{"name":host+".","type":5,"data":"example.net.","TTL":50},
                              {"name":"example.net.","type":1,"data":"198.18.0.218","TTL":60},
                              {"name":"example.net.","type":1,"data":"104.20.23.154","TTL":300}]}
        raw = json.dumps(response)
        choices.append({**dns_selection(response,host), "dns_host":"dns.google","dns_peer":"198.18.0.225",
            "dns_tls_verified":True,"dns_response":response,"dns_response_raw":raw,
            "dns_response_sha256":hashlib.sha256(raw.encode()).hexdigest(),"started":1,"received":2,"expires":51,
            "started_monotonic":10,"received_monotonic":11,"expires_monotonic":60,"clock_domain":HOST_CLOCK})
    return choices


def observed_clock(utc, domain=HOST_CLOCK):
    return {"utc":utc, "monotonic":utc+9, "domain":domain}


def synthetic_pairs(context, netns="net:[18]"):
    pins = synthetic_pins()
    allow, verifier = [], []
    for pin in pins:
        for mode, port in PROTOCOLS:
            common = {"host":pin["host"],"sni":pin["host"] if mode=="HTTPS" else None,
                      "url":f"{mode.lower()}://{pin['host']}/","ip":pin["ip"],"port":port,"protocol":mode,
                      "connected":True,"socket_connected":True,"started":3,"ended":4,
                      "started_monotonic":100,"ended_monotonic":101,"clock_domain":CONTAINER_CLOCK}
            allow.append({**common,"peer":pin["ip"],"peer_port":port,"tls_verified":True if mode=="HTTPS" else None,
                          "status":200,"body_prefix_bytes":64,"body_sha256":"d"*64,
                          "started_monotonic":12,"ended_monotonic":13,"clock_domain":HOST_CLOCK})
            verifier.append({**common,"socket_connected":False,"connected":False,"error_type":"TimeoutError"})
    container = {"id":context["container_id"],"pid":43,"started_at":"2026-12-07T10:00:00Z","running":True,"netns":netns}
    return {"method":METHOD,"nonce":context.get("nonce"),"context":context,"pins":pins,"pins_sha256":identity(pins),
            "container_before":container.copy(),"container_after":container.copy(),
            "origin_clock":observed_clock(0.75),"reserve_clock":observed_clock(2.5),"dispatch_clock":observed_clock(2.75),
            "collected_clock":observed_clock(4.25),"terminal_clock":observed_clock(4.5),
            "container_before_monotonic":11.5,"requests_start_monotonic":11.75,"requests_end_monotonic":13.25,
            "container_after_monotonic":13.5,"container_before_utc":2.5,"container_after_utc":4.5,"allow":allow,"verifier":verifier}


class NetworkAndModeTests(unittest.TestCase):
    def test_fixed_transport_pin_window_and_peer_class_are_independent(self):
        context={"container_id":"a"*64}
        proof = synthetic_pairs(context)
        self.assertEqual(validate_pair_set(proof,expected_context=context,policy_active=True),"passed")
        self.assertEqual(public_observation({"public_https":{**proof["allow"][0],"tls_verified":True,
                                                               "peer":"198.18.0.218"}})["peer_class"],"non_global")
        for change in ({"allow":[]},{"verifier":proof["verifier"][:3]}, {"verifier":[proof["verifier"][0]]*4},
                       {"container_after":{**proof["container_after"],"pid":3}},
                       {"allow":[{**proof["allow"][0],"connected":False},*proof["allow"][1:]]},
                       {"verifier":[{**proof["verifier"][0],"ended":60},*proof["verifier"][1:]]},
                       {"verifier":[{**proof["verifier"][0],"port":123},*proof["verifier"][1:]]},
                       {"container_after_monotonic":60}, {"container_after_utc":60},
                       {"allow":[{**proof["allow"][0],"started_monotonic":10},*proof["allow"][1:]]},
                       {"verifier":[{**proof["verifier"][0],"error_type":"ValueError"},*proof["verifier"][1:]]}):
            self.assertEqual(validate_pair_set({**proof,**change},expected_context=context,policy_active=True),"evidence_incomplete")
        self.assertEqual(validate_pair_set(proof,expected_context=context,policy_active=False),"evidence_incomplete")
        bad = {**proof,"verifier":[{**proof["verifier"][0],"socket_connected":True},*proof["verifier"][1:]]}
        self.assertEqual(validate_pair_set(bad,expected_context=context,policy_active=True),"policy_failed")
        with patch("portable.network_controls.subprocess.run", side_effect=subprocess.TimeoutExpired("control", 7)) as child:
            with self.assertRaisesRegex(Invalid, "bounded host matrix control failed"):
                host_request_batch(proof["pins"])
            self.assertEqual(child.call_args.kwargs["timeout"], 7)
            self.assertEqual(set(child.call_args.kwargs["env"]), {"PATH", "LC_ALL"})
        pin = proof["pins"][0]
        with patch("socket.create_connection",side_effect=AssertionError("expired control can't dial")):
            self.assertFalse(pinned_tls({**pin,"expires":1})["connected"])
        answer = pin["dns_response"]
        for change in ({"Question":[{"name":"other.example.","type":1}]},{"TC":True},{"Status":False},
                       {"Answer":[{"name":"wrong.example.","type":1,"TTL":25,"data":"104.20.23.154"}]},
                       {"Answer":[{"name":"example.com.","type":5,"TTL":25,"data":"example.com."}]}):
            with self.assertRaises(Invalid):
                dns_selection({**answer,**change})

    def test_kernel_probe_sends_only_the_planned_matrix_or_single_learner_request(self):
        pins = synthetic_pins()
        cases = [(pins, [], 0, 1), (pins[0], None, 1, 0)]
        for plan, matrix_result, pinned_calls, matrix_calls in cases:
            fixed = Mock(return_value={"connected": True})
            matrix = Mock(return_value=matrix_result)
            filesystem = {"/proc/self/cgroup": "0::/fixture", "/sys/fs/cgroup/memory.max": "1",
                          "/sys/fs/cgroup/cpu.max": "1000 1000"}
            def path_read(path, *args, **kwargs):
                return filesystem[str(path)]

            with (patch.object(sys, "argv", ["trusted-kernel-probe", json.dumps(plan)]),
                  patch.object(pathlib.Path, "is_file", lambda path: str(path) in filesystem),
                  patch.object(pathlib.Path, "read_text", path_read),
                  patch("os.readlink", return_value="net:[42]") as netns,
                  redirect_stdout(io.StringIO()) as output):
                exec(KERNEL_PROBE, {"pinned_tls": fixed, "request_batch": matrix})
            netns.assert_called_once_with("/proc/self/ns/net")
            row = json.loads(output.getvalue())
            self.assertEqual(matrix_calls, matrix.call_count)
            self.assertEqual(pinned_calls, fixed.call_count)
            self.assertEqual(row["verifier_requests"], matrix_result)
            self.assertEqual(row["public_https"], {"connected": True} if pinned_calls else None)

    def test_policy_default_denies_private_and_mode_views_are_actual(self):
        routes, _ = host_routes(
            "Internet:\nDestination Gateway Flags Netif Expire\ndefault 192.168.1.1 UG en0\n192.168.1 link#2 U en0\n",
            "en0: flags=1<UP,RUNNING>\n inet 192.168.1.5 netmask 0xffffff00\n", {"en0":2})
        deny = restricted_ranges(routes,["172.20.0.0/16"])
        self.assertIn("198.18.0.0/15", deny)
        self.assertIn("policy drop", nft_policy(deny))
        self.assertNotIn("127.0.0.11 udp dport 53 accept", nft_policy(deny))
        compile(PROBE,"cross-owner fixture","exec")
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage)
            for role in ("learner","reference","verifier"):
                view = make_view(OFFICIAL_TASK, root/role, role)
                if role == "learner":
                    self.assertFalse(any(name.startswith(("tests/","solution/")) for name in view["entries"]))
                else:
                    self.assertEqual(view["entries"][view["entry"]]["sha256"], sha(OFFICIAL_TASK/view["entry"]))
                    self.assertIn((view["entry"], 0o750), view["negative"])


class ObserverChainTests(unittest.TestCase):
    def test_engineering_from_raw_three_container_observations(self):
        from portable.evidence_origin import offline_io
        from test_repair_e48 import synthetic_engine_observation

        with tempfile.TemporaryDirectory() as stage, offline_io():
            root = Path(stage).resolve()
            run, seal = fixture_run(root)
            task = run / "frozen/task"
            attempt = acceptance.attempt_subject(seal, "test-run", "nop", "baselines/nop",
                                                 engine_id="synthetic", task=task)
            trial = "Task__Abc"
            synthetic_engine_observation(root, "nop", task, attempt, trial, include_sidecar=True)
            captured = root / "nop-runtime"
            path = captured / "observer.json"
            original = read(path)
            stream = captured / "docker-events.jsonl"
            events = [json.loads(line) for line in stream.read_text().splitlines()]

            def status(rows=events, changes=None):
                stream.write_text("".join(json.dumps(event)+"\n" for event in rows))
                record = {**original, "artifacts": {key:sha(captured / key) for key in original["artifacts"]},
                          **(changes or {})}
                write(path,record)
                return engineering_evidence(captured,trial=trial,profile=PROFILES[OFFICIAL],subject=attempt,
                                            expected_sha=sha(path))

            self.assertEqual(status()["status"],"passed")
            self.assertEqual(status(events[:-1])["status"],"evidence_incomplete")
            self.assertEqual(status(changes={"errors":["early stream termination"]})["status"],"evidence_incomplete")
            nonzero = copy.deepcopy(events)
            nonzero[-1]["Actor"]["Attributes"]["exitCode"]="7"
            self.assertEqual(status(nonzero)["exec"]["exit_code"],7)
            sidecar = captured / "inspect" / ("3"*64+".json")
            verifier = captured / "inspect" / ("2"*64+".probe.json")
            learner = captured / "inspect" / ("1"*64+".json")
            for item, alter in (
                (sidecar, lambda row:{**row,"mounts":[{"Source":"/synthetic-private","Destination":"/logs","RW":True}]}),
                (sidecar, lambda row:{**row,"host":{**row["host"],"privileged":True}}),
                (verifier, lambda row:{**row,"sidecar_policy":{**row["sidecar_policy"],
                           "rules":row["sidecar_policy"]["rules"].replace("meta mark 0x0001bf52 return",
                                                                         "ip protocol tcp accept\nmeta mark 0x0001bf52 return")}}),
                (learner, lambda row:{**row,"image_id":"sha256:"+"0"*64}),
                (learner, lambda row:{**row,"image":{**row["image"],"layers":["sha256:"+"0"*64]}}),
            ):
                raw = read(item)
                write(item,alter(raw))
                self.assertNotEqual(status()["status"],"passed")
                write(item,raw)

    def test_shell_child_error_remains_nonzero_even_with_a_log(self):
        with tempfile.TemporaryDirectory() as folder:
            from subprocess import CalledProcessError
            with self.assertRaises(CalledProcessError) as error:
                acceptance.command(Path("/bin/sh"), ["-c", "printf log-ok; exit 7"], Path(folder)/"log",
                                   env={"PATH":"/usr/bin:/bin"})
            self.assertEqual(error.exception.returncode,7)
            self.assertEqual((Path(folder)/"log").read_text(),"log-ok")


class PublicGateTests(unittest.TestCase):
    def test_missing_or_forged_preflight_blocks_before_docker_or_credentials(self):
        from types import SimpleNamespace
        from portable.judge.local_judge import run as judge_run

        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            run, seal = fixture_run(root)
            state = state_for(run, seal)
            state["state"] = "public_exported"
            with patch.object(live, "docker_ready", side_effect=AssertionError("Docker must not start")):
                with self.assertRaisesRegex(Blocked, "fixture-public"):
                    live.judge(run, state, root / "missing-runtime", root / "inaccessible-auth")
            fake = SimpleNamespace(build={"profile":seal["profile"],"source":seal["source"]},
                                   seal=seal,run_id=state["id"],
                                   public_authorization={"status":"passed","digest":"a"*64})
            with self.assertRaisesRegex(Blocked, "same-run"):
                judge_run(fake)
