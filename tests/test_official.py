"""Boundary controls for the pinned official draft profile."""
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from portable import delivery, official, workflow
from portable.harbor_observer import project_role, verifier_exec
from portable.integrity import Blocked, Invalid, read, write
from portable.judge.local_judge import AttemptDeadline, LearnerLimitExceeded, dynamic_tool
from portable.judge.public_probe import probe_source
from portable.profiles import LEGACY, OFFICIAL, PROFILES, from_seal
from portable.readiness import operational_readiness, validate
from portable.reproduce import OFFICIAL_TASK
from portable.task_modes import task_modes


class ProfileTests(unittest.TestCase):
    def test_single_eight_hour_budget_and_public_declaration(self):
        profile = PROFILES[OFFICIAL]
        time = [0]
        attempt = AttemptDeadline(profile.seconds, clock=lambda: time[0])
        self.assertEqual(dynamic_tool(profile)["inputSchema"]["properties"]["timeout_seconds"]["maximum"], 28800)
        self.assertEqual(dynamic_tool(PROFILES[LEGACY])["inputSchema"]["properties"]["timeout_seconds"]["maximum"], 7200)
        for elapsed in (7201, 21601, 28799):
            time[0] = elapsed
            self.assertEqual(attempt.remaining("api_tool_or_freeze"), 28800 - elapsed)
        time[0] = 28800
        with self.assertRaises(LearnerLimitExceeded):
            attempt.remaining("same_budget")
        with self.assertRaises(Invalid):
            from_seal({"profile": profile.receipt()}, LEGACY)
        malformed = profile.receipt()
        malformed["definition"]["docker_network"] = "host"
        with self.assertRaises(Invalid):
            from_seal({"profile": malformed})
        offline = (OFFICIAL_TASK.parents[3] / "portable/judge/probe.py").read_text()
        self.assertEqual(probe_source(offline, network="none"), offline)
        self.assertIn("request_web(BOUNDARY_PIN)", probe_source(offline, network="bridge"))
        compile(probe_source(offline, network="bridge"), "public boundary probe", "exec")
        with self.assertRaises(Invalid):
            probe_source(offline, network="host")


class GateTests(unittest.TestCase):
    def test_author_exception_is_exact_and_cannot_admit_science(self):
        path = "tasks/life-sciences/biology/spatial-domain"
        cases = official.draft_diagnostics(path)
        for script, diagnostics in cases.items():
            stdout = "\n".join(sorted(diagnostics))
            self.assertEqual(official.classify_command(script, 1, stdout, "", path, True), "user_author_draft")
            for extra, err, code in (("\nFAIL non-author finding", "", 1), ("", "tool error", 1), ("", "", 0),
                                     ("\nWARN missing dependency; skipping", "", 1)):
                self.assertEqual(official.classify_command(script, code, stdout + extra, err, path, True), "failed")
        state = operational_readiness()
        self.assertFalse(state["benchmark_admission"])
        self.assertFalse(state["example_science_ready"])
        self.assertFalse(state["official_release_ready"])
        self.assertEqual(state["axes"]["scientific_validity"]["reason"], "pending_public_mapping_applicability")
        with self.assertRaises(Invalid):
            validate({**state, "submission_ready": True})


class TaskDeliveryTests(unittest.TestCase):
    def test_canonical_modes_export_archive_and_tamper(self):
        for mask in (0o022, 0o027, 0o077):
            with self.subTest(mask=mask), tempfile.TemporaryDirectory() as scratch:
                root = Path(scratch).resolve()
                run = root / "frozen-run"
                task = run / "draft/task"
                (run / "private").mkdir(parents=True)
                old = os.umask(mask)
                try:
                    shutil.copytree(OFFICIAL_TASK, task)
                    for rel, mode in (("instruction.md", 0o640), ("solution/solve.sh", 0o750), ("environment", 0o750)):
                        item = task / rel
                        item.chmod(mode)
                        with self.assertRaises(Invalid):
                            task_modes(task)
                        task_modes(task, prepare=True)
                    seal = workflow.seal_task(run, example={"name": "synthetic"}, profile_name=OFFICIAL)
                    exported = root / "export"
                    result = delivery.export_task(run, exported)
                    copied = Path(result["task_root"])
                    payload, _ = delivery.verify_export(copied)
                    self.assertEqual(payload["task_runtime_mode_policy"]["ordinary_file"], "0644")
                    self.assertEqual(payload["seal"]["task_identity"], seal["task_identity"])
                    with self.assertRaises(Invalid):
                        delivery.export_task(run, run)
                    with self.assertRaises(Invalid):
                        delivery.export_task(run, exported)
                    (copied / "tests/test.sh").chmod(0o750)
                    with self.assertRaises(Invalid):
                        delivery.verify_export(copied)
                    archived = root / "archive"
                    artifact = delivery.deliver(run, None, archived)
                    self.assertEqual(artifact["outcome"], "incomplete")
                    digest = artifact["manifest_sha256"]
                    delivery.verify_archive(archived, digest)
                    (archived / "escape").symlink_to(root)
                    with self.assertRaises(Invalid):
                        delivery.verify_archive(archived, digest)
                    (archived / "escape").unlink()
                    manifest = archived / delivery.ARCHIVE
                    record = read(manifest)
                    record["outcome"] = "bench_output"
                    write(manifest, record)
                    with self.assertRaises(Invalid):
                        delivery.verify_archive(archived, digest)
                    with patch.object(workflow, "frozen", return_value=(task, seal, {})):
                        with self.assertRaises(Blocked):
                            workflow.archive(run, {"state": "hard_approved"})
                finally:
                    os.umask(old)


class HarborObserverTests(unittest.TestCase):
    def test_missing_or_cross_container_exec_never_becomes_exit_zero(self):
        def event(action, container="id", moment=1, **attrs):
            return {"Action": action, "timeNano": moment,
                    "Actor": {"ID": container, "Attributes": {"execID": "exec", **attrs}}}
        start = event("exec_start: bash -c (/tests/test.sh) > /logs/verifier/test-stdout.txt 2>&1", moment=2)
        end = event("exec_die", moment=3, exitCode="0")
        begin = event("exec_create: bash -c (/tests/test.sh) > /logs/verifier/test-stdout.txt 2>&1")
        self.assertEqual(verifier_exec([start, end]), [])
        self.assertEqual(verifier_exec([begin, start, event("exec_die", "other", moment=3, exitCode="0")]), [])
        self.assertEqual(verifier_exec([begin, start, end])[0]["exit_code"], 0)
        with tempfile.TemporaryDirectory() as temp:
            trial = Path(temp) / "Spatial-Domain__x"
            trial.mkdir()
            self.assertEqual(project_role("spatial-domain__x__verifier__trial", trial), "verifier")
            self.assertIsNone(project_role("another-session__verifier__trial", trial))
