"""Portable controller regressions using synthetic, non-scientific fixtures."""
import io
import json
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from portable.acceptance import INGEST_SELECTOR

from portable.images import scan_tree
from portable.integrity import Invalid, identity, inventory, parse, sha, verify, write
from portable.judge.fixture import partial_json_rpc
from portable.judge.local_judge import AppServer, AttemptDeadline, DockerShell, LearnerLimitExceeded, RunError
from portable.runtime import transfer_locked
from portable.workflow import (archive, check_seal, classify, export_role, import_role, init,
                               locked, move, require, revise, role_claim, seal_task, turn_evidence)


class IntegrityTests(unittest.TestCase):
    def test_locked_download_range_boundaries(self):
        artifact = b"locked-official-fixture"

        class Response(io.BytesIO):
            status = 206

            def geturl(self):
                return "https://fixture.invalid/object"

        def upstream(request, *, timeout):
            first, last = map(int, request.headers["Range"].removeprefix("bytes=").split("-"))
            result = Response(artifact[first:last + 1])
            result.headers = {"Content-Range": f"bytes {first}-{last}/{len(artifact)}"}
            return result

        output = io.BytesIO()
        with patch("portable.runtime.urlopen", side_effect=upstream):
            transfer_locked("https://fixture.invalid/object", output, len(artifact), chunk_bytes=5)
        self.assertEqual(output.getvalue(), artifact)
        with patch("portable.runtime.urlopen", side_effect=upstream), self.assertRaises(Invalid):
            transfer_locked("https://fixture.invalid/object", io.BytesIO(), len(artifact) - 1, chunk_bytes=5)

    def test_manifest_strict_and_tamper(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            sample = root / "file.txt"
            sample.write_text("locked")
            entries = inventory(root)
            verify(root, entries)
            sample.write_text("tampered")
            with self.assertRaises(Invalid):
                verify(root, entries)
            for unsafe in ("../file.txt", "/tmp/file.txt", "nested//x", "folder/./file"):
                with self.subTest(unsafe=unsafe), self.assertRaises(Invalid):
                    verify(root, {unsafe: entries["file.txt"]})
            (root / "link").symlink_to(sample)
            with self.assertRaises(Invalid):
                inventory(root)
            with self.assertRaises(Invalid):
                parse('{"file": {}, "file": {}}')

    def test_image_fingerprint_and_allowlist(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            private = root / "secret"
            private.write_bytes(b"private-dummy-fixture")
            blob = io.BytesIO()
            with tarfile.open(fileobj=blob, mode="w") as writer:
                writer.add(private, arcname="var/unexpected.txt")
            for blocked in [True, False]:
                blob.seek(0)
                with tarfile.open(fileobj=blob, mode="r|") as archive:
                    if blocked:
                        with self.assertRaises(Invalid):
                            scan_tree(archive, {sha(private)}, {}, merged=False)
                    else:
                        self.assertEqual(scan_tree(archive, set(), {}, merged=False), 1)
            blob = io.BytesIO()
            with tarfile.open(fileobj=blob, mode="w") as writer:
                writer.add(private, arcname="task/unlisted.txt")
            blob.seek(0)
            with tarfile.open(fileobj=blob, mode="r|") as archive, self.assertRaises(Invalid):
                scan_tree(archive, set(), {}, merged=True)


def official_score(reward=1):
    return {"run_kind": "independent_judge_score", "status": "passed", "exception_info": None,
            "reward": reward, "output_identity": "a" * 64, "trial_result_sha256": "b" * 64,
            "agent_info": {"name": "submission-ingest", "version": "1.0.0"},
            "harbor": "0.28.0", "agent_selector": INGEST_SELECTOR, "reward_valid": True,
            "step_results": None, "started_at": "2026-12-07T06:00:00Z",
            "finished_at": "2026-12-07T06:00:01Z"}


def completed_judge():
    return {"run_kind": "judge", "run_status": "completed", "turn_status": "completed",
            "model": "gpt-6.2-sol", "reasoning_effort": "high", "model_provider": "openai",
            "requested_model": "gpt-6.2-sol", "requested_reasoning_effort": "high",
            "thread_id": str(uuid4()), "turn_id": str(uuid4()), "allow_provider_model_fallback": False,
            "tool_interface": {"confirmed_no_native_environment": True}, "docker": {"removed": True}}


class StateTests(unittest.TestCase):
    def test_route_valid_and_invalid(self):
        score = official_score()
        judge = completed_judge()
        self.assertEqual(classify(judge, score), "easy")
        self.assertEqual(classify(judge, {**score, "reward": 0}), "hard")
        for change in ({"turn_status": "incomplete"}, {"run_status": "learner_resource_limit"},
                       {"reasoning_effort": "medium"}, {"model_provider": "other"},
                       {"allow_provider_model_fallback": True}, {"run_kind": "offline_engineering_fixture"}):
            with self.subTest(change=change), self.assertRaises(Invalid):
                classify({**judge, **change}, score)
        for change in ({"reward": float("nan")}, {"reward": True}, {"exception_info": {}}, {"status": "failed"}):
            with self.subTest(change=change), self.assertRaises(Invalid):
                classify(judge, {**score, **change})

    def test_real_turn_context_required(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            path = root / "model.jsonl"
            records = [
                {"type":"session_meta", "payload":{"id":"fixture-thread", "model_provider":"openai"}},
                {"type":"turn_context", "payload":{"turn_id":"fixture-turn", "model":"gpt-6-astra", "effort":"ultra"}},
                {"type":"event_msg", "payload":{"turn_id":"fixture-turn", "type":"task_complete"}},
            ]
            path.write_text("".join(json.dumps(row)+"\n" for row in records))
            self.assertEqual(turn_evidence("Lead", path, turn_id="fixture-turn")["effective"], "unknown")
            with self.assertRaisesRegex(Invalid, "unknown Reviewer lineage"):
                turn_evidence("Reviewer", path, turn_id="fixture-turn")
            with self.assertRaises(Invalid):
                turn_evidence("Builder", path, turn_id="fixture-turn")
            with self.assertRaises(Invalid):
                turn_evidence("Reviewer", path, turn_id="unknown")

    def test_task_freeze_rechecks_content(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            task = root / "draft/task"
            template = Path(__file__).resolve().parents[1] / "examples/spatial-domain/task"
            shutil.copytree(template, task, ignore=shutil.ignore_patterns("__pycache__"))
            (root / "private").mkdir()
            (root / "private/seed").write_bytes(b"fixture seed")
            first = seal_task(root, example={"name": "synthetic-only"})
            target, second = check_seal(root)
            self.assertEqual(first["task_identity"], second["task_identity"])
            (target / "instruction.md").write_text("tampered")
            with self.assertRaises(Invalid):
                check_seal(root)

    def test_hard_archive_requires_attested_independent_approval(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            config, run = root / "domain.json", root / "run"
            write(config, {"name": "synthetic", "domain": "test", "question": "test"})
            init(run, config)
            template = Path(__file__).resolve().parents[1] / "examples/spatial-domain/task"
            shutil.copytree(template, run / "draft/task", ignore=shutil.ignore_patterns("__pycache__"))
            seal = seal_task(run, example={"name": "state-fixture"})
            score_path = "score-attempts/0001/harbor"
            for item in ("acceptance", "build", "plan", "judge/submission/output", "judge/receipt", score_path):
                (run / item).mkdir(parents=True)
            judge = {**completed_judge(), "task_identity": seal["task_identity"]}
            write(run / "judge/receipt/receipt.json", judge)
            write(run / score_path / "receipt.json", {
                **official_score(0), "synthetic_fixture": True, "task_identity": seal["task_identity"],
                "output_identity": identity(inventory(run / "judge/submission/output")),
            })
            prior_roles = {role: str(uuid4()) for role in ("1-Lead", "1-Builder", "0-Reviewer")}
            for role, thread in prior_roles.items():
                write(run / "roles" / role / "model.json", {"thread_id": thread})
            with locked(run) as (_, state):
                move(run, state, "hard_pending_review", task_identity=seal["task_identity"],
                     seal_sha256=sha(run / "frozen/seal.json"), plan_manifest=inventory(run / "plan"),
                     accepted_score_attempt=1,
                     role_import_sha256={name: identity(inventory(run / "roles" / name)) for name in prior_roles},
                     proof={name: inventory(run / folder) for name, folder in (
                         ("score", score_path), ("judge_output", "judge/submission/output"),
                         ("judge_receipt", "judge/receipt"), ("acceptance", "acceptance"), ("build", "build"),
                     )})
                with self.assertRaises(Invalid):
                    archive(run, state)
                packet = export_role(run, state, "Reviewer") / "request.json"
                review = root / "review"
                review.mkdir()
                note = review / "review.md"
                note.write_text("Synthetic control for the approval gate.\n")
                decision = review / "decision.json"
                write(decision, {"task_identity": seal["task_identity"], "decision": "approve"})
                rollout = root / "reviewer.jsonl"

                def simulate(thread, *, lineage=None, prior_turn=False):
                    payload = {"id": thread, "session_id": thread, "cli_version": "0.174.0",
                               "model_provider": "openai", **(lineage or {})}
                    model_records = [{"type": "session_meta", "payload": payload}]
                    if prior_turn:
                        model_records.append({"type": "event_msg", "payload": {
                            "type": "task_started", "turn_id": "previous-turn"}})
                    model_records.extend([
                        {"type": "event_msg", "payload": {"type": "task_started", "turn_id": "fixture-turn"}},
                        {"type": "turn_context", "payload": {
                            "turn_id": "fixture-turn", "model": "gpt-6-astra", "effort": "ultra"}},
                        {"type": "event_msg", "payload": {"turn_id": "fixture-turn", "type": "task_complete",
                            "last_agent_message": json.dumps(role_claim(packet, review))}},
                    ])
                    rollout.write_text("".join(json.dumps(row) + "\n" for row in model_records))

                for thread in (judge["thread_id"], *prior_roles.values()):
                    simulate(thread)
                    with self.subTest(thread=thread), self.assertRaisesRegex(Invalid, "cannot reuse|already been used"):
                        import_role(run, state, "Reviewer", packet, review, rollout, "fixture-turn")
                for supplied in ({"lineage": {"forked_from_id": judge["thread_id"]}}, {"prior_turn": True},
                                 {"lineage": {"history_base": {"other": "history"}}},
                                 {"lineage": {"cli_version": "unknown"}}):
                    simulate(str(uuid4()), **supplied)
                    with self.subTest(supplied=supplied), self.assertRaises(Invalid):
                        import_role(run, state, "Reviewer", packet, review, rollout, "fixture-turn")
                self.assertFalse((run / "bench_output").exists())

                reviewer = str(uuid4())
                simulate(reviewer)
                note.write_text("Altered after the completed turn.\n")
                with self.assertRaisesRegex(Invalid, "attest"):
                    import_role(run, state, "Reviewer", packet, review, rollout, "fixture-turn")
                note.write_text("Synthetic control for the approval gate.\n")
                import_role(run, state, "Reviewer", packet, review, rollout, "fixture-turn")
                self.assertEqual(state["state"], "hard_approved")
                original = rollout.read_bytes()
                simulate(reviewer, prior_turn=True)
                with self.assertRaises(Invalid):
                    archive(run, state)
                self.assertFalse((run / "bench_output").exists())
                rollout.write_bytes(original)
                archive(run, state)
                self.assertTrue((run / "bench_output/review/decision.json").is_file())

    def test_revision_preserves_prior_files_and_requires_gate(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            config = root / "domain.json"
            write(config, {"name":"demo","domain":"test","question":"question"})
            run = root / "run"
            init(run, config)
            with locked(run) as (_, state):
                with self.assertRaises(Invalid):
                    require(state, "hard_approved")
                (run / "plan").mkdir()
                (run / "draft/marker").write_text("draft")
                move(run, state, "rework_required", plan_manifest=inventory(run / "plan"))
                revise(run, state, "clarify evidence")
                self.assertEqual(state["state"], "plan_frozen")
                self.assertEqual(state["revision"], 2)
                self.assertEqual((run / "revisions/1/draft/marker").read_text(), "draft")
                self.assertEqual((run / "draft/marker").read_text(), "draft")


class ScriptedAppServer(AppServer):
    def send(self, _message):
        pass

    def call(self, method, params, **kwargs):
        if method == "initialize":
            return {}
        if method != "thread/start":
            raise AssertionError("must reject wrong identity before starting a turn")
        if params["allowProviderModelFallback"] or params["environments"] != []:
            raise AssertionError("the fresh thread request must disable fallback and native tools")
        return {"thread":{"id":"fixture-thread","environments":[],"ephemeral":True,"turns":[]},
                "model":self.test_model,"modelProvider":"openai","reasoningEffort":self.test_effort,
                "instructionSources":[],"approvalPolicy":"never",
                "sandbox":{"type":"readOnly","networkAccess":False}}


class JudgeProtocolTests(unittest.TestCase):
    def test_absolute_rpc_partial_frame_deadline(self):
        with tempfile.TemporaryDirectory() as stage:
            path = Path(stage).resolve() / "partial-frame"
            partial_json_rpc(path)

    def test_combined_submission_limit(self):
        with tempfile.TemporaryDirectory() as stage:
            shell = DockerShell.__new__(DockerShell)
            shell.submission = Path(stage).resolve()
            shell.output_dir = shell.submission / "output"
            shell.output_dir.mkdir()
            shell.submission_limit = 6
            (shell.output_dir / "result").write_bytes(b"123")
            (shell.submission / "run.py").write_bytes(b"abc")
            self.assertEqual(shell.check_output(), 6)
            (shell.submission / "run.py").write_bytes(b"abcd")
            with self.assertRaises(LearnerLimitExceeded) as error:
                shell.check_output()
            self.assertEqual(error.exception.reason, "submission_output_bytes")

    def test_model_and_effort_mismatch_before_turn(self):
        for model, effort in (("different", "high"), ("gpt-6.2-sol", "medium")):
            with self.subTest(model=model, effort=effort):
                server = ScriptedAppServer([], io.StringIO(), None, {"tool_interface": {}})
                server.test_model, server.test_effort = model, effort
                with self.assertRaises(RunError):
                    server.start("fixture", attempt=AttemptDeadline(1), fixture=True, effort="high")


if __name__ == "__main__":
    unittest.main()
