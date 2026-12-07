"""Negative controls for Harbor receipts, score recovery and launch environments."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from portable import live
from portable.acceptance import INGEST_SELECTOR, TRIAL_AGENTS, trial_result
from portable.images import ROOT, docker_ready, learner_docker_host
from portable.integrity import Blocked, Invalid, identity, inventory, read, sha, write
from portable.workflow import classify, init, locked, move, seal_task
from test_workflow import completed_judge, official_score


def official_fixture(path, task, agent, submission=None, reward=1):
    stamp = official_score(reward)
    return {
        "schema_version": 1, "id": str(uuid4()), "task_name": "fixture", "task_checksum": "1" * 64,
        "trial_name": path.parent.name, "trial_uri": path.parent.as_uri(), "task_id": {"path": str(task)},
        "config": {"trial_name": path.parent.name, "task": {"path": str(task)}, "environment": {"type": "docker"},
                   "agent": {"name": agent, "import_path": None,
                             "kwargs": {"submission_dir": str(submission)} if submission else {}}},
        "agent_info": {"name": TRIAL_AGENTS[agent], "version": "1.0.0", "model_info": None},
        "verifier_result": {"rewards": {"reward": reward}}, "reward_valid": True, "exception_info": None,
        "step_results": None, "started_at": stamp["started_at"], "finished_at": stamp["finished_at"],
    }


class HarborTests(unittest.TestCase):
    def test_official_oracle_nop_and_ingest(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            task, job = root / "task", root / "job"
            result = job / "trial-id/result.json"
            for agent, reward in (("oracle", 1), ("nop", 0), (INGEST_SELECTOR, 1)):
                with self.subTest(agent=agent):
                    submission = root / "input" if agent == INGEST_SELECTOR else None
                    raw = official_fixture(result, task, agent, submission, reward)
                    write(result, raw)
                    from test_repair_748 import job_config
                    job_opts = job_config()
                    job_opts.update(job_name=job.name, tasks=[{"path": str(task)}])
                    job_opts["agents"][0].update(raw["config"]["agent"])
                    write(job / "config.json", job_opts)
                    write(job / "result.json", {"schema_version": 1,"n_total_trials": 1,
                          "started_at":"2026-12-07T00:00:00","finished_at":"2026-12-07T00:01:00",
                          "stats":{"n_completed_trials":1,"n_errored_trials":0,"n_cancelled_trials":0,"n_retries":0}})
                    report = trial_result(job, reward, agent=agent, task=task, submission=submission,
                                          task_source={"name": "fixture", "checksum": "1" * 64})
                    self.assertEqual(report["agent_info"]["name"], TRIAL_AGENTS[agent])
                    self.assertEqual(report["trial_result_sha256"], sha(result))
                    self.assertEqual(report["trial_result"], "trial-id/result.json")

    def test_invalid_official_results_rejected_before_routing(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            task, job, submission = root / "task", root / "job", root / "input"
            result = job / "trial-id/result.json"
            valid = official_fixture(result, task, INGEST_SELECTOR, submission)
            missing = valid.copy()
            del missing["reward_valid"]
            invalid = [
                missing,
                {**valid, "reward_valid": False},
                {**valid, "reward_valid": 1},
                {**valid, "finished_at": None},
                {**valid, "finished_at": "not-a-date"},
                {**valid, "finished_at": "2025-12-07T06:00:01Z"},
                {**valid, "exception_info": {"exception_type": "TrialError"}},
                {**valid, "step_results": [{"step_name": "phase", "exception_info": {"exception_type": "StepError"}}]},
                {**valid, "agent_info": {"name": "nop", "version": "1.0.0"}},
                {**valid, "trial_uri": (root / "other-trial").as_uri()},
                {**valid, "task_checksum": "2" * 64},
                {**valid, "config": {**valid["config"], "agent": {"name": "nop"}}},
            ]
            invalid.extend({**valid, "verifier_result": {"rewards": {"reward": reward}}}
                           for reward in (float("nan"), float("inf"), True, -1, 1.01, "1"))
            result.parent.mkdir(parents=True)
            for fixture in invalid:
                with self.subTest(fixture=fixture):
                    result.write_text(json.dumps(fixture))
                    with self.assertRaises(Invalid):
                        trial_result(job, agent=INGEST_SELECTOR, task=task, submission=submission,
                                     task_source={"name": "fixture", "checksum": "1" * 64})
            for change in ({"reward_valid": False}, {"finished_at": None}, {"agent_info": {"name": "nop"}},
                           {"step_results": [{"step_name": "phase", "exception_info": {}}]}):
                with self.assertRaises(Invalid):
                    classify(completed_judge(), {**official_score(), **change})

    def test_docker_cli_context_and_socket_identity(self):
        info = {"ID": "shared-fixture", "OSType": "linux", "Architecture": "aarch64", "CgroupVersion": "2"}
        with patch("portable.images.platform.system", return_value="Darwin"), \
                patch("portable.images.platform.machine", return_value="arm64"), \
                patch("portable.images.shutil.which", return_value="docker"), \
                patch.dict(os.environ, {"DOCKER_CONTEXT": "selected-context"}):
            with patch("portable.images.subprocess.check_output", side_effect=[json.dumps(info)] * 2) as probe:
                self.assertEqual(docker_ready(), "shared-fixture")
                pinned_env = probe.call_args.kwargs["env"]
                self.assertEqual(pinned_env["DOCKER_HOST"], learner_docker_host())
                self.assertNotIn("DOCKER_CONTEXT", pinned_env)
            with patch("portable.images.subprocess.check_output",
                       side_effect=[json.dumps({**info, "ID": "other"}), json.dumps(info)]):
                with self.assertRaisesRegex(Blocked, "differs"):
                    docker_ready()


def score_fixture(root):
    config, run = root / "domain.json", root / "run"
    write(config, {"name": "synthetic", "domain": "test", "question": "score recovery"})
    init(run, config)
    shutil.copytree(ROOT / "examples/spatial-domain/task", run / "draft/task",
                    ignore=shutil.ignore_patterns("__pycache__"))
    seal = seal_task(run, example={"name": "score-fixture"})
    task = run / "frozen/task"
    environment = task / "environment"
    write(run / "build/receipt.json", {"status": "passed", "task_identity": seal["task_identity"],
          "docker_engine_id": "fixture-engine", "image_id": "fixture-image",
          "profile": seal["profile"], "source": seal["source"],
          "context_sha256": identity(inventory(environment)), "dockerfile_sha256": sha(environment / "Dockerfile"),
          "base": read(ROOT / "locks/upstream.json")["base_image"],
          "base_config_sha256": sha(ROOT / "locks/base-rootfs.json")})
    write(run / "build/cleanup.json", {"residual_ids": []})
    write(run / "public/export.json", {"task_identity": seal["task_identity"]})
    output = run / "judge/submission/output/answer.txt"
    output.parent.mkdir(parents=True)
    output.write_bytes(b"mock frozen output")
    manifest = run / "judge/receipt/output-manifest.json"
    write(manifest, [{"path": output.name, "type": "file", "size": output.stat().st_size, "sha256": sha(output)}])
    write(run / "judge/receipt/receipt.json", {
        **completed_judge(), "task_identity": seal["task_identity"], "image_id": "fixture-image",
        "profile": seal["profile"], "source": seal["source"],
        "output_manifest_sha256": sha(manifest),
    })
    proof = {name: inventory(run / location) for name, location in (
        ("build", "build"), ("public", "public"), ("judge_output", "judge/submission/output"),
        ("judge_receipt", "judge/receipt"),
    )}
    return run, seal, proof


class ScoreRecoveryTests(unittest.TestCase):
    def test_retry_preserves_frozen_judge_and_failed_attempt(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            run, seal, proof = score_fixture(root)
            with locked(run) as (_, state):
                move(run, state, "judge_completed", task_identity=seal["task_identity"],
                     seal_sha256=sha(run / "frozen/seal.json"), proof=proof)
                judge_before = inventory(run / "judge")
                invocations = []

                def grade(_run, _runtime, destination, output, *, kind, engine_id):
                    self.assertEqual(inventory(output), proof["judge_output"])
                    invocations.append(destination)
                    if len(invocations) == 1:
                        write(destination / "failure.json", {"step": "mock Harbor failure"})
                        raise RuntimeError("transient verifier failure")
                    result = {**official_score(), "output_identity": identity(proof["judge_output"]),
                              "task_identity": seal["task_identity"], "docker_engine_id": engine_id}
                    write(destination / "receipt.json", result)
                    return result

                with patch("portable.live.ingest", side_effect=grade), \
                        patch("portable.judge.local_judge.run") as controller:
                    with self.assertRaisesRegex(RuntimeError, "transient"):
                        live.score(run, state, root / "runtime")
                    old = run / "score-attempts/0001"
                    old_inventory = inventory(old)
                    self.assertEqual(state["state"], "score_invalid")
                    self.assertEqual(read(old / "attempt.json")["status"], "failed")
                    for relpath in ("frozen/task/instruction.md", "judge/submission/output/answer.txt",
                                    "public/export.json", "build/receipt.json", "judge/receipt/receipt.json"):
                        original = (run / relpath).read_bytes()
                        (run / relpath).write_bytes(b"tampered")
                        with self.subTest(relpath=relpath), self.assertRaises(Invalid):
                            live.score(run, state, root / "runtime")
                        (run / relpath).write_bytes(original)
                    self.assertEqual(len(invocations), 1)
                    result = live.score(run, state, root / "runtime")
                    self.assertEqual(result["classification"], "easy")
                    self.assertEqual(result["score_attempt"], 2)
                    self.assertEqual(inventory(old), old_inventory)
                    self.assertEqual(inventory(run / "judge"), judge_before)
                    self.assertEqual(read(run / "score-attempts/0002/attempt.json")["status"], "passed")
                    with self.assertRaises(Invalid):
                        live.score(run, state, root / "runtime")
                    controller.assert_not_called()

    def test_resource_limited_judge_cannot_enter_scoring(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            run, seal, proof = score_fixture(root)
            receipt = run / "judge/receipt/receipt.json"
            write(receipt, {**read(receipt), "run_status": "learner_resource_limit"})
            proof["judge_receipt"] = inventory(receipt.parent)
            with locked(run) as (_, state), patch("portable.live.ingest") as ingest:
                move(run, state, "judge_completed", task_identity=seal["task_identity"],
                     seal_sha256=sha(run / "frozen/seal.json"), proof=proof)
                with self.assertRaises(Invalid):
                    live.score(run, state, root / "runtime")
                ingest.assert_not_called()


class LauncherTests(unittest.TestCase):
    def test_shell_selects_the_running_venv_and_ignores_outer_import_paths(self):
        with tempfile.TemporaryDirectory() as stage:
            root=Path(stage).resolve()
            runtime=root/"with spaces"
            base=runtime/"python/bin/python3.12"
            base.parent.mkdir(parents=True)
            base.symlink_to(sys.executable)
            venv=runtime/"venv"
            subprocess.run([sys.executable,"-I","-B","-m","venv","--without-pip",str(venv)],check=True,timeout=20)
            shell=('. ./scripts/launcher.sh; select_runtime --runtime-root "$1"; select_python workflow; '
                   'exec "$controller_python" -I -B -c "$2" "$project_root"')
            probe=('import sys; sys.path.insert(0,sys.argv[1]); import portable.acceptance; '
                   'print(sys.executable); print(sys.prefix); assert "foreign module" not in sys.path')
            launch=["/bin/sh","-c",shell,"./scripts/workflow",str(runtime),probe]
            env={"PATH":os.environ["PATH"],"PYTHONPATH":str(root/"foreign module")}
            for override in ({},{"PORTABLE_BOOTSTRAP_PYTHON":str(venv/"bin/python")}):
                result=subprocess.run(launch,cwd=ROOT,env={**env,**override},capture_output=True,text=True,timeout=15)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout.splitlines(),[str(venv/"bin/python"),str(venv)])
            (venv/"bin/python").unlink()
            result=subprocess.run(launch,cwd=ROOT,env=env,capture_output=True,text=True,timeout=15)
            self.assertEqual(result.returncode,2)
            self.assertIn("virtual environment is missing or invalid",result.stderr)

    def test_runtime_resolution_and_old_or_missing_system_python(self):
        with tempfile.TemporaryDirectory() as stage:
            root = Path(stage).resolve()
            project = root / "project checkout"
            project.mkdir()
            shutil.copytree(ROOT / "scripts", project / "scripts")
            (project / "portable").symlink_to(ROOT / "portable", target_is_directory=True)
            bin_dir = root / "test path"
            bin_dir.mkdir()
            (bin_dir / "dirname").symlink_to(shutil.which("dirname"))
            system_python = bin_dir / "python3"
            system_python.write_text("#!/bin/sh\n[ \"$2\" = -c ] && exit 1\necho 'ModuleNotFoundError: tomllib' >&2\nexit 9\n")
            system_python.chmod(0o755)
            env = {"PATH": str(bin_dir), "HOME": str(root)}
            custom = root / "custom runtime"
            for runtime in (custom, project / ".runtime"):
                helper = runtime / "python/bin/python3.12"
                helper.parent.mkdir(parents=True)
                helper.symlink_to(sys.executable)

            def invoke(name, *args, **overrides):
                return subprocess.run([str(project / "scripts" / name), *args], cwd=root,
                                      env={**env, **overrides}, capture_output=True, text=True, timeout=15)

            for entry in ("bootstrap", "check", "reproduce", "workflow", "package-release"):
                for args, overrides in (((), {}), (("--runtime-root", custom.name), {}),
                                       ((f"--runtime-root={custom}",), {}),
                                       ((), {"PORTABLE_RUNTIME_ROOT": str(custom)})):
                    with self.subTest(entry=entry, args=args, overrides=overrides):
                        result = invoke(entry, *args, "--help", **overrides)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("usage:", result.stdout)
                self.assertEqual(invoke(entry, "--help", PORTABLE_BOOTSTRAP_PYTHON=str(sys.executable)).returncode, 0)
            for missing_system in (False, True):
                if missing_system:
                    system_python.unlink()
                for entry in ("check", "reproduce", "workflow", "package-release"):
                    result = invoke(entry, "--runtime-root", "missing runtime", "--help")
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("Python 3.12 or newer", result.stderr)
                    self.assertNotIn("tomllib", result.stderr)
            self.assertEqual(invoke("bootstrap", "--runtime-root", "missing runtime", "--help").returncode, 0)


if __name__ == "__main__":
    unittest.main()
