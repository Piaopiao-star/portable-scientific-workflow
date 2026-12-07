"""Offline production consumer controls. Their artifacts cannot authorize live use."""
from copy import deepcopy
import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from portable import acceptance, cli, workflow
from portable.evidence_origin import OFFLINE, offline_io
from portable.harbor_observer import engineering_evidence
from portable.integrity import Blocked, Invalid, identity, read, sha, write
from portable.judge.public_boundary import PolicyMismatch, nft_policy, parse_route_samples
from portable.judge.public_fixture import verify_public_fixture
from portable.profiles import OFFICIAL, PROFILES
from test_repair_748 import fixture_run, observed_clock
from test_repair_e48 import fixture_nft_rows, fixture_result, route_fixture, synthetic_engine_observation


class NativeBuildAndClockEvidence(unittest.TestCase):
    def test_complete_native_build_and_clock_chain_uses_actual_role_context(self):
        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root = Path(scratch).resolve()
            run, seal = fixture_run(root)
            task = run/"frozen/task"
            attempt = acceptance.attempt_subject(seal,"stage","nop","baselines/nop",engine_id="offline",task=task)
            trial = "Trial__Abc"
            synthetic_engine_observation(root,"nop",task,attempt,trial,include_sidecar=True)
            captured = root/"nop-runtime"
            manifest = captured/"observer.json"
            initial = read(manifest)
            learner = captured/"inspect"/("1"*64+".json")
            verifier_probe = captured/"inspect"/("2"*64+".probe.json")
            learner_probe = captured/"inspect"/("1"*64+".probe.json")
            build = captured/"compose-capture/trial__abc__env/build"
            self.assertEqual(attempt["native_contract"]["definitions"]["learner"]["directory"],"environment")
            self.assertEqual(attempt["native_contract"]["definitions"]["verifier"]["directory"],"tests")

            def status():
                values = {name:sha(captured/name) for name in initial["artifacts"] if (captured/name).is_file()}
                write(manifest,{**initial,"artifacts":values})
                return engineering_evidence(captured,trial=trial,profile=PROFILES[OFFICIAL],subject=attempt,
                                            expected_sha=sha(manifest))

            self.assertEqual(status()["status"],"passed")

            def mutate_file(path, action):
                raw = path.read_bytes()
                try:
                    if action is None:
                        path.unlink()
                    else:
                        write(path,action(read(path)))
                    self.assertNotEqual(status()["status"],"passed")
                finally:
                    path.write_bytes(raw)

            mutate_file(learner, lambda row:{**row,"image":{**row["image"],"ref":"hb__"+row["project"]}})
            mutate_file(learner, lambda row:{**row,"image":{**row["image"],"layers":["sha256:"+"2"*64]}})
            mutate_file(build/"input-01.json",None)
            mutate_file(build/"input-01.json",lambda row: {**row,"services": {}})
            original_render = (build/"resolved.json").read_bytes()
            before = (build/"before.json").read_bytes()
            complete = (build/"completed.json").read_bytes()
            changed = read(build/"resolved.json")
            changed["services"]["main"]["build"]["context"] = str(task/"tests")
            write(build/"resolved.json",changed)
            write(build/"before.json",{**read(build/"before.json"),"resolved_sha256":sha(build/"resolved.json")})
            write(build/"completed.json",{**read(build/"completed.json"),"before_sha256":sha(build/"before.json")})
            self.assertNotEqual(status()["status"],"passed")
            (build/"resolved.json").write_bytes(original_render)
            (build/"before.json").write_bytes(before)
            (build/"completed.json").write_bytes(complete)
            mutate_file(build/"image-config.json",None)

            def offclock(probe):
                p = probe["pair"]
                p["container_after_monotonic"] = p["terminal_clock"]["monotonic"] = 19
                p["container_after_utc"] = p["terminal_clock"]["utc"] = 4.75
                return probe

            mutate_file(verifier_probe,offclock)
            mutate_file(verifier_probe,lambda row:{**row,"pair":{key:val for key,val in row["pair"].items() if key!="origin_clock"}})
            mutate_file(learner_probe,lambda row:{**row,"learner_window":{
                **row["learner_window"],"terminal_clock":observed_clock(51)}})
            mutate_file(learner_probe,lambda row:{**row,"learner_window":{
                **row["learner_window"],"dispatch_clock":observed_clock(2.25,"docker-linux-local-monotonic-v1")}})
            self.assertEqual(status()["status"],"passed")


class OriginalRouteProtection(unittest.TestCase):
    def test_archived_fixture_recomputes_mandatory_protection_and_origin(self):
        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root = Path(scratch).resolve()
            run,seal = fixture_run(root)
            build = {"task_identity":seal["task_identity"],"image_id":"sha256:"+"d"*64,
                     "docker_engine_id":"offline","execution_origin":OFFLINE}
            boundary, cleanup = fixture_result(seal,run,build)
            directory = root/"receipt"
            def check(data):
                write(directory/"boundary.json",data)
                from portable.judge.public_boundary import policy_implementation_digest
                write(directory/"RESULT.json",{"execution_origin":OFFLINE,"producer":"portable_public_no_model_fixture_v1",
                     "subject":__import__("portable.readiness",fromlist=["subject"]).subject(seal,run.name),
                     "status":"passed","image_id":build["image_id"],"docker_engine_id":build["docker_engine_id"],
                     "boundary_sha256":sha(directory/"boundary.json"),"policy_source":policy_implementation_digest(),
                     "full_attempt_seconds":28800,"cleanup":cleanup})
                return verify_public_fixture(directory,seal,run.name,sha(directory/"RESULT.json"),build)

            self.assertEqual(check(boundary).status,"fixture_only")
            changed = deepcopy(boundary)
            narrow = ["192.168.0.0/16"]
            proof = changed["public_transport"]
            proof.update(excluded_routes=narrow,excluded_routes_sha256=identity(narrow),kernel_rules=fixture_nft_rows(narrow),
                         policy_sha256=identity(nft_policy(narrow)))
            proof["kernel_rules_sha256"]=identity(proof["kernel_rules"])
            with self.assertRaises(PolicyMismatch):
                check(changed)
            for field in ("route_initial","route_final","bridge_initial","bridge_final","execution_origin"):
                changed = deepcopy(boundary)
                del changed["public_transport"][field]
                with self.assertRaises(Blocked):
                    check(changed)
            bridge = deepcopy(boundary)
            bridge["public_transport"]["bridge_final"]["IPAM"] = {"Config":[{"Subnet":"172.21.0.0/16","Gateway":"172.21.0.1"}]}
            with self.assertRaises(Blocked):
                check(bridge)

    def test_route_samples_detect_change_and_do_not_protect_point_to_point_masks(self):
        origin, _ = route_fixture()
        changed = deepcopy(origin)
        changed[1]["ifconfig"] += " inet 104.18.10.21 netmask 0xffffffff\n"
        with self.assertRaises(Blocked):
            parse_route_samples(changed)
        p2p = deepcopy(origin)
        for row in p2p:
            row["ifconfig"] += "utun5: flags=1<UP,RUNNING,POINTOPOINT>\n inet 104.33.4.1 --> 104.33.4.2 netmask 0xffffff00\n"
            row["ifindices"]["utun5"] = 11
        routes = parse_route_samples(p2p)
        self.assertIn("104.33.4.1/32",{str(net) for net in routes.protected})
        self.assertNotIn("104.33.4.0/24",{str(net) for net in routes.protected})


class PreparedEngineeringIntake(unittest.TestCase):
    def input(self, root):
        source,seal = fixture_run(root,name="independent-prepare",example_name="spatial-domain")
        controls = {"scientific-controls/metrics.json":"science_controls_sha256",
                    "scientific-equivalence/RESULT.json":"scientific_equivalence_sha256",
                    "prepare.log":"prepare_log_sha256","scientific-controls.log":"controls_log_sha256"}
        for name in controls:
            target=source/name
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_text("{}\n")
        write(source/"prepare.json",{"task_identity":seal["task_identity"],"profile":seal["profile"],
              "execution_origin":OFFLINE,"source":seal["source"],"data":seal["data"],"status":"passed",
              "run_kind":"example_preparation","original_sources":29,"public_identity":seal["hashes"]["public"],
              "backend":seal["backend"],"seal_file_sha256":sha(source/"frozen/seal.json"),
              "private_manifest_sha256":sha(source/"private/manifest.json"),
              **{field:sha(source/name) for name,field in controls.items()}})
        return source,seal

    def test_import_rejects_mixed_and_changed_inputs_without_committing_state(self):
        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root = Path(scratch).resolve()
            source,seal = self.input(root)
            target = root/"engineering"
            check = ["engineering-import-prepared","--run",str(target),"--prepared-run",str(source),
                     "--prepare-receipt-sha256",sha(source/"prepare.json"),"--prepared-seal-sha256",sha(source/"frozen/seal.json")]
            for path, create in ((source/"state.json",lambda p:write(p,{"state":"accepted"})),
                                 (source/"wrong",lambda p:p.symlink_to(source/"private")),
                                 (source/"roles",lambda p:p.mkdir()),
                                 (source/"phase-status/network.json",lambda p:write(p,{"status":"passed"}))):
                create(path)
                try:
                    with self.assertRaises(Invalid):
                        cli.run_cli("workflow",check)
                finally:
                    path.rmdir() if not path.is_symlink() and path.is_dir() else path.unlink()
                    if path.parent == source/"phase-status":
                        path.parent.rmdir()
            duplicate = source/"private"/"copy"
            duplicate.hardlink_to(source/"private/manifest.json")
            with self.assertRaises(Invalid):
                cli.run_cli("workflow",check)
            duplicate.unlink()
            with self.assertRaises(Invalid):
                cli.run_cli("workflow",[ *check[:2],str(source/"nested"),*check[3:]])
            old_path = source/"private/manifest.json"
            original = old_path.read_bytes()
            def mutate(_src,_dst):
                old_path.write_text("{}\n ")
                raise Invalid("fixture source changed during copy")
            with patch("portable.workflow.shutil.copytree",side_effect=mutate):
                with self.assertRaises(Invalid):
                    cli.run_cli("workflow",check)
            self.assertFalse(target.exists())
            old_path.write_bytes(original)
            result = cli.run_cli("workflow",check)
            self.assertEqual(result["subject"]["task_identity"],seal["task_identity"])
            self.assertEqual(sha(target/"frozen/seal.json"),sha(source/"frozen/seal.json"))
            self.assertEqual(read(target/"state.json")["proof"],{})
            self.assertFalse(result["role_backed"])
            with self.assertRaises(Invalid):
                cli.run_cli("workflow",check)
            state = read(target/"state.json")
            write(target/"state.json",{**state,"engineering_only":False})
            with self.assertRaises(Invalid):
                cli.run_cli("workflow",["status","--run",str(target)])
