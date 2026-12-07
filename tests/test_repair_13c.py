"""C1–C5 directed controls. The Engine and recorded model turns here are offline substitutes."""
import contextlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from portable import acceptance, cli, delivery, preflight, risk_review, stage_ledger, workflow
from portable.evidence_origin import OFFLINE, offline_io
from portable.integrity import Blocked, Invalid, identity, read, sha, write
from portable.profiles import OFFICIAL, PROFILES
from owned_process_fixture import OwnedProcessFixture
from test_repair_748 import fixture_run
from test_repair_e48 import synthetic_engine_observation


class ComposeConsistency(unittest.TestCase):
    def test_original_raw_overlay_contradictions_and_ordered_override(self):
        from portable.harbor_observer import engineering_evidence

        with tempfile.TemporaryDirectory() as stage, offline_io():
            root=Path(stage).resolve()
            run,seal=fixture_run(root)
            task=run/"frozen/task"
            attempt=acceptance.attempt_subject(seal,run.name,"nop","baselines/nop",engine_id="synthetic",task=task)
            synthetic_engine_observation(root,"nop",task,attempt,"Trial__Abc",include_sidecar=True)
            evidence=root/"nop-runtime"
            work=evidence/"compose-capture/trial__abc__env/up"
            observer=evidence/"observer.json"
            originals={path:path.read_bytes() for path in evidence.rglob("*") if path.is_file()}
            def validate():
                for before in evidence.glob("compose-capture/*/*/before.json"):
                    data=read(before)
                    for entry in data["files"]:
                        entry["sha256"]=sha(before.parent/entry["artifact"])
                    data["resolved_sha256"]=sha(before.parent/"resolved.json")
                    write(before,data)
                    complete=before.parent/"completed.json"
                    finished=read(complete)
                    finished["before_sha256"]=sha(before)
                    write(complete,finished)
                raw=read(observer)
                raw["artifacts"]={row.relative_to(evidence).as_posix():sha(row) for row in originals if row!=observer}
                raw["artifacts"].update({row.relative_to(evidence).as_posix():sha(row) for row in work.glob("input-*.json")})
                write(observer,raw)
                return engineering_evidence(evidence,trial="Trial__Abc",profile=PROFILES[OFFICIAL],subject=attempt,
                                            expected_sha=sha(observer))
            overlay=work/"input-01.json"
            self.assertEqual(validate()["status"],"passed")
            initial=read(overlay)
            write(overlay,{"services":{"main":{**initial["services"]["main"],"image":"wrong:latest"}}})
            self.assertIn("disagree",validate()["reason"])
            write(overlay,{"services":{"main":{**initial["services"]["main"],"privileged":True,"volumes":["/private:/task"]}}})
            self.assertIn("privilege",validate()["reason"])
            for path,data in originals.items():
                path.write_bytes(data)
            data=read(work/"before.json")
            override=work/"input-02.json"
            final_input=Path(data["files"][-1]["file"]).with_name("override-docker-compose-resources.json")
            data["files"].append({"file":str(final_input),"kind":"generated","artifact":override.name,"sha256":"0"*64})
            data["argv"][-3:-3]=["-f",str(final_input)]
            revised=read(overlay)
            revised["services"]["main"]["cpus"]=3
            write(overlay,revised)
            write(override,{"services":{"main":{"cpus":4}}})
            write(work/"before.json",data)
            inspect=evidence/("inspect/"+"1"*64+".json")
            raw=read(inspect)
            raw["compose_files"].append(str(final_input))
            write(inspect,raw)
            self.assertEqual(validate()["status"],"passed")
            revised=read(work/"before.json")
            earlier,later=revised["files"][-2:]
            earlier["file"],later["file"]=later["file"],earlier["file"]
            pos=revised["argv"].index(str(final_input))
            revised["argv"][pos-2],revised["argv"][pos]=revised["argv"][pos],revised["argv"][pos-2]
            write(work/"before.json",revised)
            # Change actual inputs along with their paths to represent reversing CLI order.
            overlay_bytes,override_bytes=overlay.read_bytes(),override.read_bytes()
            overlay.write_bytes(override_bytes)
            override.write_bytes(overlay_bytes)
            self.assertIn("disagree",validate()["reason"])
            revised["interpolation"]={}
            write(work/"before.json",revised)
            self.assertIn("interpolation",validate()["reason"])


class Lifecycle(unittest.TestCase):
    def test_early_trial_failure_keeps_nop_not_run_and_raw_exit(self):
        with tempfile.TemporaryDirectory() as stage, offline_io():
            root=Path(stage).resolve()
            run,seal=fixture_run(root)
            dest=root/"baseline"
            def first(*_args,**_kwargs):
                raise Invalid("early launcher refusal")
            with (patch.object(acceptance,"require_engine"),
                  patch.object(acceptance,"harbor_cli",return_value=Path("/fixture/harbor")),
                  patch.object(acceptance,"task_receipt",return_value={"name":"fixture"}),
                  patch.object(acceptance,"command",side_effect=lambda _,__,path,**opts:path.write_text("[]")),
                  patch.object(acceptance,"verifier_serial",return_value=contextlib.nullcontext()),
                  patch.object(acceptance,"run_trial",side_effect=first) as launcher):
                with self.assertRaisesRegex(Invalid,"early launcher"):
                    acceptance.baselines(run,root,dest,engine_id="offline")
            result=read(dest/"receipt.json")
            self.assertEqual(result["remaining_phases"],{"oracle":"started","nop":"not_run","frozen_output_ingest":"not_run"})
            self.assertEqual(result["trials"],{})
            self.assertEqual(launcher.call_count,1)

    def test_public_launcher_drains_owned_local_group_and_refuses_unclean_followup(self):
        with tempfile.TemporaryDirectory() as stage:
            root=Path(stage).resolve()
            clean=OwnedProcessFixture(root,"print('complete')",8)
            normal={"cwd":root,"env":{},"timeout":8,"output":root/"ok.log","receipt":root/"ok-owned.json"}
            with self.assertRaisesRegex(Blocked,"preapproved"):
                stage_ledger.run_owned(clean.argv,**normal)
            with self.assertRaisesRegex(Blocked,"cannot authorize a live launch"):
                stage_ledger.run_owned(clean.argv,**normal,recovery=clean)
            self.assertFalse(normal["output"].exists())
            with offline_io():
                with self.assertRaisesRegex(Blocked,"preapproved"):
                    stage_ledger.run_owned(clean.argv,**normal)
                stage_ledger.run_owned(clean.argv,**normal,recovery=clean)
                with self.assertRaisesRegex(Blocked,"unused"):
                    stage_ledger.run_owned(clean.argv,**normal,recovery=clean)
                script=("import subprocess,sys; "
                        "subprocess.Popen([sys.executable,'-I','-B','-c','import time; time.sleep(15)'])")
                orphan=OwnedProcessFixture(root,script,8)
                with self.assertRaisesRegex(Invalid,"left an owned process group"):
                    stage_ledger.run_owned(orphan.argv,cwd=root,env={},timeout=8,
                                           output=root/"child.log",receipt=root/"child-owned.json",recovery=orphan)
            done=read(normal["receipt"])
            self.assertEqual(done["exit"],0)
            self.assertEqual(done["owner"],clean.owner)
            self.assertTrue(done["cleanup"]["confirmed"])
            self.assertEqual(done["execution_origin"],OFFLINE)
            self.assertIsNone(done["recovery_scope_sha256"])
            raw=read(root/"child-owned.json")
            self.assertEqual(raw["exit"],0)
            self.assertTrue(raw["cleanup"]["confirmed"])
            self.assertTrue(raw["cleanup"]["initial_members"])
            self.assertEqual(raw["cleanup"]["remaining"],[])
            registry=root/"cleanup-index"
            write(registry/"blocked.json",{"confirmed":False})
            with self.assertRaises(Blocked):
                stage_ledger.require_clean((registry,))
            started={"domain":stage_ledger.DOMAIN,"utc":10,"monotonic":10}
            with self.assertRaises(Invalid):
                stage_ledger.elapsed(started,{**started,"utc":10.5,"monotonic":17})


class RiskAndHistory(unittest.TestCase):
    def test_public_cli_freezes_unreviewed_lead_only_as_technical_draft(self):
        from portable.images import ROOT
        with tempfile.TemporaryDirectory() as stage, offline_io():
            root=Path(stage).resolve()
            run=root/"research"
            config=ROOT/"examples/domain.example.json"
            cli.run_cli("workflow",["init","--run",str(run),"--config",str(config)])
            args=["--run",str(run)]
            req=Path(cli.run_cli("workflow",["role-export",*args,"--role","Lead"])["request"])
            artifacts=root/"lead"
            artifacts.mkdir()
            (artifacts/"plan.md").write_text("Open recovery not yet assessed.\n")
            (artifacts/"research.md").write_text("Synthetic test evidence.\n")
            write(artifacts/"sources.json",[{"url":"https://fixture.invalid/raw","retrieved_at":"2026-12-07",
                                            "sha256":"3"*64,"bytes":4}])
            claim=cli.run_cli("workflow",["role-attest","--request",str(req),"--artifacts",str(artifacts)])
            turn=str(uuid4())
            rows=[{"type":"session_meta","payload":{"id":str(uuid4()),"model_provider":"openai"}},
                  {"type":"turn_context","payload":{"turn_id":turn,"model":"gpt-6-astra","effort":"ultra"}},
                  {"type":"event_msg","payload":{"type":"task_complete","turn_id":turn,
                    "last_agent_message":json.dumps(claim)}}]
            rollout=root/"turn.jsonl"
            rollout.write_text("".join(json.dumps(row)+"\n" for row in rows))
            cli.run_cli("workflow",["role-import",*args,"--role","Lead","--request",str(req),
                  "--artifacts",str(artifacts),"--rollout",str(rollout),"--turn-id",turn])
            state=cli.run_cli("workflow",["freeze-plan",*args])
            self.assertEqual((state["state"],state["scientific_plan"]["status"]),("plan_technical_draft","pending"))
            self.assertEqual(state["execution_origin"],OFFLINE)
            base={"evidence":["plan.md"],"available_fields":["value"],"public_identity":"2"*64,"scoring_identity":"3"*64,
                  "objective":"blind_prediction","finding":"intended_public_target"}
            self.assertEqual(risk_review.decision_status(base,"approve"),"pending")
            self.assertEqual(risk_review.decision_status({**base,"objective":"public_reanalysis"},"approve"),"admitted")
            self.assertEqual(risk_review.decision_status({**base,"objective":"public_reanalysis"},"approve",known=True),"blocked")

    def test_historical_modes_stay_distinct_and_unknown_does_not_become_complete(self):
        with tempfile.TemporaryDirectory() as stage:
            root=Path(stage).resolve()
            run,seal=fixture_run(root)
            original=run/"prepare.log"
            original.write_text("raw staging evidence\n")
            original.chmod(0o640)
            other=run/"prepare.json"; write(other,{"status":"fixture"})
            mode=root/"independently-fixed.json"
            write(mode,{"schema":1,"subject":{"run_id":run.name,"task_identity":seal["task_identity"]},
                        "source_archive_sha256":"3"*64,"members":{"prepare.log":{
                            "type":"file","sha256":sha(original),"mode":0o644}}})
            export=root/"archive"
            out=cli.run_cli("workflow",["archive","--run",str(run),"--delivery-root",str(export),
                                       "--historical-modes",str(mode),"--historical-modes-sha256",sha(mode)])
            record=read(export/"archive-manifest.json")
            raw=record["members"][f"evidence/{run.name}/raw/prepare.log"]
            self.assertEqual((raw["original_mode"],raw["workcopy_mode"],raw["archive_mode"]),(0o644,0o640,0o640))
            self.assertIsNone(record["members"][f"evidence/{run.name}/raw/prepare.json"]["original_mode"])
            proof=delivery.verify_archive(export,out["manifest_sha256"])
            self.assertFalse(proof["original_modes_complete"])
            self.assertNotEqual(proof["readiness"]["axes"]["archive_integrity"]["status"],"passed")


class PreflightContract(unittest.TestCase):
    def test_supplied_target_or_kind_cannot_access_canary_capability(self):
        with tempfile.TemporaryDirectory() as stage:
            root=Path(stage).resolve()
            run,seal=fixture_run(root)
            self.assertFalse(preflight.canary_allowed(run,{**seal,"example":{"kind":"portable-engineering-canary-v1"}}))
            task,_=workflow.check_seal(run)
            with self.assertRaisesRegex(Blocked,"target-preflight"):
                preflight.require_target(run,root,task,seal,run.name)
            # Documented public command accepts only an owned empty root and the fixed profile.
            with self.assertRaises(SystemExit):
                cli.run_cli("workflow",["preflight-bootstrap","--run",str(root/"canary"),
                    "--task",str(task)])
            with offline_io():
                with self.assertRaisesRegex(Blocked,"real controller"):
                    preflight.bootstrap(root/"canary",root,PROFILES[OFFICIAL])


class NarrowApplicability(unittest.TestCase):
    def test_loader_search_and_added_image_controls(self):
        from portable.native_loader import check_search,trace_receipt

        class Images:
            cache="fixed-platform-cache"
            def cached(self,path):
                return path=="/usr/lib/libSystem.B.dylib"

        with tempfile.TemporaryDirectory() as stage:
            root=Path(stage).resolve()
            allowed=root/"runtime"
            allowed.mkdir()
            binary=allowed/"approved"
            binary.write_bytes(b"offline program provenance")
            prefix=f"dyld[1]: <01234567-89ab-cdef-0123-456789abcdef> {binary}"
            result=trace_receipt(prefix+"\ndyld[1]: /usr/lib/libSystem.B.dylib",(allowed,),Images(),
                                 expected_programs=[binary])
            self.assertEqual(result["pid_images"]["1"][str(binary)]["sha256"],sha(binary))
            unwanted=root/"late.dylib"
            unwanted.write_bytes(b"unexpected location")
            with self.assertRaisesRegex(Invalid,"outside"):
                trace_receipt(prefix+f"\ndyld[1]: {unwanted}",(allowed,),Images(),expected_programs=[binary])
            with self.assertRaises(Blocked):
                check_search({"DYLD_LIBRARY_PATH":str(root)})
            with self.assertRaises(Blocked):
                trace_receipt("no actual load observation",(allowed,),Images(),expected_programs=[binary])

    def test_live_judge_does_not_mark_normally_returned_failure_completed(self):
        from portable import live
        from portable.profiles import LEGACY
        from test_workflow import completed_judge

        with tempfile.TemporaryDirectory() as stage:
            root=Path(stage).resolve()
            profile=PROFILES[LEGACY].receipt()
            seal={"task_identity":"f"*64,"source":None,"profile":profile}
            build={"image_id":"sha256:"+"d"*64,"docker_engine_id":"engine"}
            for terminal in ("infrastructure_failed","completed"):
                run=root/terminal
                run.mkdir()
                state={"id":terminal,"state":"public_exported","history":[],"profile":profile,"revision":1}
                row={**completed_judge(),"run_status":terminal,"run_id":state["id"],
                     "profile":profile,"source":None,"task_identity":seal["task_identity"],"image_id":build["image_id"],
                     "docker":{"removed":True,"cleanup":{"residual_ids":[]}}}
                def controller(args):
                    (args.destination/"submission/output").mkdir(parents=True)
                    output=args.destination/"receipt/output-manifest.json"
                    write(output,[])
                    visible={**row,"output_manifest_sha256":sha(output)}
                    write(args.destination/"receipt/receipt.json",visible)
                    return visible
                with (patch.object(live,"frozen",return_value=(run,seal,{})),
                      patch.object(live,"docker_ready",return_value="engine"),
                      patch.object(live,"verified_build",return_value=build),
                      patch.object(preflight,"require_target"),
                      patch("portable.judge.local_judge.run",side_effect=controller)):
                    if terminal=="infrastructure_failed":
                        with self.assertRaisesRegex(Invalid,"incomplete"):
                            live.judge(run,state,root,root/"never-read-auth")
                        expected="judge_invalid"
                    else:
                        live.judge(run,state,root,root/"never-read-auth")
                        expected="judge_completed"
                self.assertEqual(read(run/"state.json")["state"],expected)

    def test_versioned_prepared_input_consumed_without_heavy_controls(self):
        with tempfile.TemporaryDirectory() as stage, offline_io():
            root=Path(stage).resolve()
            prepared,seal=fixture_run(root,name="inputs",example_name="spatial-domain")
            (prepared/"prepare.log").write_text("only input preparation\n")
            inputs={"execution_origin":OFFLINE,"run_kind":"example_preparation_inputs_v2","status":"passed",
                    "science_controls":"not_run","original_sources":29,"source":seal["source"],"profile":seal["profile"],
                    "backend":seal["backend"],"data":seal["data"],"task_identity":seal["task_identity"],
                    "seal_file_sha256":sha(prepared/"frozen/seal.json"),"public_identity":seal["hashes"]["public"],
                    "private_manifest_sha256":sha(prepared/"private/manifest.json"),
                    "prepare_log_sha256":sha(prepared/"prepare.log")}
            write(prepared/"prepare.json",inputs)
            out=root/"work"
            argv=["engineering-import-prepared","--run",str(out),"--prepared-run",str(prepared),
                  "--prepare-receipt-sha256",sha(prepared/"prepare.json"),"--prepared-seal-sha256",inputs["seal_file_sha256"]]
            result=cli.run_cli("workflow",argv)
            state=read(out/"state.json")
            self.assertFalse(result["role_backed"])
            self.assertEqual(state["proof"],{})
            self.assertFalse((out/"scientific-controls").exists())
            self.assertEqual(sha(out/"frozen/seal.json"),inputs["seal_file_sha256"])
