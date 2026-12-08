"""A04 production consumers with anonymous Docker/Harbor I/O only."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
import shutil
import stat
import sys
from pathlib import Path
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from portable import bootstrap_docker, cli, delivery, images, preflight
from portable.evidence_origin import CONTROLLER, OFFLINE, offline_io
from portable.integrity import Blocked, Invalid, inventory, read, sha, write
from portable.judge import mode_fixture, public_boundary
from portable.profiles import OFFICIAL, PROFILES
from test_repair_e48 import fixture_result, scoped_route_fixture
from test_repair_748 import fixture_run


def digest(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()


def tar_bytes(items):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w") as tar:
        for name,data in items.items():
            row=tarfile.TarInfo(name)
            row.size=len(data)
            tar.addfile(row,io.BytesIO(data))
    return out.getvalue()


STAGE_LINE="42 31 0:48 / /stage rw,nosuid,nodev - tmpfs tmpfs rw"
VISIBLE_LINE="43 31 0:49 /fixtures /visible ro - ext4 /dev/fixture rw"


def mode_mount(mask,entry):
    paths={"stage":"/stage","view":"/stage/"+mask,"visible":"/visible"}
    if entry:
        paths["entry"]=paths["view"]+"/"+entry
    return {"paths":paths,"mountinfo":[STAGE_LINE,VISIBLE_LINE],
            "statvfs":{key:1 if key=="visible" else 6 for key in paths},
            "effective":{"stage":"exec,nosuid,nodev,rw","visible":"ro"}}


class DockerIO:
    """External CLI/Engine simulator. The recorder, producers and consumers run."""
    def __init__(self):
        probe=tar_bytes({"task/probe":preflight.STAGING_PHRASE})
        diff_id=digest(probe)
        config=json.dumps({"os":"linux","architecture":"arm64","rootfs":{"diff_ids":[diff_id]}}).encode()
        manifest=json.dumps({"config":{"digest":digest(config)},"layers":[{"digest":diff_id}]}).encode()
        self.image=digest(config)
        self.layer=diff_id
        self.rootfs=probe
        self.saved=tar_bytes({"index.json":json.dumps({"manifests":[{"digest":digest(manifest)}]}).encode(),
                             "manifest.json":json.dumps([{"Config":"blobs/sha256/"+digest(config)[7:],
                                 "Layers":["blobs/sha256/"+diff_id[7:]]}]).encode(),
                             "blobs/sha256/"+digest(config)[7:]:config,
                             "blobs/sha256/"+digest(manifest)[7:]:manifest,
                             "blobs/sha256/"+diff_id[7:]:probe})
        self.helper={"Architecture":"arm64","Os":"linux","Id":"sha256:"+"f"*64,"RootFS":{"Layers":[diff_id]},
                     "RepoDigests":["gogost/gost@"+public_boundary.NFT_IMAGE.split("@",1)[1]],"Config":{"Volumes":None}}
        self.cached=False
        self.containers={}
        self.calls=[]
        self.controller_start=["linux_ticks",100]
        self.next_pid=os.getpid()+100
        self.witness_override=None
        self.engine="fixture-engine"
        self.export_error=None
        self.cleanup_error=None
        self.publish_error=False
        self.fail_check=False
        self.mode_probe=None

    def approved_runtime(self, source, root):
        exe={"path":"/fixture/docker","sha256":"0"*64}
        env={"HOME":str(root),"PATH":"/fixture:/bin","DOCKER_HOST":"unix:///fixture/docker.sock"}
        plan={"policy":"harbor-owned-process-and-engine-recovery-v1","engine":"fixture-engine",
              "endpoint":{"address":env["DOCKER_HOST"],"resolved":"/fixture/docker.sock","device":1,"inode":2},
              "env":env,"owner_program":exe,"cache":"a"*32,"libproc":"/usr/lib/libproc.dylib",
              "ps":{"path":"/bin/ps","sha256":"0"*64,"loader":None,"imports":[]},
              "docker":{**exe,"loader":None,"imports":[]}}
        return {"engine":"fixture-engine","project_source":source,"owner_program":exe,"programs":{"docker":exe},
                "native_cache":{"uuid":plan["cache"]},"recovery":plan}

    def witness(self,pid):
        owner=os.getpid()
        if pid==owner:
            return {"pid":pid,"ppid":1,"pgid":1,"session":1,"start":self.controller_start.copy()}
        assert pid==self.next_pid
        start=self.controller_start.copy()
        if start[0]=="darwin_timeval":
            start[1]+=1
        else:
            start[1]+=len(self.calls)-1
        child={"pid":pid,"ppid":owner,"pgid":1,"session":1,"start":start}
        return self.witness_override(self.calls[-1],child) if self.witness_override else child

    def popen(self,argv,*,stdout,stderr,env,cwd,stdin):
        assert argv[:3]==["/fixture/docker","--host","unix:///fixture/docker.sock"]
        assert set(env)=={"HOME","PATH","DOCKER_HOST"} and Path(cwd).is_absolute()
        args=argv[3:]
        self.calls.append(args)
        self.next_pid+=1
        pid=self.next_pid
        code,data,interrupt=0,b"",None
        diagnostic=None
        if args[0]=="info":
            data=json.dumps({"ID":self.engine,"OSType":"linux","Architecture":"aarch64","CgroupVersion":"2"}).encode()
        elif args[:2]==["image","inspect"]:
            if args[-1]==public_boundary.NFT_IMAGE and not self.cached:
                code=17
            else:
                image=self.helper if args[-1]==public_boundary.NFT_IMAGE else {
                    "Id":self.image,"Architecture":"arm64","Os":"linux","RootFS":{"Layers":[self.layer]},
                    "Config":{"Volumes":None}}
                data=json.dumps([image]).encode()
        elif args[0]=="pull":
            self.cached=True
        elif args[0]=="build":
            Path(args[args.index("--iidfile")+1]).write_text(self.image+"\n")
        elif args[:2]==["image","save"]:
            Path(args[args.index("--output")+1]).write_bytes(self.saved)
        elif args[0] in {"create","run"}:
            label=args[args.index("--label")+1].split("=",1)[1]
            name=args[args.index("--name")+1]
            cid=f"{pid:064x}"
            self.containers[cid]={"Id":cid,"Name":"/"+name,"Config":{"Labels":{images.LABEL:label}}}
            if args[0]=="create":
                data=cid.encode()
            elif self.mode_probe is not None:
                code,data,diagnostic=self.mode_probe(args)
            else:
                view=json.loads(args[-1])
                data=json.dumps([{"stage_uid":0,"reader_uid":1000,"reader_gid":1000,"umask":oct(mask),
                                  "files_checked":len(view["entries"]),"view":view["view"],"entry":view["entry"],
                                  "reader":mode_fixture.READER,"mount":mode_mount(oct(mask),view["entry"]),
                                  "negative_controls":[
                                      {"path":name,"mode":oct(mode),"exit":1} for name,mode in view["negative"]]}
                                 for mask in (0o022,0o027,0o077)]).encode()
        elif args[0]=="export":
            if isinstance(self.export_error,int):
                code=self.export_error
            elif self.export_error is not None:
                interrupt=self.export_error
            else:
                Path(args[args.index("--output")+1]).write_bytes(self.rootfs)
        elif args[0]=="ps":
            label=args[-1].split("=")[-1]
            if self.cleanup_error is not None and self.containers:
                code=self.cleanup_error
            else:
                data="\n".join(cid for cid,details in self.containers.items()
                               if details["Config"]["Labels"][images.LABEL]==label).encode()
        elif args[:2]==["container","inspect"]:
            data=json.dumps([self.containers[args[-1]]]).encode()
        elif args[0]=="rm":
            self.containers.pop(args[-1])
        else:
            raise AssertionError(args)
        stdout.write(data)
        stderr.write(diagnostic if diagnostic is not None else
                     b"original fixture stream\xff\n" if code else b"fixture diagnostic\n")
        return FakeProc(pid,code,interrupt)


class FakeProc:
    def __init__(self,pid,code,interrupt):
        self.pid=pid
        self.returncode=None
        self.code=code
        self.interrupt=interrupt

    def wait(self,timeout):
        if self.interrupt is not None:
            raise self.interrupt
        self.returncode=self.code
        return self.returncode

    def poll(self):
        return self.returncode

    def kill(self):
        self.interrupt=None
        self.code=-9



def run_mode_probe(args, *, denied=False, wrong_uid=False, missing_mount=False, hidden_ancestor=False):
    """Execute both embedded layers with credential, mount and child I/O fixtures."""
    assert args[args.index("--tmpfs")+1]==mode_fixture.STAGING_TMPFS
    source=Path(args[args.index("--mount")+1].removeprefix("type=bind,src=").removesuffix(",dst=/visible,readonly"))
    with tempfile.TemporaryDirectory() as tmp:
        staging=Path(tmp).resolve()/"stage"
        staging.mkdir(mode=0o755)
        staging.chmod(0o755)  # Simulate tmpfs mode=0755 independently of the host umask.
        mode_code=args[-2]
        namespace={"__name__":"offline_mode_probe"}
        error_stream=io.StringIO()
        original_stat=Path.stat
        original_access=os.access
        original_open=Path.open

        def mountinfo_or_file(path,*args,**kwargs):
            if path==Path("/proc/self/mountinfo"):
                if missing_mount:
                    return io.StringIO(VISIBLE_LINE+"\n")
                stage=STAGE_LINE.replace("nodev","nodev,noexec") if denied else STAGE_LINE
                return io.StringIO(stage+"\n"+VISIBLE_LINE+"\n")
            return original_open(path,*args,**kwargs)

        def flags(path):
            return SimpleNamespace(f_flag=1 if path==source else 14 if denied else 6)

        def root_owned(path,*args,**kwargs):
            node=original_stat(path,*args,**kwargs)
            if path.is_relative_to(staging):
                fields=list(node)
                fields[4]=fields[5]=0
                return os.stat_result(fields)
            return node

        def reader_access(path,flags):
            path=Path(path)
            if not path.is_relative_to(staging):
                return original_access(path,flags)
            actual=original_stat(path).st_mode
            if denied and stat.S_ISREG(actual) and flags&os.X_OK:
                return False
            if hidden_ancestor and path.name=="solution" and flags&os.X_OK:
                return False
            return flags&~actual==0  # UID/GID fixture uses the other's mode bits.

        def run_reader(argv,*,preexec_fn=None,capture_output=False,text=False,timeout=None,check=False):
            if argv[0]=="bash":
                assert argv[1]=="-n" and check
                assert Path(argv[2]).read_bytes().startswith(b"#!")
                return subprocess.CompletedProcess(argv,0)
            assert argv[1:4]==["-I","-c",mode_fixture.MODE_CHECK]
            assert preexec_fn is namespace["learner_identity"] and capture_output and text and timeout==90
            reader_stderr=io.StringIO()
            reader_stdout=io.StringIO()
            code=0
            with (patch.object(os,"setuid") as setuid,patch.object(os,"setgid") as setgid,
                  patch.object(os,"setgroups") as setgroups,
                  patch.object(os,"getuid",return_value=999 if wrong_uid else 1000),
                  patch.object(os,"geteuid",return_value=1000),patch.object(os,"getegid",return_value=1000),
                  patch.object(os,"getgid",return_value=1000),patch.object(os,"getgroups",return_value=[1000]),patch.object(os,"access",side_effect=reader_access),
                  patch.object(sys,"argv",["-c",*argv[4:]]),redirect_stderr(reader_stderr),
                  redirect_stdout(reader_stdout)):
                preexec_fn()
                setuid.assert_called_once_with(1000)
                setgid.assert_called_once_with(1000)
                setgroups.assert_called_once_with([1000])
                try:
                    exec(compile(argv[3],"<anonymous UID 1000 checker>","exec"),{})
                except SystemExit as stop:
                    code=stop.code
            return subprocess.CompletedProcess(argv,code,reader_stdout.getvalue(),reader_stderr.getvalue())

        original_mask=os.umask(0o077)
        try:
            with (patch.object(sys,"argv",["-c",args[-1]]),
                  patch.object(Path,"stat",root_owned),
                  patch.object(subprocess,"run",side_effect=run_reader),
                  patch.object(Path,"open",mountinfo_or_file),patch.object(os,"statvfs",side_effect=flags),
                  redirect_stderr(error_stream)):
                exec(compile(mode_code,"<anonymous mode staging>","exec"),namespace)
                try:
                    results=namespace["probe_views"](source,staging)
                except SystemExit as stop:
                    return stop.code,b"",error_stream.getvalue().encode()
                return 0,json.dumps(results).encode(),error_stream.getvalue().encode()
        finally:
            os.umask(original_mask)


class BootstrapPreparationTests(unittest.TestCase):
    def run_bootstrap(self,root,fixture,*,error=None,samples=None):
        from portable.official import source_identity

        source=source_identity()
        profile=PROFILES[OFFICIAL]
        facts=fixture.approved_runtime(source,root)
        dep=root/"dependencies"
        runtime=root/"runtime"
        runtime.mkdir()
        boot=root/"bootstrap"
        basis={"kind":"pre_execution_native_dependencies_v1","execution_origin":OFFLINE,
               "profile":profile.receipt(),"backend":preflight.backend_contract(profile),"runtime":facts}
        write(dep/"dependency-baseline.json",basis)
        sample=(samples or scoped_route_fixture()[0])[0]
        stages=[]
        original_ready=images.docker_ready
        original_read=images.read
        original_write=bootstrap_docker.write

        def record(path,data):
            if fixture.publish_error and path.name=="result.json" and data["exit"]==71:
                fixture.publish_error=False
                raise OSError("anonymous evidence write failure")
            original_write(path,data)

        def command(argv,*,stdout,stderr,**options):
            step="ifconfig" if argv==public_boundary.ROUTE_COMMANDS["ifconfig"] else "netstat"
            stdout.write(sample[step].encode())
            return subprocess.CompletedProcess(argv,0)

        def verify_loader(_self,_which):
            if fixture.fail_check:
                raise Blocked("anonymous installed program differs from P")

        class BoundaryIO:
            def __init__(self,stage,submission,public,*,build,run_id,**options):
                seal=read(boot/"evidence/canary/frozen/seal.json")
                self.proof,self.cleanup=fixture_result(seal,run_id,build,helper=fixture.helper["Id"])
            def __enter__(self):
                return self
            def __exit__(self,*info):
                return False
            def audit(self,**options):
                stages.append("boundary")
                return self.proof

        def baselines(_run,_runtime,destination,**opts):
            stages.append("native")
            write(destination/"receipt.json",{"execution_origin":OFFLINE,"opaque_external_fixture":True})

        # Keep the real intake, canonical task construction, Docker recorder,
        # image/OCI consumers, all three mode views, and historical verifier.
        with offline_io(),ExitStack() as stack:
            patches={
                "portable.preflight.CONTROLLER":OFFLINE,
                "portable.images.docker_ready":lambda:original_ready() if bootstrap_docker.active() else facts["engine"],
                "portable.preflight.closure":lambda *_:facts,
                "portable.runtime_binding.validate_system_catalog":lambda _:None,
                "portable.bootstrap_docker.Recovery.check":verify_loader,
                "portable.bootstrap_docker.process_identity":fixture.witness,
                "portable.bootstrap_docker.subprocess.Popen":fixture.popen,
                "portable.bootstrap_docker.write":record,
                "portable.judge.public_boundary.subprocess.run":command,
                "portable.judge.public_boundary.socket.if_nameindex":lambda:[
                    (idx,name) for name,idx in sample["ifindices"].items()],
                "portable.official.source_identity":lambda:source,
                "portable.images.read":lambda path:(
                    {**original_read(path),"diff_ids":[fixture.layer]} if path.name=="base-rootfs.json" else original_read(path)),
                "portable.judge.local_judge.DockerShell":BoundaryIO,
                "portable.judge.fixture.full_attempt":lambda *_a,**_k:stages.append("stub"),
                "portable.runtime.component_codex":lambda _:"/fixture/codex",
                "portable.acceptance.baselines":baselines,
            }
            for name,replacement in patches.items():
                stack.enter_context(patch(name,new=replacement))
            args=["preflight-bootstrap","--runtime-root",str(runtime),"--run",str(boot),
                  "--dependency-run",str(dep),"--dependency-sha256",sha(dep/"dependency-baseline.json")]
            if error is not None:
                with self.assertRaises(error) as raised:
                    cli.run_cli("workflow",args)
                return boot,stages,raised.exception
            result=cli.run_cli("workflow",args)
            task=boot/"evidence/canary/frozen/task"
            seal=read(task.parent/"seal.json")
            receipt=read(boot/"bootstrap-preflight.json")
            prepared=preflight.verify_bootstrap_preparation(boot,receipt,task,seal)
        self.assertEqual(result["manifest_sha256"],sha(boot/"bootstrap-preflight.json"))
        self.assertEqual(receipt["execution_origin"],OFFLINE)
        return boot,stages,prepared

    def test_public_bootstrap_reaches_actual_internal_modes_and_consumer(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture=DockerIO()
            boot,stages,prepared=self.run_bootstrap(Path(temp).resolve(),fixture)
            self.assertEqual(stages,["boundary","stub","native"])
            ev=boot/"evidence"
            modes=ev/"modes"
            self.assertEqual(sum((modes/view).is_dir() for view in (
                f"{src}-{role}" for src in ("frozen","export","archive") for role in ("learner","reference","verifier"))),9)
            self.assertEqual(fixture.containers,{})
            row=read(modes/"RESULT.json")
            self.assertEqual(row["bootstrap_preparation"],prepared)
            archive=modes/"canary-mode-archive"
            with self.assertRaisesRegex(Invalid,"manifest schema"):
                delivery.verify_archive(archive,row["archive_manifest_sha256"])
            task=ev/"canary/frozen/task"
            seal=read(task.parent/"seal.json")
            with self.assertRaises(Invalid):
                images.verified_build(task,seal,ev/"build")
            receipt=read(boot/"bootstrap-preflight.json")
            with self.assertRaises(Invalid):
                public_boundary.verify_helper(ev/"canary/public-helper.json",seal,receipt["run_id"],"fixture-engine")
            with self.assertRaisesRegex(Invalid,"Internal canary"):
                preflight.verify_archived_rechecks(ev/"canary",seal,receipt["run_id"],origin=OFFLINE)

            geometry=ev/"bootstrap-docker"
            call_dir=geometry/"0002"
            self.assertEqual(read(call_dir/"result.json")["exit"],17)
            self.assertEqual((call_dir/"stderr.bin").read_bytes(),b"original fixture stream\xff\n")
            runtime=receipt["runtime"]
            index_sha=receipt["docker_index_sha256"]
            for change in ({"run_id":"other"},{"preparation":"0"*64},{"origin":CONTROLLER}):
                options={"run_id":receipt["run_id"],"preparation":prepared,"origin":OFFLINE,**change}
                with self.assertRaises(Invalid):
                    bootstrap_docker.verify_audit(geometry,index_sha,runtime,seal=seal,**options)
            from portable.preflight import verify_preparation
            for key,fake in (("run_id","other"),("runtime",{**runtime,"engine":"wrong"}),
                             ("dependency_baseline_sha256","0"*64)):
                with self.assertRaises((Invalid,Blocked)):
                    verify_preparation(boot,task,seal,{**receipt,key:fake},expected=prepared)
            with self.assertRaises(Invalid):
                verify_preparation(boot,task,{**seal,"source":{"ref":"different"}},receipt,expected=prepared)
            with self.assertRaises(Invalid):
                verify_preparation(boot,task,{**seal,"task_identity":"wrong"},receipt,expected=prepared)
            # Recompute the enclosing hashes as well. The actual mode argv
            # should still be rejected by historical semantic replay.
            copied=boot/"historical"
            shutil.copytree(ev,copied)
            proof=copied/"bootstrap-docker"
            index=read(proof/"index.json")
            entry=next(entry for entry in index["commands"] if
                       read(proof/entry["directory"]/"start.json")["argv"][3]=="run")
            folder=proof/entry["directory"]
            pristine_start=read(folder/"start.json")
            terminal=read(folder/"result.json")

            def reseal():
                write(folder/"result.json",terminal)
                entry["result_sha256"]=sha(folder/"result.json")
                index["artifacts"]={k:v for k,v in inventory(proof).items() if k!="index.json"}
                write(proof/"index.json",index)

            def replay():
                return bootstrap_docker.verify_audit(proof,sha(proof/"index.json"),runtime,prepared,receipt["run_id"],
                                                     seal,origin=OFFLINE)

            for option in ("no-readonly","implicit-exec","late-noexec","wrong-stage"):
                with self.subTest(option=option):
                    argv=pristine_start["argv"].copy()
                    tmpfs=argv.index("--tmpfs")+1
                    if option=="no-readonly":
                        argv.remove("--read-only")
                    elif option=="implicit-exec":
                        argv[tmpfs]=argv[tmpfs].replace(",exec","")
                    elif option=="late-noexec":
                        argv[tmpfs]+=",noexec"
                    else:
                        argv[tmpfs]=argv[tmpfs].replace("/stage:","/wrong-stage:")
                    write(folder/"start.json",{**pristine_start,"argv":argv})
                    terminal["start_sha256"]=sha(folder/"start.json")
                    reseal()
                    with self.assertRaisesRegex(Invalid,"exact bounded view command"):
                        replay()
            write(folder/"start.json",pristine_start)
            terminal["start_sha256"]=sha(folder/"start.json")
            mode_receipt=copied/"modes/frozen-learner/RESULT.json"
            pristine_mode=read(mode_receipt)
            for case in ("missing","nested","nonexec","scope"):
                with self.subTest(mount=case):
                    observed=read(mode_receipt)
                    observed["results"]=json.loads(json.dumps(pristine_mode["results"]))
                    row=observed["results"][0]
                    if case=="missing":
                        del row["mount"]
                    elif case=="nested":
                        row["mount"]["mountinfo"].append(STAGE_LINE.replace("/stage ","/stage/0o22 "))
                    elif case=="nonexec":
                        row["mount"]["statvfs"]["view"]|=8
                    else:
                        row["mount"]["paths"]["view"]="/stage/0o27"
                    write(mode_receipt,observed)
                    write(folder/"stdout.bin",observed["results"])
                    raw=folder/"stdout.bin"
                    terminal["streams"]["stdout.bin"]={"bytes":raw.stat().st_size,"sha256":sha(raw)}
                    reseal()
                    with self.assertRaisesRegex(Invalid,"mount evidence"):
                        replay()
                    build=read(copied/"build/receipt.json")
                    with self.assertRaisesRegex(Invalid,"mount evidence"):
                        mode_fixture.verify_modes(copied/"modes",seal,build,preparation=prepared)
            (call_dir/"stderr.bin").unlink()
            with self.assertRaisesRegex(Invalid,"raw observations changed"):
                bootstrap_docker.verify_audit(geometry,index_sha,runtime,prepared,receipt["run_id"],seal,origin=OFFLINE)
            (call_dir/"stderr.bin").write_bytes(b"changed")
            with self.assertRaisesRegex(Invalid,"raw observations changed"):
                bootstrap_docker.verify_audit(geometry,index_sha,runtime,prepared,receipt["run_id"],seal,origin=OFFLINE)

    def test_live_witness_rejection_keeps_child_result_and_owned_cleanup(self):
        def disappeared(_child):
            raise ProcessLookupError("anonymous child has no observed start")

        cases=(
            ("old",lambda child:{**child,"start":["linux_ticks",1]},"export",0),
            ("foreign-domain",lambda child:{**child,"start":["darwin_timeval",1,0]},"export",0),
            ("unknown",lambda child:{**child,"start":["unknown",123]},"export",0),
            ("invalid",lambda child:{**child,"start":["linux_ticks",float("inf")]},"export",0),
            ("wrong-parent",lambda child:{**child,"ppid":child["ppid"]+1},"export",0),
            ("short-lived",disappeared,"info",0),
            ("failed-cache-inspect",lambda child:None,"image",17),
        )
        for label,edit,operation,exit_code in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                fixture=DockerIO()
                fixture.witness_override=lambda args,row:edit(row) if args[0]==operation else row
                boot,stages,error=self.run_bootstrap(Path(temp).resolve(),fixture,error=Blocked)
                self.assertIn("launched instance",str(error))
                self.assertEqual(stages,[])
                self.assertFalse((boot/"bootstrap-preflight.json").exists())
                audit=boot/"evidence/bootstrap-docker"
                index=read(audit/"index.json")
                self.assertEqual(index["operation"],"failed")
                self.assertEqual(index["evidence"],"incomplete")
                original,=[read(audit/entry["directory"]/"result.json") for entry in index["commands"]
                           if entry["error"] and entry["error"]["status"]=="blocked"]
                self.assertEqual(original["exit"],exit_code)
                self.assertEqual(original["error"]["exit"],3)
                self.assertIsNotNone(original["observation_error"])
                if label=="short-lived":
                    self.assertIsNone(original["instance"])
                    self.assertIn("ProcessLookupError",original["observation_error"])
                if label=="failed-cache-inspect":
                    self.assertNotIn("pull",[args[0] for args in fixture.calls])
                if operation=="export":
                    self.assertEqual(fixture.containers,{})
                    cleanup=read(boot/"evidence/build/cleanup.json")
                    self.assertEqual(cleanup["removed_ids"],[cleanup["id"]])
                    self.assertEqual(cleanup["residual_ids"],[])
                ledger,=(boot/"phase-ledger").glob("*.json")
                self.assertEqual(read(ledger)["cleanup"],"unknown")

    def test_historical_witness_replay_despite_resealed_envelopes(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()
            fixture=DockerIO()
            fixture.controller_start=["darwin_timeval",100,999_900]
            boot,stages,prepared=self.run_bootstrap(root,fixture)
            self.assertEqual(stages,["boundary","stub","native"])
            evidence=boot/"evidence"
            completed=read(boot/"bootstrap-preflight.json")
            seal=read(evidence/"canary/frozen/seal.json")
            proof=evidence/"bootstrap-docker"
            runtime=completed["runtime"]
            run_id=completed["run_id"]
            with patch.object(bootstrap_docker,"process_identity",side_effect=AssertionError("current PID lookup")):
                self.assertEqual(bootstrap_docker.verify_audit(proof,completed["docker_index_sha256"],
                    runtime,prepared,run_id,seal,origin=OFFLINE)["operation"],"completed")

                copied=root/"historical"
                shutil.copytree(evidence,copied)
                proof=copied/"bootstrap-docker"
                index=read(proof/"index.json")
                entry=index["commands"][0]
                original=proof/entry["directory"]/"result.json"
                record=read(original)
                child=record["instance"]
                cases=(
                    ("old",{"instance":{**child,"start":["darwin_timeval",100,999_899]}}),
                    ("foreign-domain",{"instance":{**child,"start":["linux_ticks",10000]}}),
                    ("unknown-domain",{"instance":{**child,"start":["host_monotonic",10000]}}),
                    ("invalid-timeval",{"instance":{**child,"start":["darwin_timeval",101,1_000_000]}}),
                    ("malformed-domain",{"instance":{**child,"start":[[],101,0]}}),
                    ("missing",{"instance":None}),
                    ("wrong-parent",{"instance":{**child,"ppid":child["ppid"]+1}}),
                )
                for label,changes in cases:
                    with self.subTest(label=label):
                        write(original,{**record,**changes})
                        entry["result_sha256"]=sha(original)
                        index["artifacts"]={k:v for k,v in inventory(proof).items() if k!="index.json"}
                        write(proof/"index.json",index)
                        with self.assertRaisesRegex(Invalid,"consistent controller/child process-start witness"):
                            bootstrap_docker.verify_audit(proof,sha(proof/"index.json"),runtime,prepared,run_id,
                                                          seal,origin=OFFLINE)

    def test_preparation_checks_its_declared_digest_against_unchanged_external_approval(self):
        with tempfile.TemporaryDirectory() as temp:
            boot,_,prepared=self.run_bootstrap(Path(temp).resolve(),DockerIO())
            task=boot/"evidence/canary/frozen/task"
            seal=read(task.parent/"seal.json")
            bootstrap=read(boot/"bootstrap-preflight.json")
            approval=boot/"dependency-baseline.json"
            digest=sha(approval)
            path=boot/"evidence/internal-preparation.json"
            record=read(path)
            key="dependency_baseline_sha256"
            with (offline_io(),patch.object(preflight,"CONTROLLER",OFFLINE),
                  patch("portable.runtime_binding.validate_system_catalog",return_value=None)):
                self.assertEqual(preflight.verify_preparation(boot,task,seal,bootstrap,expected=prepared)[key],digest)
                for claim in (None,77,"invalid-sha256","0"*64):
                    with self.subTest(claim=claim):
                        amended={**record,key:claim}
                        if claim is None:
                            del amended[key]
                        write(path,amended)
                        self.assertNotEqual(sha(path),prepared)
                        self.assertEqual(sha(approval),digest)
                        with self.assertRaisesRegex(Invalid,"different pre-execution approval digest"):
                            preflight.verify_preparation(boot,task,seal,bootstrap,expected=sha(path))

    def test_a04_embedded_permission_check_and_failure_diagnostic(self):
        cases=(("allowed",{},None),("noexec",{"denied":True},"read_and_execute_access"),
               ("wrong_uid",{"wrong_uid":True},"reader_identity"),
               ("missing_mount",{"missing_mount":True},"effective_mount"),
               ("hidden_ancestor",{"hidden_ancestor":True},"read_and_execute_access"))
        for name,settings,check in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                fixture=DockerIO()
                fixture.mode_probe=lambda argv:run_mode_probe(
                    argv,**({} if name=="noexec" and not json.loads(argv[-1])["entry"] else settings))
                boot,stages,_=self.run_bootstrap(Path(temp).resolve(),fixture,
                                               error=subprocess.CalledProcessError if check else None)
                evidence=boot/"evidence"
                modes=evidence/"modes"
                self.assertEqual(fixture.containers,{})
                if not check:
                    self.assertEqual(stages,["boundary","stub","native"])
                    self.assertEqual(len(list(modes.glob("*/RESULT.json"))),9)
                    self.assertTrue((boot/"bootstrap-preflight.json").is_file())
                    rows=read(modes/"frozen-reference/RESULT.json")["results"]
                    self.assertTrue(all(x["mount"]["statvfs"]["entry"]==6 for x in rows))
                    self.assertTrue(all([a["mode"] for a in x["negative_controls"]]==
                                        ["0o640","0o750","0o750"] for x in rows))
                    continue
                self.assertEqual(stages,[])
                self.assertFalse((boot/"bootstrap-preflight.json").exists())
                self.assertFalse((modes/"frozen-reference/RESULT.json").exists())
                original=evidence/"bootstrap-docker"
                index=read(original/"index.json")
                failed,=[e for e in index["commands"] if e["exit"]==1]
                call=original/failed["directory"]
                error=(call/"stderr.bin").read_text()
                diagnostic=json.loads(error.removeprefix("PORTABLE_MODE_CHECK "))
                self.assertEqual(diagnostic["check"],check)
                self.assertEqual(diagnostic["umask"],"0o22")
                self.assertEqual(read(modes/diagnostic["view"]/"cleanup.json")["residual_ids"],[])
                self.assertEqual(read(call/"result.json")["streams"]["stderr.bin"]["sha256"],sha(call/"stderr.bin"))
                if name=="noexec":
                    self.assertTrue((modes/"frozen-learner/RESULT.json").is_file())
                    self.assertEqual(diagnostic["path"],"solution/solve.sh")
                    self.assertEqual(diagnostic["reader"],mode_fixture.READER)
                    self.assertEqual(diagnostic["actual"],{"mode":"0o755","uid":0,"gid":0,"type":"regular"})
                    self.assertEqual(diagnostic["observed"],
                                     {"read":True,"execute_or_search":False,"combined":False,"errno":None})
                    self.assertEqual([x["path"] for x in diagnostic["ancestors"]],["solution",".","/stage"])
                    self.assertTrue(all(x["search"] for x in diagnostic["ancestors"]))
                    self.assertEqual(diagnostic["mount"]["statvfs"]["entry"],14)
                    self.assertIsNotNone(diagnostic["content_sha256"])
                if name=="hidden_ancestor":
                    self.assertEqual(diagnostic["path"],"solution")

    def test_b_mode_projection_uses_workflow_uuid_and_keeps_p2(self):
        with tempfile.TemporaryDirectory() as temp, offline_io():
            from test_repair_748 import state_for
            root=Path(temp).resolve()
            run,seal=fixture_run(root,name="B-workflow")
            state=state_for(run,seal)
            write(run/"config.json",{"case":"synthetic"})
            state.update(execution_origin=OFFLINE,config_sha256=sha(run/"config.json"))
            write(run/"state.json",state)
            task=run/"frozen/task"
            with patch.object(mode_fixture,"inspect_view") as inspect:
                mode_fixture.root_stage(task,root/"modes",{"task_identity":seal["task_identity"],"image_id":"fixture"})
                self.assertEqual(inspect.call_count,9)
            write(run/"public-helper.json",{"status":"passed","execution_origin":OFFLINE})
            with patch.object(preflight,"CONTROLLER",OFFLINE):
                with self.assertRaisesRegex(Invalid,"Missing or malformed fresh"):
                    delivery.deliver(run,state,root/"illegal-delivery")

    def test_failure_keeps_original_exit_streams_and_precise_cleanup(self):
        for operation,cleanup,storage,exception in (
            (71,None,False,subprocess.CalledProcessError),
            (71,72,False,subprocess.CalledProcessError),
            (71,None,True,subprocess.CalledProcessError),
            (KeyboardInterrupt(),None,False,KeyboardInterrupt),
            (SystemExit(0),None,False,RuntimeError),
            (subprocess.TimeoutExpired(["fixture"],0.1),None,False,subprocess.TimeoutExpired),
        ):
            with self.subTest(operation=operation,cleanup=cleanup,storage=storage), tempfile.TemporaryDirectory() as temp:
                fixture=DockerIO()
                fixture.export_error,fixture.cleanup_error,fixture.publish_error=operation,cleanup,storage
                boot,stages,error=self.run_bootstrap(Path(temp).resolve(),fixture,error=exception)
                self.assertEqual(stages,[])
                self.assertFalse((boot/"bootstrap-preflight.json").exists())
                evidence=boot/"evidence/bootstrap-docker"
                summary=read(evidence/"index.json")
                self.assertEqual(summary["operation"],"failed")
                self.assertEqual(summary["evidence"],"incomplete" if storage else "complete")
                if operation==71:
                    self.assertEqual(error.returncode,71)
                    self.assertTrue(any(row["exit"]==71 for row in summary["commands"]))
                if cleanup is None:
                    self.assertEqual(fixture.containers,{})
                    self.assertEqual(read(boot/"evidence/build/cleanup.json")["residual_ids"],[])
                else:
                    self.assertIsNone(read(boot/"evidence/build/cleanup.json")["residual_ids"])
                    self.assertIn("returned non-zero",str(error.__notes__))
                if storage:
                    self.assertIn("anonymous evidence write failure",str(error.__notes__))
                ledger,=(boot/"phase-ledger").glob("*.json")
                self.assertEqual(read(ledger)["steps"]["native"]["status"],"not_reached")

    def test_refuses_wrong_engine_and_unapproved_program_before_creating(self):
        for error in ("wrong_engine","unapproved"):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as temp:
                fixture=DockerIO()
                if error=="wrong_engine":
                    fixture.engine="different"
                else:
                    fixture.fail_check=True
                boot,stages,_=self.run_bootstrap(Path(temp).resolve(),fixture,error=Blocked)
                self.assertFalse(any(args[0] in {"create","run","rm"} for args in fixture.calls))
                self.assertFalse((boot/"bootstrap-preflight.json").exists())
                self.assertEqual(stages,[])
