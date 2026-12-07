"""Installed wheel entry-point provenance and the bootstrap pip write scope."""
import base64
import contextlib
import copy
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from types import SimpleNamespace

from portable import execution_graph, images, native_loader, preflight, process_capture, runtime, runtime_binding as binding
from portable.evidence_origin import OFFLINE, offline_io
from portable.integrity import Blocked, Invalid, identity, inventory, read, sha, write


def record_hash(data):
    return "sha256="+base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")


class Fixture:
    """Minimal offline lock/install structure; the test interpreter only compiles bytes."""
    def __init__(self, root, script=True):
        self.root=root
        self.source=root/"venv/bin/marker.py"
        self.cache=self.source.parent/"__pycache__"/"marker.cpython-312.pyc"
        self.site=root/"venv/lib/python3.12/site-packages"
        package="example-1.0.dist-info"
        self.record=self.site/package/"RECORD"
        self.record.parent.mkdir(parents=True)
        upstream=f"{package}/METADATA"
        installed=self.site/upstream
        installed.write_bytes(b"Name: example\nVersion: 1.0\n")
        records=[[upstream,record_hash(installed.read_bytes()),str(installed.stat().st_size)]]
        (root/"wheels").mkdir()
        self.wheel=root/"wheels/example-1.0-py3-none-any.whl"
        with zipfile.ZipFile(self.wheel,"w") as lock_wheel:
            lock_wheel.writestr(upstream,installed.read_bytes())
            if script:
                member="example-1.0.data/scripts/marker.py"
                raw=b"#!python\nraise RuntimeError('source is never executed')\n"
                info=zipfile.ZipInfo(member)
                info.external_attr=0o100755 << 16
                lock_wheel.writestr(info,raw)
                records.append([member,record_hash(raw),str(len(raw))])
            original=io.StringIO()
            csv.writer(original).writerows([*records,[package+"/RECORD","",""]])
            lock_wheel.writestr(package+"/RECORD",original.getvalue())
        self.requirements=root/"requirements.txt"
        self.requirements.write_text("example==1.0 --hash=sha256:"+sha(self.wheel)+"\n")
        self.compiler=root/"python/bin/python3.12"
        self.compiler.parent.mkdir(parents=True)
        self.compiler.write_text("#!/bin/sh\nexec "+shlex.quote(sys.executable)+' "$@"\n')
        self.compiler.chmod(0o700)
        bundled=root/"python/lib/python3.12/ensurepip/_bundled"
        bundled.mkdir(parents=True)
        installer=b"# synthetic pinned pip transformer metadata\n"
        with zipfile.ZipFile(bundled/"pip-fixture-py3-none-any.whl","w") as pip:
            pip.writestr(binding.PIP_WHEEL_INSTALLER,installer)
        pip_installed=self.site/binding.PIP_WHEEL_INSTALLER
        pip_installed.parent.mkdir(parents=True)
        pip_installed.write_bytes(installer)
        self.source.parent.mkdir(parents=True)
        if script:
            self.source.write_bytes(b"#!"+os.fsencode(root/"venv/bin/python")+b"\n"+raw.split(b"\n",1)[1])
            self.source.chmod(0o711)
            self.cache.parent.mkdir(mode=0o700)
            self.cache.write_bytes(self.compiled())
            self.cache.chmod(0o600)
            self.update_record()
        archive=root/"distribution.tar.gz"
        with tarfile.open(archive,"w:gz") as bundle:
            bundle.add(root/"python",arcname="python")
        digest=sha(archive)
        (root/"downloads").mkdir()
        self.archive=root/"downloads"/digest
        archive.rename(self.archive)
        self.pin={"python":{"fixture":{"sha256":digest}}}
        manifest_digest=self.freeze()
        write(root/"bootstrap.json",{"profile":"fixture","installed_files_sha256":manifest_digest,
                                     "lock_sha256":{str(self.requirements):sha(self.requirements)}})

    def update_record(self):
        raw=self.source.read_bytes()
        with self.record.open("w",newline="") as file:
            csv.writer(file).writerows([
                ["../../../bin/marker.py",record_hash(raw),str(len(raw))],
                ["../../../bin/__pycache__/marker.cpython-312.pyc","",""],
            ])

    def compiled(self, filename=None):
        name=filename or str(self.site/"../../../bin/marker.py")
        return subprocess.run([str(self.compiler),"-I","-S","-B","-c",binding.COMPILE_ENTRY,name,
                               str(self.source.stat().st_mtime_ns//10**9)],env={},input=self.source.read_bytes(),
                              check=True,capture_output=True).stdout

    def freeze(self):
        return binding.freeze(self.root,[self.requirements],python_archive=self.archive,python_sha256=sha(self.archive))

    def current_binding(self, expect):
        raw_read=binding.read
        with (patch.object(binding,"read",side_effect=lambda path: self.pin if path.name=="upstream.json" else raw_read(path)),
              patch.object(binding,"interpreter_context",return_value={"fixture":"offline before Docker"}),
              patch.object(images,"local_docker_env",return_value={"PATH":""}) as engine):
            with expect:
                binding.current_binding(self.root,"not-an-engine")
        return engine.called


class InstalledEntrypoints(unittest.TestCase):
    def test_wheel_source_cache_and_installed_identity_are_checked_at_production_boundaries(self):
        with tempfile.TemporaryDirectory() as folder:
            fixture=Fixture(Path(folder).resolve()/"root with spaces")
            manifest=read(fixture.root/"installed-files.json")
            entries=manifest["install_tree"]["bin"]
            self.assertEqual(entries["__pycache__"],{"type":"directory","mode":"0700"})
            self.assertEqual(entries["marker.py"]["wheel_source"]["scheme"],"scripts")
            self.assertEqual(entries["__pycache__/marker.cpython-312.pyc"]["compiler"]["cache_tag"],"cpython-312")
            index=binding.approved_index(fixture.root)
            approved=index["runtime"]
            self.assertEqual(index["entrypoint_cache"]["venv/bin/__pycache__"],entries["__pycache__"])
            self.assertEqual(approved["venv/bin/marker.py"],sha(fixture.source))
            self.assertEqual(approved["venv/bin/__pycache__/marker.cpython-312.pyc"],sha(fixture.cache))
            closure={"file_index_sha256":identity(index),"entrypoint_cache_sha256":identity(index["entrypoint_cache"]),
                     "project_source":{"source_tree_sha256":identity(index["project"])},
                     "runtime_root":str(fixture.root),"project_root":str(images.ROOT),
                     "programs":{},"system_programs":{}}
            archived=execution_graph.approved_bytes(closure,index)
            self.assertEqual(archived[str(fixture.cache)],sha(fixture.cache))
            index["entrypoint_cache"]["venv/bin/__pycache__/marker.cpython-312.pyc"]["source"]="other.py"
            closure.update(file_index_sha256=identity(index),entrypoint_cache_sha256=identity(index["entrypoint_cache"]))
            with self.assertRaisesRegex(Invalid,"map to the indexed"):
                execution_graph.approved_bytes(closure,index)
            self.assertTrue(fixture.current_binding(self.assertRaisesRegex(Blocked,"Docker CLI selection")))

            def forged_source():
                fixture.source.write_bytes(fixture.source.read_bytes()+b"\n# independently unapproved\n")
                fixture.update_record()
                fixture.cache.write_bytes(fixture.compiled())

            def body():
                raw=fixture.cache.read_bytes()
                fixture.cache.write_bytes(raw[:16]+bytes([raw[16]^1])+raw[17:])

            def header(offset):
                raw=bytearray(fixture.cache.read_bytes())
                raw[offset]^=1
                fixture.cache.write_bytes(raw)

            def escape():
                shutil.rmtree(fixture.cache.parent)
                fixture.cache.parent.symlink_to(fixture.root.parent,target_is_directory=True)

            bad={
                "extra cache":lambda: (fixture.cache.parent/"unknown.pyc").write_bytes(b"unknown"),
                "nested":lambda: (fixture.cache.parent/"nested").mkdir(),
                "escape":escape,
                "cache link":lambda: (fixture.cache.unlink(),fixture.cache.symlink_to(fixture.source)),
                "source link":lambda: (fixture.source.unlink(),fixture.source.symlink_to(fixture.cache)),
                "hard link":lambda: os.link(fixture.cache,fixture.root/"second-link"),
                "wrong mode":lambda: fixture.cache.chmod(0o644),
                "self-reported source and cache":forged_source,
                "body":body,
                "magic":lambda: header(0),
                "flags":lambda: header(4),
                "timestamp":lambda: header(8),
                "size":lambda: header(12),
                "tag":lambda: fixture.cache.rename(fixture.cache.with_name("marker.cpython-313.pyc")),
                "compiler origin":lambda: fixture.cache.write_bytes(fixture.compiled("/other/bin/marker.py")),
                "missing":fixture.cache.unlink,
            }
            snapshot=fixture.root.parent/"bin-evidence"
            shutil.copytree(fixture.source.parent,snapshot)
            record=fixture.record.read_bytes()
            for name,mutate in bad.items():
                with self.subTest(case=name):
                    mutate()
                    with self.assertRaises(Invalid):
                        fixture.freeze()
                    self.assertFalse(fixture.current_binding(self.assertRaises(Invalid)))
                    fixture.record.write_bytes(record)
                    (fixture.root/"second-link").unlink(missing_ok=True)
                    if fixture.cache.parent.is_symlink():
                        fixture.cache.parent.unlink()
                    shutil.rmtree(fixture.source.parent)
                    shutil.copytree(snapshot,fixture.source.parent)
            self.assertTrue(fixture.current_binding(self.assertRaisesRegex(Blocked,"Docker CLI selection")))

    def test_a_runtime_without_entrypoint_caches_is_still_valid(self):
        with tempfile.TemporaryDirectory() as folder:
            fixture=Fixture(Path(folder).resolve()/"root",script=False)
            self.assertEqual(read(fixture.root/"installed-files.json")["install_tree"]["bin"],{})
            self.assertTrue(fixture.current_binding(self.assertRaisesRegex(Blocked,"Docker CLI selection")))


class SystemExecutableIdentity(unittest.TestCase):
    @contextlib.contextmanager
    def host(self):
        # All endpoints are local anonymous files. Only OS ownership and the
        # system directory selection are substituted; the files are never run.
        with tempfile.TemporaryDirectory() as folder, offline_io(), contextlib.ExitStack() as stack:
            root=Path(folder).resolve()
            host=root/"system"
            host.mkdir()
            host.chmod(0o755)
            roles={str(host/role):role for role in binding.SYSTEM_PROGRAMS.values()}
            for name in roles:
                file=Path(name)
                file.write_text("anonymous inert executable identity "+file.name)
                file.chmod(0o755)
            def directories(parent):
                self.assertEqual(parent,host)
                if parent.stat().st_mode & 0o022:
                    raise Invalid("System program is in a replaceable directory")
            stack.enter_context(patch.object(binding,"SYSTEM_PROGRAMS",roles))
            stack.enter_context(patch.object(binding,"SYSTEM_OWNER",os.getuid()))
            stack.enter_context(patch.object(binding,"verify_system_directories",side_effect=directories))
            yield root,host

    def test_host_observation_keeps_data_strict_and_detects_replacement_and_aliases(self):
        with self.host() as (root,host):
            git=host/"git"
            original=binding.executable(git)
            self.assertEqual(binding.system_program(git)["sha256"],original["sha256"])
            alias=root/"alias"
            os.link(git,alias)
            with self.assertRaisesRegex(Invalid,"unlinked regular"):
                binding.executable(git)
            with self.assertRaisesRegex(Invalid,"unlinked regular"):
                read(git)
            with self.assertRaisesRegex(Invalid,"unlinked regular"):
                inventory(host)
            with patch("portable.release.ROOT",host), patch("portable.release.allowlist",return_value=["git"]):
                from portable.release import release_inventory

                with self.assertRaisesRegex(Invalid,"unlinked regular"):
                    release_inventory()
            observed=binding.system_program(git)
            self.assertEqual(observed["sha256"],original["sha256"])
            self.assertEqual(observed["node"]["nlink"],2)
            self.assertEqual(binding.system_program(git,approved=observed),observed)
            with self.assertRaisesRegex(Invalid,"Unapproved macOS system program path"):
                binding.system_program(alias,approved=observed)
            for bad in ({"path":str(git),"sha256":observed["sha256"]},
                        {**observed,"source":{**observed["source"],"program":"uname"}}):
                with self.assertRaisesRegex(Invalid,"source and purpose"):
                    binding.system_program(git,approved=bad)
            git.chmod(0o644)
            with self.assertRaisesRegex(Invalid,"executable node"):
                binding.system_program(git)
            git.chmod(0o755)
            host.chmod(0o777)
            with self.assertRaisesRegex(Invalid,"replaceable directory"):
                binding.system_program(git)
            host.chmod(0o755)

            digest=hashlib.file_digest
            def replace(stream,*args):
                value=digest(stream,*args)
                changed=host/"replacement"
                changed.write_bytes(alias.read_bytes())
                changed.chmod(0o755)
                changed.replace(git)
                return value
            with patch.object(binding.hashlib,"file_digest",side_effect=replace):
                with self.assertRaisesRegex(Invalid,"changed while reading"):
                    binding.system_program(git,approved=observed)
            with self.assertRaisesRegex(Blocked,"externally approved identity"):
                binding.system_program(git,approved=observed)
            git.unlink()
            git.symlink_to(alias)
            with self.assertRaisesRegex(Invalid,"executable node"):
                binding.system_program(git)
            git.unlink()
            os.mkfifo(git)
            with self.assertRaisesRegex(Invalid,"executable node"):
                binding.system_program(git)

    def test_anchored_dependency_closure_rechecks_actual_host_catalog(self):
        from portable import recovery
        from portable.profiles import OFFICIAL, PROFILES

        with self.host() as (root,host):
            git=host/"git"
            os.link(git,root/"alias")
            fixture=Fixture(root/"runtime",script=False)
            interpreter=fixture.root/"venv/bin/python"
            codex=fixture.root/"bin/codex"
            codex.parent.mkdir()
            docker=root/"docker"
            harbor=interpreter.with_name("harbor")
            for file in (interpreter,codex,docker,harbor):
                file.write_text("anonymous inert fixture")
                file.chmod(0o755)
            bootstrap=read(fixture.root/"bootstrap.json")
            bootstrap["installed_files_sha256"]=fixture.freeze()
            write(fixture.root/"bootstrap.json",bootstrap)
            module=fixture.site/"example-1.0.dist-info/METADATA"
            raw_read=binding.read
            dep=root/"dependency"
            profile=PROFILES[OFFICIAL]
            with (patch.object(binding,"read",side_effect=lambda p: fixture.pin if p.name=="upstream.json" else raw_read(p)),
                  patch.object(binding,"interpreter_context",return_value={"fixture":"offline"}),
                  patch.object(images,"docker_ready",return_value="offline-engine"),
                  patch.object(images,"local_docker_env",return_value={"PATH":str(root)}),
                  patch.object(binding,"compose_identity",return_value={"docker":binding.executable(docker),"plugin":{}}),
                  patch.object(binding.subprocess,"check_output",return_value=json.dumps(
                      {name:str(module) for name in ("harbor","harbor.trial.trial")})),
                  patch.object(binding.sys,"executable",str(interpreter)),
                  patch("portable.harbor_ingest",SimpleNamespace(__name__="portable.harbor_ingest",
                        __file__=str(images.ROOT/"portable/harbor_ingest.py")),create=True),
                  patch.object(native_loader,"DarwinImages",return_value=SimpleNamespace(cache="0"*32)),
                  patch.object(recovery,"propose",return_value={"fixture":"offline"})):
                with patch.object(preflight,"CONTROLLER",OFFLINE):
                    result=preflight.dependency_baseline(dep,fixture.root,profile)
                    self.assertEqual(result["status"],"recorded_for_independent_approval")
                    proposed=read(dep/"dependency-baseline.json")
                    self.assertEqual(proposed["execution_origin"],OFFLINE)
                    self.assertEqual(proposed["runtime"]["system_programs"][str(git)]["node"]["nlink"],2)
                    with self.assertRaisesRegex(Blocked,"trust anchor"):
                        preflight.approved_baseline(dep,None,fixture.root,profile,"offline-engine")
                    self.assertEqual(preflight.approved_baseline(
                        dep,result["manifest_sha256"],fixture.root,profile,"offline-engine"),proposed)
                    with self.assertRaisesRegex(Blocked,"do not match this runtime"):
                        preflight.approved_baseline(dep,result["manifest_sha256"],fixture.root,profile,"other-engine")
                    alias=root/"alias"
                    alias.write_bytes(b"changed behind approved hard link")
                    with self.assertRaisesRegex(Blocked,"do not match this runtime"):
                        preflight.approved_baseline(dep,result["manifest_sha256"],fixture.root,profile,"offline-engine")
                    archived={"dependency_baseline_sha256":result["manifest_sha256"],
                              **{key:proposed[key] for key in ("profile","backend","runtime")}}
                    preflight.replay_approval(dep,archived)
                    with self.assertRaisesRegex(Invalid,"does not bind"):
                        preflight.replay_approval(dep,{**archived,"dependency_baseline_sha256":"0"*64})
                with self.assertRaises(Invalid):
                    preflight.approved_baseline(dep,result["manifest_sha256"],fixture.root,profile,"offline-engine")

    def test_process_launch_and_native_graph_require_the_same_anchored_program(self):
        from test_repair_7a4 import coherent_invocation

        class Images:
            cache="abcdef0123456789abcdef0123456789"

            def cached(self,path):
                return False

        with self.host() as (root,host):
            git=host/"git"
            alias=root/"unapproved-alias"
            os.link(git,alias)
            binding_dir=root/"graph"
            programs={str(git):binding.system_program(git)}
            attempt,stage,_=coherent_invocation(binding_dir,programs)
            approved=attempt["runtime_closure"]
            raw=(stage/"native-loader.log").read_text()
            native=read(stage/"native-loader.json")
            loaded=read(stage/"runtime-loaded.json")
            owned=read(stage/"nop-owned.json")
            shim=read(stage/"execution-binding.json")["shim"]
            files=read(stage/"approved-files.json")
            command=read(binding_dir/"nop-command.json")["argv"]
            def historical(graph=native, report=loaded, approval=approved):
                execution_graph.validate_graph(approval,files,owned,report,graph,raw,command=command,
                                               attempt_dir=stage,shim=shim,proof_origin=OFFLINE)
            historical()
            with self.assertRaisesRegex(Invalid,"unlinked regular"):
                native_loader.fingerprint(str(git),(host,),Images())
            with self.assertRaises(Invalid):
                native_loader.fingerprint(str(alias),(root,),Images(),system_programs=programs)
            self.assertEqual(native_loader.fingerprint(str(git),(),Images(),system_programs=programs)["system_program"],
                             programs[str(git)])
            for agent in ("oracle","nop"):
                write(root/(agent+"-runtime")/"native-loader.json",native)
                write(root/(agent+"-runtime")/"runtime-loaded.json",{"native_cache_uuid":Images.cache,"native_images":[]})
            with patch.object(native_loader,"DarwinImages",Images):
                preflight.verify_loaded_materials(root,programs)
            tampered=copy.deepcopy(native)
            tampered["pid_images"]["105"][str(git)].pop("system_program")
            with self.assertRaisesRegex(Invalid,"exact approved system executable"):
                historical(graph=tampered)
            tampered=copy.deepcopy(native)
            next(row for row in tampered["processes"] if row["role"]=="system")["argv"][0]=str(alias)
            with self.assertRaisesRegex(Invalid,"actual argv"):
                historical(graph=tampered)
            tampered=copy.deepcopy(approved)
            tampered["system_programs"][str(git)]["source"]["program"]="bash"
            with self.assertRaisesRegex(Invalid,"source and purpose"):
                historical(approval=tampered)
            class InertPopen:
                pid=999
                calls=[]

                def __init__(self,args,*pos,**kwargs):
                    self.calls.append(args)

                def poll(self):
                    return 0
            def process(pid):
                return {"pid":pid,"ppid":os.getpid(),"pgid":os.getpid(),"session":os.getpid(),"start":["linux_ticks",1]}
            with (patch.object(process_capture.subprocess,"Popen",InertPopen),
                  patch.object(process_capture,"process_identity",side_effect=process)):
                with process_capture.instrument(stage/"unapproved","harbor",
                                                approval={**approved,"system_programs":{}},outer_program=shim):
                    with self.assertRaisesRegex(Invalid,"Unapproved native subprocess"):
                        subprocess.Popen([str(git),"anonymous"])
                with process_capture.instrument(stage/"inert","harbor",approval=approved,outer_program=shim) as rows:
                    subprocess.Popen([str(git),"anonymous"])
                    for denied in (alias, root/"symbolic-alias"):
                        if not denied.exists():
                            denied.symlink_to(git)
                        with self.assertRaisesRegex(Invalid,"Unapproved native subprocess"):
                            subprocess.Popen([str(denied),"anonymous"])
                    self.assertEqual(InertPopen.calls,[[str(git),"anonymous"]])
                    self.assertEqual(rows[0]["program"],programs[str(git)])
            git.unlink()
            historical()
            with patch.object(native_loader,"DarwinImages",Images):
                with self.assertRaises(FileNotFoundError):
                    preflight.verify_loaded_materials(root,programs)


class PipCacheScope(unittest.TestCase):
    def test_all_actual_pip_commands_choose_the_runtime_cache_and_ignore_external_overrides(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve()
            tmp=root/".pip-tmp-test"
            tmp.mkdir()
            req=root/"requirements"
            outside=root.parent/"unapproved-cache"
            env={"HOME":"/untouched","PIP_CACHE_DIR":str(outside),"PIP_CONFIG_FILE":str(outside),
                 "TMPDIR":str(outside),"SOURCE_DATE_EPOCH":"123"}
            def run(argv,**kwargs):
                return subprocess.CompletedProcess(argv,0,
                    "  Using cached example-py3-none-any.whl (1 kB)\n"
                    "  Using cached metadata.whl.metadata\n"
                    "  Downloading another-py3-none-any.whl (2 kB)\n" if "download" in argv else None)
            with (patch.object(runtime.subprocess,"run",side_effect=run) as pip,
                  patch("sys.stdout",new_callable=io.StringIO)):
                report=runtime.install_packages(root,root/"venv/bin/python",[req],tmp,env)
            self.assertEqual(pip.call_count,3)
            self.assertEqual(report["download_stdout_cache_hits"],["example-py3-none-any.whl"])
            self.assertEqual(report["download_stdout_downloads"],["another-py3-none-any.whl"])
            for call,phase in zip(pip.call_args_list,("download","install","check")):
                argv=call.args[0]
                self.assertEqual(argv[argv.index("--cache-dir")+1:argv.index("--cache-dir")+3],
                                 [str(root/"pip-cache"),phase])
                self.assertIn("--isolated",argv)
                self.assertIn("--disable-pip-version-check",argv)
                self.assertEqual(call.kwargs["env"],{"HOME":"/untouched","PIP_CONFIG_FILE":os.devnull,
                    **{key:str(tmp) for key in ("TMPDIR","TMP","TEMP")}})
            shutil.rmtree(root/"pip-cache")
            (root/"pip-cache").symlink_to(outside,target_is_directory=True)
            with patch.object(runtime.subprocess,"run") as pip, self.assertRaisesRegex(Invalid,"real directory"):
                runtime.install_packages(root,root/"venv/bin/python",[req],tmp,env)
            pip.assert_not_called()
