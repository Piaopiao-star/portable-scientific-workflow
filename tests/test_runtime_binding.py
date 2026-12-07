"""Installed wheel entry-point provenance and the bootstrap pip write scope."""
import base64
import csv
import hashlib
import io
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

from portable import execution_graph, images, runtime, runtime_binding as binding
from portable.integrity import Blocked, Invalid, identity, read, sha, write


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
