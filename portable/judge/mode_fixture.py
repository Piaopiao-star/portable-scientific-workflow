"""Mac-only root staging probe. The effective reader is UID/GID 1000."""
import json
import re
from uuid import uuid4

from portable.images import LABEL, docker
from portable.integrity import Invalid, write
from portable.task_modes import task_modes

PROBE = r"""
import json, os, shutil, subprocess, sys
from pathlib import Path

def learner_identity():
    os.setgroups([1000])
    os.setgid(1000)
    os.setuid(1000)

def enforce(path):
    code = ("from pathlib import Path; import os,sys; root=Path(sys.argv[1]); "
            "assert os.getuid()==os.getgid()==1000; "
            "assert os.access(root/'data',os.X_OK); "
            "assert os.access(root/'solve.sh',os.R_OK|os.X_OK); "
            "assert os.access(root/'test.sh',os.R_OK|os.X_OK); "
            "assert all(os.access(p,os.R_OK|os.X_OK if p.is_dir() else os.R_OK) for p in (root/'data').rglob('*')); "
            "assert (root/'data/input/manifest.json').open('rb').read(1); "
            "from subprocess import run; "
            "assert all(run([str(root/name)],check=False).returncode==0 for name in ('solve.sh','test.sh')); "
            "print(os.getuid(),os.getgid())")
    return subprocess.run([sys.executable, "-I", "-c", code, str(path)], preexec_fn=learner_identity,
                          capture_output=True, text=True)

results = []
for mask in (0o022, 0o027, 0o077):
    os.umask(mask)
    stage = Path("/stage") / oct(mask)
    stage.mkdir()
    stage.chmod(0o755)
    shutil.copytree(Path("/visible"), stage / "data")
    for filename in ("solve.sh", "test.sh"):
        path = stage / filename
        path.write_text("#!/bin/sh\nexit 0\n")
        path.chmod(0o755)
    assert stage.stat().st_uid == 0
    good = enforce(stage)
    assert good.returncode == 0, good.stderr
    negative = []
    for path, mode in (("data/input/manifest.json",0o640),("solve.sh",0o750),("data",0o750)):
        target = stage / path
        original = target.stat().st_mode & 0o777
        target.chmod(mode)
        denied = enforce(stage)
        target.chmod(original)
        assert denied.returncode != 0
        negative.append({"path":path,"mode":oct(mode),"exit":denied.returncode})
    results.append({"staging_uid":stage.stat().st_uid,"effective_reader":good.stdout.strip(),
                    "umask":oct(mask),"negative_controls":negative})
    shutil.rmtree(stage)
print(json.dumps(results))
"""


def root_stage(task, destination, build):
    task_modes(task)
    destination.mkdir(mode=0o700)
    token = "modes-" + uuid4().hex
    label = LABEL + "=" + token
    source = task / "environment/public"
    if any(ch in str(source) for ch in ",\r\n"):
        raise Invalid("cannot bind a noncanonical fixture path")
    argv = ["run", "--name", "portable-" + token, "--label", label, "--pull", "never", "--platform", "linux/arm64",
            "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL", "--cap-add", "SETUID",
            "--cap-add", "SETGID", "--cpus", "2", "--memory", "2g", "--memory-swap", "2g",
            "--mount", f"type=bind,src={source},dst=/visible,readonly", "--tmpfs", "/stage:rw,nosuid,nodev,mode=0755",
            "--entrypoint", "/usr/local/bin/python3", build["image_id"], "-I", "-c", PROBE]
    try:
        result = docker(*argv, text=True, capture_output=True)
        rows = json.loads(result.stdout)
        write(destination / "RESULT.json", {"status": "passed", "argv": argv, "results": rows,
              "profile": build["profile"], "image_id": build["image_id"], "solver_root": False,
              "scope": "same-run public tree and synthetic entrypoints in a trusted mode fixture"})
    finally:
        ids = docker("ps", "-aq", "--no-trunc", "--filter", "label=" + label,
                     capture_output=True, text=True).stdout.split()
        for cid in ids:
            if not re.fullmatch("[a-f0-9]{64}", cid):
                raise Invalid("unexpected mode fixture cleanup ID")
            docker("rm", "-f", cid, capture_output=True)
        residual = docker("ps", "-aq", "--no-trunc", "--filter", "label=" + label,
                          capture_output=True, text=True).stdout.split()
        write(destination / "cleanup.json", {"removed_ids": ids, "residual_ids": residual})
        if residual:
            raise Invalid("mode fixture container cleanup is incomplete")
    return rows
