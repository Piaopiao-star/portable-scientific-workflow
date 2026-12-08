"""Mac cross-owner inspection of actual sealed learner, solution and verifier files."""
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from uuid import uuid4

from portable.delivery import (ARCHIVE, copy_original, deliver, export_task, manifest_inventory,
                               roots, safe_target, taxonomy_permissions, verify_archive, verify_export)
from portable.images import LABEL, docker, finish_audit_container, reserve_audit_container
from portable.evidence_origin import current, require_origin
from portable.integrity import Invalid, identity, inventory, read, sha, verify, write
from portable.task_modes import task_modes
from portable.workflow import check_seal

PROBE = r"""
import hashlib, json, os, shutil, stat, subprocess, sys
from pathlib import Path

manifest = json.loads(sys.argv[1])
paths = manifest["entries"]

def learner_identity():
    os.setgroups([1000])
    os.setgid(1000)
    os.setuid(1000)

CHECK = '''
import hashlib, os, shutil, stat, subprocess, sys
from pathlib import Path
import json
entries, root, entry = json.loads(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
assert os.getuid() == os.getgid() == 1000 and os.getgroups() == [1000]
assert root.stat().st_uid == 0 and os.access(root, os.R_OK | os.X_OK)
for name,row in entries.items():
    p = root / name
    mode = 0o755 if row["type"] == "directory" or row.get("executable") else 0o644
    assert p.stat().st_uid == 0 and stat.S_IMODE(p.stat().st_mode) == mode
    if row["type"] == "directory":
        assert os.access(p, os.R_OK | os.X_OK)
    else:
        with p.open("rb") as f:
            assert hashlib.file_digest(f,"sha256").hexdigest() == row["sha256"]
        if row.get("executable"):
            assert os.access(p, os.R_OK | os.X_OK)
assert shutil.which("python3") and shutil.which("bash")
if entry:
    script = root / entry
    assert script.open("rb").readline().startswith(b"#!")
    subprocess.run(["bash", "-n", str(script)], check=True)
'''
def enforce(root):
    return subprocess.run([sys.executable, "-I", "-c", CHECK, json.dumps(paths), str(root), manifest["entry"]],
                          preexec_fn=learner_identity, capture_output=True, text=True, timeout=90)

results = []
for mask in (0o022, 0o027, 0o077):
    os.umask(mask)
    stage = Path("/stage") / oct(mask)
    shutil.copytree("/visible", stage)
    good = enforce(stage)
    assert good.returncode == 0, good.stderr
    negative = []
    for path, mode in manifest["negative"]:
        target = stage / path
        original = stat.S_IMODE(target.stat().st_mode)
        target.chmod(mode)
        denied = enforce(stage)
        target.chmod(original)
        assert denied.returncode != 0
        negative.append({"path":path,"mode":oct(mode),"exit":denied.returncode})
    results.append({"stage_uid":stage.stat().st_uid,"reader_uid":1000,"reader_gid":1000,
                    "umask":oct(mask),"files_checked":len(paths),"negative_controls":negative})
    shutil.rmtree(stage)
print(json.dumps(results))
"""


def make_view(task, destination, role):
    destination.mkdir(mode=0o755)
    destination.chmod(0o755)
    if role == "learner":
        shutil.copytree(task / "environment/public", destination / "public")
        shutil.copy2(task / "instruction.md", destination / "instruction.md")
        entry, anchor, intermediate = "", "instruction.md", "public"
    else:
        folder, basename = ("solution", "solve.sh") if role == "reference" else ("tests", "test.sh")
        shutil.copytree(task / folder, destination / folder)
        if role == "reference":
            shutil.copytree(task / "environment/public", destination / "public")
        entry, intermediate = f"{folder}/{basename}", folder
        # Every actual entry has a separate non-entry control with original bytes.
        shutil.copy2(task / "task.toml", destination / "task.toml")
        anchor = "task.toml"
    entries = inventory(destination)
    negative = [(anchor, 0o640), (intermediate, 0o750)]
    if entry:
        negative.append((entry, 0o750))
    return {"entries": entries, "entry": entry, "negative": negative}


def mode_argv(source, token, image_id, view):
    label = LABEL + "=" + token
    if any(ch in str(source) for ch in ",\r\n"):
        raise Invalid("cannot bind a noncanonical fixture path")
    return ["run", "--name", "portable-" + token, "--label", label, "--pull", "never", "--platform", "linux/arm64",
            "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL", "--cap-add", "SETUID",
            "--cap-add", "SETGID", "--cpus", "2", "--memory", "2g", "--memory-swap", "2g",
            "--mount", f"type=bind,src={source},dst=/visible,readonly", "--tmpfs", "/stage:rw,nosuid,nodev,mode=0755",
            "--entrypoint", "/usr/local/bin/python3", image_id, "-I", "-c", PROBE, json.dumps(view)]


def inspect_view(source, destination, build, view):
    destination.mkdir(mode=0o700)
    token = "modes-" + uuid4().hex
    label = LABEL + "=" + token
    argv = mode_argv(source,token,build["image_id"],view)
    primary=None
    reserve_audit_container(label,"portable-"+token)
    try:
        result = docker(*argv, text=True, capture_output=True)
        write(destination / "RESULT.json", {"scope": "actual entry bytes, interpreter and syntax; no scientific execution",
              "results": json.loads(result.stdout), "view_sha256": identity(view), "image_id": build["image_id"],
              "entry_sha256": view["entries"][view["entry"]]["sha256"] if view["entry"] else None})
    except BaseException as error:
        primary=error
        raise
    finally:
        finish_audit_container(destination,label,None,primary)


MODE_ARCHIVE_KIND="fixed_canary_mode_archive_v1"


def mode_archive_record(task_path,seal,preparation,entries,*,origin):
    return {"kind":MODE_ARCHIVE_KIND,"task_path":task_path.as_posix(),"task_identity":seal["task_identity"],
            "source":seal["source"],"preparation_sha256":preparation,"execution_origin":origin,"members":entries}


def archive_entries(destination):
    import stat

    return {name:{**row,"mode":stat.S_IMODE((destination/name).lstat().st_mode)}
            for name,row in manifest_inventory(destination).items() if name!=ARCHIVE}


def build_mode_archive(run,task,seal,destination,preparation):
    from portable.preflight import internal_preparation, verify_preparation

    if internal_preparation(run,seal)!=preparation:
        raise Invalid("Only the active fixed canary may build an internal mode archive")
    boot,record,expected=preparation
    verify_preparation(boot,task,seal,record,expected=expected)
    destination=safe_target(destination,run)
    destination.mkdir(mode=0o700)
    task_path=roots(task,seal)
    copy_original(run,task,destination,destination/task_path,{})
    taxonomy_permissions(destination,destination/task_path,prepare=True)
    write(destination/ARCHIVE,mode_archive_record(task_path,seal,expected,archive_entries(destination),origin=current()))
    return sha(destination/ARCHIVE)


def verify_mode_archive(destination,seal,preparation,expected,*,origin):
    from portable.integrity import path_key

    manifest=destination/ARCHIVE
    if sha(manifest)!=expected:
        raise Invalid("Internal mode archive differs from its recorded original")
    row=read(manifest)
    require_origin(origin,row)
    task_path=Path(path_key(row["task_path"]))
    task=destination/task_path
    if (task_path!=roots(task,seal)
            or row!=mode_archive_record(task_path,seal,preparation,archive_entries(destination),origin=origin)):
        raise Invalid("Invalid fixed-canary mode archive structure or preparation binding")
    allowed={task_path.as_posix(),*(path.as_posix() for path in task_path.parents if path!=Path(".")),
             *((task_path/name).as_posix() for name in seal["task"])}
    if set(row["members"])!=allowed:
        raise Invalid("Internal mode archive contains non-task files")
    taxonomy_permissions(destination,task)
    verify(task,seal["task"])
    return task


def root_stage(task, destination, build):
    run = task.parent.parent
    frozen, seal = check_seal(run)
    if frozen != task or build["task_identity"] != seal["task_identity"]:
        raise Invalid("mode fixture requires the actual frozen task behind this audited build")
    destination.mkdir(mode=0o700)
    with TemporaryDirectory(dir=run.parent, prefix=".portable-mode-") as temporary:
        root = Path(temporary)
        exported = export_task(run, root / "export")
        export_view = Path(exported["task_root"])
        if sha(root / "export/export-manifest.json") != exported["manifest_sha256"]:
            raise Invalid("export differs from the controller-issued external digest")
        verify_export(export_view)
        from portable.preflight import internal_preparation

        preparation=internal_preparation(run,seal)
        if preparation is not None:
            archive=destination/"canary-mode-archive"
            digest=build_mode_archive(run,task,seal,archive,preparation)
            recovered=verify_mode_archive(archive,seal,preparation[2],digest,origin=current())
        else:
            state=read(run/"state.json") if (run/"state.json").is_file() else None
            packaged=deliver(run,state,root/"archive")
            digest=packaged["manifest_sha256"]
            verify_archive(root/"archive",digest)
            recovered=root/"archive"/read(root/"archive/archive-manifest.json")["task_path"]
        for view_name, source in (("frozen", task), ("export", export_view), ("archive", recovered)):
            verify(source, seal["task"])
            task_modes(source, seal["task"])
            for role in ("learner", "reference", "verifier"):
                view = root / (view_name + "-" + role)
                manifest = make_view(source, view, role)
                inspect_view(view, destination / view.name, build, manifest)
        result = {"status": "passed", "task_identity": seal["task_identity"], "source": seal["source"],
                  "image_id":build["image_id"], "execution_origin":current(),
                  "export_manifest_sha256": exported["manifest_sha256"], "archive_manifest_sha256": digest,
                  "actual_science_entry_execution": "separate native Harbor Oracle/verifier observations required"}
        if preparation is not None:
            result["bootstrap_preparation"]=preparation[2]
        write(destination / "RESULT.json", result)
        return result


def verify_modes(root,seal,build,*,preparation=None):
    from portable.evidence_origin import require_origin

    report=read(root/"RESULT.json")
    require_origin(build["execution_origin"],report)
    if (report.get("bootstrap_preparation")!=preparation
            or report["status"]!="passed" or report["task_identity"]!=seal["task_identity"]
            or report["source"]!=seal["source"] or report["image_id"]!=build["image_id"]):
        raise Invalid("Nonroot mode preflight used a different frozen target, image or preparation purpose")
    if preparation is not None:
        verify_mode_archive(root/"canary-mode-archive",seal,preparation,report["archive_manifest_sha256"],
                            origin=build["execution_origin"])
    for source in ("frozen","export","archive"):
        for role in ("learner","reference","verifier"):
            view=root/f"{source}-{role}"
            receipt=read(view/"RESULT.json")
            cleanup=read(view/"cleanup.json")
            if (receipt["image_id"]!=build["image_id"] or cleanup["residual_ids"]!=[]
                    or {row["umask"] for row in receipt["results"]}!={"0o22","0o27","0o77"}
                    or len(receipt["results"])!=3):
                raise Invalid("Missing actual three-umask result or precise cleanup")
            paths={"learner":"environment/public","reference":"solution","verifier":"tests"}
            from portable.integrity import subtree
            count=len(subtree(seal["task"],paths[role]))+1
            if role=="reference":
                count+=len(subtree(seal["task"],"environment/public"))+2
            else:
                count+=1  # Intermediate directory.
            if any((row["stage_uid"],row["reader_uid"],row["reader_gid"],row["files_checked"])!=(0,1000,1000,count)
                    or sorted(x["mode"] for x in row["negative_controls"])!=
                        (["0o640","0o750"] if role=="learner" else ["0o640","0o750","0o750"])
                    or any(type(x["exit"])!=int or x["exit"]==0 for x in row["negative_controls"])
                    for row in receipt["results"]):
                raise Invalid("Mode result did not exercise the declared nonroot reads, traversal and entrypoints")
