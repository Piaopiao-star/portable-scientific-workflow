"""Mac cross-owner inspection of actual sealed learner, solution and verifier files."""
from inspect import getsource
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from uuid import uuid4

from portable.delivery import (ARCHIVE, copy_original, deliver, export_task, manifest_inventory,
                               roots, safe_target, taxonomy_permissions, verify_archive, verify_export)
from portable.images import LABEL, docker, finish_audit_container, reserve_audit_container
from portable.evidence_origin import current, require_origin
from portable.integrity import Invalid, identity, inventory, read, sha, verify, write
from portable.task_modes import task_modes
from portable.workflow import check_seal

STAGING_TMPFS = "/stage:rw,exec,nosuid,nodev,mode=0755"
VIEW_ENTRIES = {"learner":"","reference":"solution/solve.sh","verifier":"tests/test.sh"}
READER = {"uid":1000,"euid":1000,"gid":1000,"egid":1000,"groups":[1000]}


def effective_mount(lines, flags, has_entry):
    """Verify the two isolated mounts and the reader's Linux statvfs flags."""
    if not isinstance(lines,list) or len(lines)!=2:
        raise ValueError("expected exactly /stage and /visible, without overlapping mounts")
    mounts={}
    ids=set()
    for line in lines:
        if not isinstance(line,str) or len(line)>4096 or "\n" in line or "\r" in line:
            raise ValueError("invalid scoped mountinfo original")
        fields=line.split()
        separator=fields.index("-")
        target=fields[4] if separator>=6 and len(fields)==separator+4 else None
        if (target not in ("/stage","/visible") or target in mounts or not all(x.isdecimal() for x in fields[:2])
                or fields[0] in ids or len(fields[2].split(":"))!=2
                or not all(x.isdecimal() for x in fields[2].split(":"))):
            raise ValueError("invalid or duplicate mountpoint")
        ids.add(fields[0])
        mounts[target]=(fields[3],fields[separator+1],set(fields[5].split(",")))
    root,kind,options=mounts["/stage"]
    if (root!="/" or kind!="tmpfs" or not {"rw","nosuid","nodev"}<=options
            or options&{"ro","noexec","suid","dev"}):
        raise ValueError("staging is not writable executable nosuid/nodev tmpfs")
    visible=mounts["/visible"][2]
    if "ro" not in visible or "rw" in visible:
        raise ValueError("visible mount is not read-only")
    names={"stage","view","visible"}|({"entry"} if has_entry else set())
    if (not isinstance(flags,dict) or set(flags)!=names
            or any(type(value) is not int or value<0 for value in flags.values())):
        raise ValueError("missing Linux statvfs flags")
    # Linux ST_RDONLY, ST_NOSUID, ST_NODEV and ST_NOEXEC, independent of verifier OS.
    if any(flags[key]&0xf!=0x6 for key in names-{"visible"}) or flags["visible"]&1!=1:
        raise ValueError("effective statvfs flags contradict the staging or visible mount")
    return {"stage":"exec,nosuid,nodev,rw","visible":"ro"}


def verify_mode_observations(rows, view, entry):
    masks={"0o22","0o27","0o77"}
    if not isinstance(rows,list) or len(rows)!=3:
        raise Invalid("Missing actual three-umask mode observations")
    for row in rows:
        if not isinstance(row,dict) or row.get("umask") not in masks or row.get("reader")!=READER:
            raise Invalid("Invalid reader identity or umask in mode observations")
        masks.remove(row["umask"])
        observation=row.get("mount")
        labels={"stage":"/stage","view":"/stage/"+row["umask"],"visible":"/visible"}
        if entry:
            labels["entry"]=labels["view"]+"/"+entry
        if row.get("view")!=view or row.get("entry")!=entry or not isinstance(observation,dict):
            raise Invalid("Mode observations belong to another view or lack effective mount evidence")
        if set(observation)!={"paths","mountinfo","statvfs","effective"} or observation["paths"]!=labels:
            raise Invalid("Mode mount evidence does not bind the actual staged paths")
        try:
            parsed=effective_mount(observation["mountinfo"],observation["statvfs"],bool(entry))
        except ValueError as error:
            raise Invalid(f"Invalid mode mount evidence: {error}") from error
        if parsed!=observation["effective"]:
            raise Invalid("Parsed mode mount evidence contradicts the original observations")


MODE_CHECK = getsource(effective_mount) + r"""
import hashlib, json, os, shutil, stat, subprocess, sys
from pathlib import Path

entries, root, entry, view, visible = json.loads(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4], Path(sys.argv[5])
reader = {"uid":os.getuid(),"euid":os.geteuid(),"gid":os.getgid(),"egid":os.getegid(),"groups":os.getgroups()}
content_hash = None

def observe_mount():
    paths = {"stage":root.parent,"view":root,"visible":visible}
    labels = {"stage":"/stage","view":"/stage/"+root.name,"visible":"/visible"}
    if entry:
        paths["entry"] = root / entry
        labels["entry"] = labels["view"]+"/"+entry
    rows = []
    flags = {}
    evidence = {"paths":labels,"mountinfo":rows,"statvfs":flags}
    try:
        with Path("/proc/self/mountinfo").open(encoding="utf-8") as original:
            for line in original:
                fields = line.split()
                if len(fields)>4 and (fields[4] in ("/stage","/visible")
                        or fields[4].startswith(("/stage/","/visible/"))):
                    rows.append(line.rstrip("\n")[:4097])
                    if len(rows)>2:
                        raise ValueError("unexpected nested or duplicate mode mounts")
        for key, path in paths.items():
            if path.resolve(strict=True)!=path:
                raise ValueError("mode observation resolved outside its exact path")
            flags[key] = os.statvfs(path).f_flag
        evidence["effective"] = effective_mount(rows,flags,bool(entry))
    except OSError as error:
        evidence["error"] = {"type":type(error).__name__,"errno":error.errno}
    except ValueError as error:
        evidence["error"] = {"type":type(error).__name__,"reason":str(error)}
    return evidence

def metadata(path):
    try:
        st = path.lstat()
        return {"mode": oct(stat.S_IMODE(st.st_mode)), "uid": st.st_uid, "gid": st.st_gid,
                "type": "directory" if stat.S_ISDIR(st.st_mode) else "regular" if stat.S_ISREG(st.st_mode) else "other"}
    except OSError as error:
        return {"type":type(error).__name__,"errno":error.errno}

def mount_flags(path):
    try:
        flags = os.statvfs(path).f_flag
    except OSError as error:
        return {"type":type(error).__name__,"errno":error.errno}
    return {"flags": flags, **{flag: bool(flags & getattr(os, flag)) if hasattr(os, flag) else None
                              for flag in ("ST_NOEXEC", "ST_NOSUID", "ST_NODEV", "ST_RDONLY")}}

def diagnose(check, path, **observed):
    mount = observed.pop("mount", None)
    source, role = view.split("-", 1)
    row = {"check":check,"view":view,"source":source,"role":role,"entry":entry,"path":path.relative_to(root).as_posix(),"umask":root.name,
           "reader":reader,"actual":metadata(path),"observed":observed,"content_sha256":content_hash,
           "mount_flags":mount_flags(path),"mount":mount if mount is not None else observe_mount()}
    ancestors = []
    for parent in path.parents:
        if parent == root.parent:
            ancestors.append({"path": "/stage", **metadata(parent),
                              "search": os.access(parent, os.X_OK)})
            break
        ancestors.append({"path": parent.relative_to(root).as_posix(), **metadata(parent),
                          "search": os.access(parent, os.X_OK)})
    row["ancestors"] = ancestors
    print("PORTABLE_MODE_CHECK " + json.dumps(row, sort_keys=True), file=sys.stderr)
    raise SystemExit(1)

def node(path):
    try:
        return path.lstat()
    except OSError as error:
        diagnose("stat", path, error_type=type(error).__name__,errno=error.errno)

def require_access(path):
    if not os.access(path, os.R_OK | os.X_OK):
        # os.access returns a boolean. Only syscalls that raise give an errno.
        diagnose("read_and_execute_access", path, read=os.access(path, os.R_OK),
                 execute_or_search=os.access(path, os.X_OK), combined=False, errno=None)

if reader != {"uid":1000,"euid":1000,"gid":1000,"egid":1000,"groups":[1000]}:
    diagnose("reader_identity", root)
root_node = node(root)
if root_node.st_uid != 0 or not stat.S_ISDIR(root_node.st_mode):
    diagnose("root_owner_or_type",root,expected_uid=0,expected_type="directory")
require_access(root)
for name,row in entries.items():
    p = root / name
    content_hash = None
    mode = 0o755 if row["type"] == "directory" or row.get("executable") else 0o644
    st = node(p)
    valid_type = stat.S_ISDIR(st.st_mode) if row["type"] == "directory" else stat.S_ISREG(st.st_mode)
    if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != mode or not valid_type:
        diagnose("owner_mode_or_type",p,expected_uid=0,expected_mode=oct(mode),expected_type=row["type"])
    if row["type"] == "directory":
        require_access(p)
    else:
        try:
            with p.open("rb") as f:
                content_hash = hashlib.file_digest(f, "sha256").hexdigest()
        except OSError as error:
            diagnose("read_file",p,error_type=type(error).__name__,errno=error.errno)
        if content_hash != row["sha256"]:
            diagnose("file_digest", p)
        if row.get("executable"):
            require_access(p)
mount = observe_mount()
if "effective" not in mount:
    content_hash = None
    diagnose("effective_mount",root,mount=mount)
assert shutil.which("python3") and shutil.which("bash")
if entry:
    script = root / entry
    assert script.open("rb").readline().startswith(b"#!")
    subprocess.run(["bash", "-n", str(script)], check=True)
print(json.dumps({"view":view,"entry":entry,"reader":reader,"mount":mount}))
"""

PROBE = r"""
import json, os, shutil, stat, subprocess, sys
from pathlib import Path

manifest = json.loads(sys.argv[1])
paths = manifest["entries"]

def learner_identity():
    os.setgroups([1000])
    os.setgid(1000)
    os.setuid(1000)
""" + "CHECK = " + repr(MODE_CHECK) + r"""
def enforce(root, visible):
    return subprocess.run([sys.executable, "-I", "-c", CHECK, json.dumps(paths), str(root), manifest["entry"],
                           manifest["view"], str(visible)],
                          preexec_fn=learner_identity, capture_output=True, text=True, timeout=90)

def probe_views(visible, staging):
    results = []
    for mask in (0o022, 0o027, 0o077):
        os.umask(mask)
        stage = staging / oct(mask)
        shutil.copytree(visible, stage)
        good = enforce(stage, visible)
        if good.returncode:
            sys.stdout.write(good.stdout)
            sys.stderr.write(good.stderr)
            raise SystemExit(good.returncode)
        negative = []
        for path, mode in manifest["negative"]:
            target = stage / path
            original = stat.S_IMODE(target.stat().st_mode)
            target.chmod(mode)
            denied = enforce(stage, visible)
            target.chmod(original)
            assert denied.returncode != 0
            negative.append({"path":path,"mode":oct(mode),"exit":denied.returncode})
        results.append({"stage_uid":stage.stat().st_uid,"reader_uid":1000,"reader_gid":1000,
                        "umask":oct(mask),"files_checked":len(paths),"negative_controls":negative,
                        **json.loads(good.stdout)})
        shutil.rmtree(stage)
    return results

if __name__ == "__main__":
    print(json.dumps(probe_views(Path("/visible"), Path("/stage"))))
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
            "--mount", f"type=bind,src={source},dst=/visible,readonly", "--tmpfs", STAGING_TMPFS,
            "--entrypoint", "/usr/local/bin/python3", image_id, "-I", "-c", PROBE, json.dumps(view)]


def save_failed_streams(destination, error):
    # Scoped bootstrap commands already preserve both raw streams in the ledger.
    for name, data in (("stdout.bin",error.stdout),("stderr.bin",error.stderr)):
        if data is not None:
            try:
                fd=os.open(destination/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,"wb") as stream:
                    stream.write(data)
            except BaseException as storage:
                error.add_note(f"Mode failure {name} separately failed: {storage}")


def inspect_view(source, destination, build, view):
    destination.mkdir(mode=0o700)
    token = "modes-" + uuid4().hex
    label = LABEL + "=" + token
    view = {**view,"view":source.name}
    argv = mode_argv(source,token,build["image_id"],view)
    primary=None
    reserve_audit_container(label,"portable-"+token)
    try:
        result = docker(*argv, capture_output=True)
        rows=json.loads(result.stdout)
        verify_mode_observations(rows,source.name,view["entry"])
        write(destination / "RESULT.json", {"scope": "actual entry bytes, interpreter and syntax; no scientific execution",
              "results": rows, "view_sha256": identity(view), "image_id": build["image_id"],
              "entry_sha256": view["entries"][view["entry"]]["sha256"] if view["entry"] else None})
    except BaseException as error:
        primary=error
        if isinstance(error,subprocess.CalledProcessError):
            save_failed_streams(destination,error)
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
            entry=VIEW_ENTRIES[role]
            verify_mode_observations(receipt["results"],view.name,entry)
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
