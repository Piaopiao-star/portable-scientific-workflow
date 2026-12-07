"""M2 recovery controls through the real observer and owned cleanup consumer."""
import os
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from portable import harbor_observer, recovery, stage_ledger
from portable.evidence_origin import OFFLINE, offline_io
from portable.integrity import Blocked, Invalid, identity, read


def witness(pid, ppid, pgid=None, stamp=None):
    group=pgid if pgid is not None else pid
    return {"pid":pid,"ppid":ppid,"pgid":group,"session":group,
            "start":["darwin_timeval",100,stamp if stamp is not None else pid]}


class RecoveryTests(unittest.TestCase):
    def test_frozen_capability_qualifies_actual_owned_cleanup_despite_work_failure(self):
        for fault in (None,"helper_bytes","resolution","endpoint","engine","loader","old_owner","foreign_label"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as folder, offline_io():
                root=Path(folder).resolve()
                docker=str(root/"docker")
                controller=witness(os.getpid(),2)
                owner=witness(controller["pid"]+1,controller["pid"])
                endpoint={"address":"unix:///test/run.sock","resolved":"/test/run.sock","device":1,"inode":2}
                env={"HOME":str(root),"PATH":str(root),"DOCKER_HOST":endpoint["address"]}
                keys={recovery.PS:"a"*64,docker:"b"*64,"/approved/runtime/python":"c"*64}
                owner_program={"path":"/approved/runtime/python","sha256":"c"*64}
                daemon="anonymous-engine"
                known={}
                frozen={"policy":recovery.POLICY,"engine":daemon,"endpoint":endpoint,"env":env,
                        "owner_program":owner_program,"cache":"d"*32,"libproc":recovery.LIBPROC,
                        "ps":{"path":recovery.PS,"sha256":keys[recovery.PS],"loader":recovery.DYLD,"imports":[recovery.LIBPROC]},
                        "docker":{"path":docker,"sha256":keys[docker],"loader":recovery.DYLD,"imports":[recovery.LIBPROC]}}
                attempt={"run_id":"run-one","execution_origin":OFFLINE,"docker_engine_id":daemon,
                         "runtime_closure":{"engine":daemon,"owner_program":owner_program,
                              "native_cache":{"uuid":frozen["cache"]},
                              "programs":{"docker":{"path":docker,"sha256":keys[docker]}},"recovery":frozen}}
                stage=root/"trial-runtime"
                stage.mkdir()
                job=root/"jobs/nop"
                (job/"KnownTask").mkdir(parents=True)
                cx={"fault":None,"actions":[],"removed":False}
                container="1"*64
                project="knowntask__env"
                class Darwin:
                    cache="d"*32
                    def cached(self,path):
                        return path==recovery.LIBPROC and cx["fault"]!="loader"
                def pid_probe(pid):
                    if pid==controller["pid"]:
                        return controller
                    if pid==owner["pid"]:
                        return {**owner,"start":["darwin_timeval",101,0]} if cx["fault"]=="old_owner" else owner
                    return known[pid]
                def executable(name):
                    name=os.fspath(name)
                    if name==os.fspath(recovery.sys.executable):
                        return owner_program
                    if name==docker and cx["fault"]=="helper_bytes":
                        return {"path":name,"sha256":"e"*64}
                    if name not in keys:
                        return {"path":name,"sha256":"0"*64}
                    return {"path":name,"sha256":keys[name]}
                class Pipe:
                    def close(self):
                        pass
                class Owned:
                    stdin=Pipe()
                    def wait(self,timeout):
                        return 0
                class Helper:
                    def __init__(self,argv,**_):
                        cx["actions"].append(argv)
                        self.args=argv
                        self.pid=owner["pid"]+10+len(cx["actions"])
                        self.returncode=0
                        known[self.pid]=witness(self.pid,controller["pid"])
                    def communicate(self,timeout):
                        if self.args[0]==docker and "info" in self.args:
                            return ("foreign-engine" if cx["fault"]=="engine" else daemon),""
                        if self.args[0]==docker and self.args[3:5]==["ps","-aq"]:
                            return (container if not cx["removed"] and self.args[-1].endswith("="+project) else ""),""
                        if self.args[0]==docker and self.args[3:5]==["container","inspect"]:
                            label="other-run" if cx["fault"]=="foreign_label" else project
                            return json.dumps({"Config":{"Labels":{"com.docker.compose.project":label}}}),""
                        if self.args[0]==docker and self.args[3:5]==["container","rm"]:
                            cx["removed"]=True
                            return container,""
                        return "",""
                    def __enter__(self):
                        return self
                    def __exit__(self,*_):
                        return False
                class Connection:
                    sock=type("Socket",(),{"settimeout":lambda *_:None,"shutdown":lambda *_:None})()
                    def request(self,method,path):
                        assert method=="GET" and path.startswith("/events?")
                    def getresponse(self):
                        return type("Response",(),{"status":200,"readline":lambda *_:b""})()
                    def close(self):
                        pass
                with (patch.dict(os.environ,env,clear=True),
                      patch("portable.runtime_binding.executable",side_effect=executable),
                      patch("portable.native_loader.DarwinImages",Darwin),
                      patch.object(recovery,"macho_loader",return_value={"loader":recovery.DYLD,"imports":[recovery.LIBPROC]}),
                      patch.object(recovery,"endpoint_info",side_effect=lambda _: {**endpoint,"inode":3} if cx["fault"]=="endpoint" else endpoint),
                      patch.object(recovery.shutil,"which",side_effect=lambda *_a,**_k: "/wrong/docker" if cx["fault"]=="resolution" else docker),
                      patch.object(stage_ledger,"process_identity",side_effect=pid_probe),
                      patch.object(subprocess,"Popen",Helper),
                      patch.object(harbor_observer,"DockerEventConnection",return_value=Connection())):
                    with self.assertRaisesRegex(Blocked,"Missing qualified"):
                        with harbor_observer.observe(job,stage,env,subject=attempt,task=None):
                            self.fail("Missing capability opened the Engine")
                    capability=recovery.qualify(attempt,stage,env)
                    self.assertEqual(cx["actions"],[])
                    with self.assertRaisesRegex(Blocked,"another attempt"):
                        with harbor_observer.observe(job,stage,env,subject={**attempt,"run_id":"foreign"},task=None,recovery=capability):
                            self.fail("Wrong run opened the Engine")
                    capability.bind_owner(owner)
                    with self.assertRaisesRegex(Invalid,"already|newly"):
                        capability.bind_owner(owner)
                    with self.assertRaisesRegex(Blocked,"complete Harbor proof"):
                        with harbor_observer.observe(job,stage,env,subject=attempt,task=None,recovery=capability):
                            cx["fault"]=fault
                            # A missing work proof is deliberately independent from recovery.
                            if fault=="old_owner":
                                self.assertFalse(stage_ledger.drain(Owned(),owner,recovery=capability)["confirmed"])
                            cx["fault"]=fault if fault!="old_owner" else None
                            raise Blocked("complete Harbor proof unavailable")
                    proof=read(stage/"native-cleanup.json")
                    engine_supported=fault in (None,"old_owner")
                    self.assertEqual(proof["confirmed"],engine_supported)
                    if not engine_supported:
                        self.assertTrue(proof["errors"])
                        self.assertFalse(cx["removed"])
                    args=cx["actions"]
                    if fault in {"helper_bytes","resolution","endpoint","loader"}:
                        self.assertEqual(len(args),1,args)
                    if fault=="engine":
                        self.assertEqual(len(args),2,args)
                    if fault is None:
                        self.assertEqual(proof["removed"],[{"kind":"container","id":container,"project":project}])
                        cleanup=stage_ledger.drain(Owned(),owner,recovery=capability)
                        self.assertTrue(cleanup["confirmed"])
                        self.assertTrue(any(argv[0]==recovery.PS for argv in cx["actions"]))
                        self.assertTrue(all(argv[1:3]==["--host",endpoint["address"]]
                                            for argv in cx["actions"] if argv[0]==docker))
                        with self.assertRaisesRegex(Invalid,"outside this trial"):
                            capability.docker(("container","rm","-f","a"*64),cleanup=True)
                        capability.finish(stage/"recovery-actions.json",owner=owner,engine=proof)
                        record={"owner":owner,"recovery_scope_sha256":identity(capability.scope)}
                        recovery.verify_recovery(stage,attempt,stage,record,proof)
                        with self.assertRaises(Invalid):
                            recovery.verify_recovery(stage,{**attempt,"run_id":"other"},stage,record,proof)
                        with self.assertRaises(Invalid):
                            recovery.verify_recovery(stage,attempt,stage,record,{**proof,"engine":"other"})
                # Archived replay must not need the executing Docker binary or native cache.
                if fault is None:
                    recovery.verify_recovery(stage,attempt,stage,record,proof)

    def test_limited_macho_input_declarations_and_no_unqualified_process_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"anonymous-macho"
            body=b"/usr/lib/not-a-runtime-probe.dylib\0"
            # Build an aligned variable-sized pair of startup command records.
            def command(code,offset,name):
                length=(offset+len(name)+1+7)//8*8
                return (struct.pack("<III",code,length,offset)+b"\0"*(offset-12)+name+b"\0").ljust(length,b"\0")
            payload=command(0xe,12,b"/usr/lib/dyld")+command(0xc,24,body.rstrip(b"\0"))
            path.write_bytes(struct.pack("<IIIIIIII",0xfeedfacf,0x0100000c,0,2,2,len(payload),0,0)+payload)
            self.assertEqual(recovery.macho_loader(path),{"loader":recovery.DYLD,"imports":[body[:-1].decode()]})
            path.write_bytes(path.read_bytes()[:-1])
            with self.assertRaises(Invalid):
                recovery.macho_loader(path)
            with patch.object(stage_ledger,"process_identity") as kernel:
                result=stage_ledger.drain(None,witness(100,2))
            self.assertFalse(result["confirmed"])
            kernel.assert_not_called()
