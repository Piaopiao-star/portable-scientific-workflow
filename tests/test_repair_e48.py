"""Offline production-consumer regressions. No Docker, network, model or scientific workloads."""
from contextlib import ExitStack, nullcontext
from copy import deepcopy
import hashlib
import json
import subprocess
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from portable import acceptance, cli, delivery, preflight, readiness
from portable.evidence_origin import CONTROLLER, OFFLINE, current, offline_io
from portable.integrity import Blocked, Invalid, identity, inventory, read, sha, write
from portable.judge import public_boundary as boundary
from portable.judge.local_judge import DockerShell, public_manifest
from portable.judge.public_fixture import verify_public_fixture
from portable.profiles import OFFICIAL, PROFILES
from portable.scientific_policy import prevents_admission
from portable.scientific_review import claim
from test_repair_748 import ROOT, fixture_run, job_config, observed_clock, synthetic_pins, synthetic_pairs


def live_evidence(cid):
    pin = synthetic_pins()[0]
    paired = synthetic_pairs({"container_id": cid})
    rows = [{**row, "started_monotonic": 11.2, "ended_monotonic": 12.5} for row in paired["allow"][:2]]
    main = {"id": cid, "pid": 29, "started_at": "2026-12-07T10:00:00Z", "running": True}
    window = {"before": main, "after": main, "pin": pin, "host_web": rows,
              "clock_before": {"utc": 1, "monotonic": 10}, "clock_after": {"utc": 5, "monotonic": 14}}
    endpoint = ("192.168.1.10", 12222)
    probe = {"net_namespace": "net:[42]", "architecture": "aarch64", "python": "3.12.16", "membership": "0::/",
             "limits": {"cpu.max": "400000 100000", "memory.max": str(8*1024**3), "memory.swap.max": "0"},
             "packages": {}, "tcp_negative": {str(endpoint): {"connected": False}},
             "public_egress": {"dns": {"host": pin["host"], "resolvers": [boundary.RESOLVER], "resolved": [pin["ip"]],
                                       "dns_error": None, "started": 3, "ended": 4},
                               "tcp_dns": {"host": pin["host"], "peer": [boundary.RESOLVER, 53], "answers": 1,
                                           "started": 3, "ended": 4}, "web": rows}}
    return window, probe, endpoint


def fixture_nft_rows(ranges=("192.168.0.0/16",)):
    import ipaddress

    ranges = [ipaddress.IPv4Network(net) for net in ranges]
    family, table = {"family":"inet"}, {"family":"inet","table":boundary.TABLE}
    rows = [{"table":{**family,"name":boundary.TABLE}},
            {"set":{**table,"name":"blocked_ipv4","type":"ipv4_addr","flags":["interval"],
                    "elem":[{"prefix":{"addr":str(net.network_address),"len":net.prefixlen}} for net in ranges]}},
            {"counter":{**table,"name":"blocked_addresses"}}]
    for chain, rules in boundary.expected_rules().items():
        rows.append({"chain":{**table,"name":chain,"hook":chain,"prio":-310 if chain=="output" else 0,
                              "type":"filter","policy":"drop"}})
        for expressions in rules:
            rows.append({"rule":{**table,"chain":chain,"expr":expressions}})
    return rows


def route_fixture():
    raw = "en0: flags=1<UP,RUNNING>\n inet 192.168.1.10 netmask 0xffffff00\n inet 104.18.10.20 netmask 0xffffffff\n"
    routes = "Internet:\nDestination Gateway Flags Netif Expire\ndefault 192.168.1.1 UG en0\n192.168.1 link#4 U en0\n"
    def samples(stamp):
        return [{"start":observed_clock(stamp+i*.1),"end":observed_clock(stamp+i*.1+.05),
                 "schema":boundary.ROUTE_SCHEMA, "ifconfig":raw,"ifindices":{"en0":4},"netstat":routes} for i in range(2)]
    return samples(.25), samples(4.5)


def scoped_route_fixture():
    raw = (
        "en7: flags=43<UP,BROADCAST,RUNNING>\n"
        " inet 192.168.7.2 netmask 0xffffff00 broadcast 192.168.7.255\n"
        " inet 104.18.9.32 netmask 0xffffffff\n"
        " status: active\n"
        "ppp9: flags=51<UP,POINTOPOINT,RUNNING>\n"
        " inet 104.31.7.3 --> 104.31.7.4 netmask 0xffffff00\n"
        "bridge7: flags=43<UP,BROADCAST,RUNNING>\n"
        " inet 172.18.8.1 netmask 0xffffff00\n"
        " member: en8 flags=3<LEARNING,DISCOVER>\n"
        "en8: flags=43<UP,BROADCAST,RUNNING>\n"
        " inet 192.168.8.2 netmask 0xffffff00\n"
        "stf7: flags=0<>\n"
    )
    routes = (
        "Internet:\nDestination Gateway Flags Netif Expire\n"
        "default link#12 UCSg ppp9\n"
        "default 192.168.7.1 UGScIg en7\n"
        "1 link#12 UCS ppp9\n2/7 link#12 UCS ppp9\n4/6 link#12 UCS ppp9\n8/5 link#12 UCS ppp9\n"
        "16/4 link#12 UCS ppp9\n32/3 link#12 UCS ppp9\n64/2 link#12 UCS ppp9\n128.0/1 link#12 UCS ppp9\n"
        "104.20.19.8 link#12 UHWIi ppp9\n"
        "192.168.7 link#7 UCS en7 !\n"
        "172.18.8 link#14 UCS bridge7\n"
        "224/4 link#7 UmCS en7 !\n224/4 link#12 UmCSI ppp9\n"
    )
    return tuple([{**sample, "ifconfig": raw, "netstat": routes,
                   "ifindices": {"en7":7,"ppp9":12,"bridge7":14,"en8":15,"stf7":16}}
                  for sample in round] for round in route_fixture())


class RouteObservationTests(unittest.TestCase):
    def kernel(self, case="complete", sample=None):
        if sample is None:
            sample=route_fixture()[0][0]
        calls=[]
        def run(argv,*,stdout,stderr,env,cwd,timeout):
            self.assertEqual(env,boundary.ROUTE_ENV)
            self.assertLessEqual(timeout,4)
            self.assertTrue(cwd.is_dir())
            step="ifconfig" if argv==boundary.ROUTE_COMMANDS["ifconfig"] else "netstat"
            calls.append(step)
            number=len(calls)
            value=sample[step].encode()
            if case=="unsupported" and step=="netstat":
                value+=b"default 192.168.1.1 UGI en0\n"
            if case=="changed" and step=="ifconfig" and number==3:
                value=value.replace(b"192.168.1.10",b"192.168.1.20")
            if case=="malformed" and step=="netstat":
                value=b"incomplete table\n"
            if case=="decode" and step=="netstat":
                value=b"\xff"
            if case=="timeout" and number==4:
                stdout.write(b"partial route output\xff")
                stderr.write(b"partial stderr\n")
                raise subprocess.TimeoutExpired(argv,timeout)
            if case=="cancelled" and number==1:
                stdout.write(b"partial interface output\n")
                raise KeyboardInterrupt()
            stdout.write(value)
            if case=="nonzero" and number==1:
                stderr.write(b"controlled tool error\n")
                return subprocess.CompletedProcess(argv,17)
            return subprocess.CompletedProcess(argv,0)
        def ifindex():
            if case=="ifindex_error":
                raise OSError("offline kernel interface read failure")
            if case=="ifindex_duplicate":
                return [(4,"en0"),(5,"en0")]
            if case=="ifindex_missing":
                return []
            return [(index,name) for name,index in sample["ifindices"].items()]
        return run,ifindex,calls

    def scope(self):
        return boundary.route_scope(source={"commit":"offline"},profile={"name":OFFICIAL},
                                   backend={"method":"offline"},run_id="r1",stage="bootstrap-initial",engine="offline")

    def test_a04_unsupported_and_read_errors_keep_actual_producer_witnesses(self):
        for case, error_type, phase_result, calls_wanted in (
                ("unsupported",boundary.UnsupportedTopology,"unsupported_topology",4),
                ("timeout",Blocked,"evidence_incomplete",4),
                ("nonzero",Blocked,"evidence_incomplete",1),
                ("ifindex_error",Blocked,"evidence_incomplete",2),
                ("ifindex_duplicate",Blocked,"evidence_incomplete",4),
                ("ifindex_missing",Blocked,"evidence_incomplete",4),
                ("malformed",Blocked,"evidence_incomplete",4),
                ("decode",Blocked,"evidence_incomplete",4),
                ("changed",Blocked,"evidence_incomplete",4),
                ("cancelled",KeyboardInterrupt,"evidence_incomplete",1)):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as scratch, offline_io():
                root=Path(scratch).resolve()
                boot=root/"bootstrap"
                runtime=root/"runtime"
                runtime.mkdir()
                approved={"runtime":{"project_source":{"commit":"offline"},"engine":"offline"}}
                original=root/"dependency.json"
                write(original,approved)
                run,ifindex,calls=self.kernel(case)
                with (patch.object(preflight,"CONTROLLER",OFFLINE),
                      patch("portable.images.docker_ready",return_value="offline"),
                      patch.object(preflight,"approved_baseline",return_value=approved),
                      patch.object(preflight,"canary_task") as canary,
                      patch("portable.judge.public_boundary.prepare_helper") as helper,
                      patch("portable.images.fresh_build") as build,
                      patch.object(boundary.subprocess,"run",side_effect=run),
                      patch.object(boundary.socket,"if_nameindex",side_effect=ifindex)):
                    with self.assertRaises(error_type) as raised:
                        preflight.bootstrap(boot,runtime,PROFILES[OFFICIAL],dependency_sha256=sha(original))
                    if case=="unsupported":
                        self.assertIn("Expected one stable physical IPv4 default route",str(raised.exception))
                    canary.assert_not_called()
                    helper.assert_not_called()
                    build.assert_not_called()
                observation,=list((boot/"evidence/route-observations").iterdir())
                row=read(observation/"RESULT.json")
                self.assertEqual((row["status"],row["execution_origin"]),(phase_result,OFFLINE))
                self.assertEqual(len(calls),calls_wanted)
                self.assertEqual(read(observation/"plan.json")["scope"]["stage"],"bootstrap-initial")
                ledger,=list((boot/"phase-ledger").iterdir())
                phase=read(ledger)
                self.assertEqual(phase["status"],"cancelled" if case=="cancelled" else "blocked")
                self.assertEqual((phase["cleanup"],phase["evidence"],phase["reward"]),("unknown","unknown",None))
                self.assertFalse((boot/"bootstrap-preflight.json").exists())
                if case=="timeout":
                    self.assertEqual((observation/"2-netstat.stdout").read_bytes(),b"partial route output\xff")
                    self.assertEqual((observation/"2-netstat.stderr").read_bytes(),b"partial stderr\n")
                    self.assertEqual(row["error"]["type"],"TimeoutExpired")
                    self.assertEqual(row["steps"]["2-ifindex"],"not_run")
                if case=="nonzero":
                    self.assertEqual(read(observation/"1-ifconfig.command.json")["returncode"],17)
                    self.assertFalse((observation/"1-netstat.stdout").exists())
                if case=="cancelled":
                    self.assertEqual((observation/"1-ifconfig.stdout").read_bytes(),b"partial interface output\n")
                if calls_wanted==4 and case!="timeout":
                    self.assertTrue((observation/"2-ifindex.value.json").is_file())

    def test_complete_raw_route_replay_rejects_mutation_scope_and_live_promotion(self):
        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root=Path(scratch).resolve()
            scope=self.scope()
            run,ifindex,calls=self.kernel()
            with (patch.object(boundary.subprocess,"run",side_effect=run),
                  patch.object(boundary.socket,"if_nameindex",side_effect=ifindex)):
                route=boundary.route_snapshot(root/"observations",scope=scope)
            folder=root/"observations"/route.observation["snapshot_id"]
            self.assertEqual((folder/"1-ifconfig.stdout").stat().st_mode & 0o777,0o600)
            self.assertEqual(calls,["ifconfig","netstat","ifconfig","netstat"])
            with patch.object(boundary.subprocess,"run",side_effect=AssertionError("historical query")):
                replay=boundary.verify_route_observation(folder.parent,route.observation,scope=scope,origin=OFFLINE)
            self.assertEqual(replay.samples,route.samples)
            for mismatch in ("source","run_id","stage","attempt"):
                with self.assertRaisesRegex(Invalid,"another source, caller or snapshot"):
                    boundary.verify_route_observation(folder.parent,route.observation,
                                        scope={**scope,mismatch:"other"},origin=OFFLINE)
            with self.assertRaisesRegex(Invalid,"mixes offline"):
                boundary.verify_route_observation(folder.parent,route.observation,scope=scope,origin=CONTROLLER)
            with self.assertRaisesRegex(Invalid,"Invalid route observation identity"):
                boundary.verify_route_observation(folder.parent,{**route.observation,"snapshot_id":"../escape"},
                                                  scope=scope,origin=OFFLINE)
            for name,written in (("2-netstat.stdout",b"altered"),("1-ifconfig.stderr",None)):
                path=folder/name
                original=path.read_bytes()
                if written is None:
                    path.unlink()
                else:
                    path.write_bytes(written)
                with self.assertRaisesRegex(Invalid,"incomplete or changed"):
                    boundary.verify_route_observation(folder.parent,route.observation,scope=scope,origin=OFFLINE)
                path.write_bytes(original)

    def test_public_observation_is_retained_without_temporary_stage_or_cleanup_promotion(self):
        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root=Path(scratch).resolve()
            run,ifindex,_=self.kernel("unsupported")
            def failing_publish(path,value):
                if path.name=="RESULT.json":
                    raise PermissionError("offline publication failure")
                boundary_output(path,value)
            boundary_output=boundary.route_json
            with tempfile.TemporaryDirectory(dir=root) as inner:
                holder=boundary.PublicBoundary(None,Path(inner),"a"*32,route_evidence=root/"retained",route_binding=self.scope())
                with (patch.object(boundary.subprocess,"run",side_effect=run),
                      patch.object(boundary.socket,"if_nameindex",side_effect=ifindex),
                      patch.object(boundary,"route_json",side_effect=failing_publish)):
                    with self.assertRaisesRegex(boundary.UnsupportedTopology,"Expected one stable") as raised:
                        holder.start()
                self.assertIn("offline publication failure",str(raised.exception.__notes__))
            captured,=list((root/"retained").iterdir())
            self.assertEqual(read(captured/"plan.json")["scope"]["stage"],"public-start")
            self.assertTrue((captured/"2-netstat.stdout").is_file())
            self.assertFalse((captured/"RESULT.json").exists())
            self.assertIsNone(holder.owner)
            (root/"linked").symlink_to(root/"retained",target_is_directory=True)
            with self.assertRaisesRegex(Invalid,"not a real directory"):
                boundary.route_snapshot(root/"linked",scope=self.scope())

    def test_bootstrap_success_seals_both_route_decisions_for_archive_replay(self):
        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root=Path(scratch).resolve()
            boot=root/"bootstrap"
            runtime=root/"runtime"
            runtime.mkdir()
            facts={"project_source":{"commit":"offline"},"engine":"offline"}
            approved={"runtime":facts}
            original=root/"dependency.json"
            write(original,approved)
            run,ifindex,calls=self.kernel()
            def baselines(_canary,_runtime,destination,**_kwargs):
                write(destination/"receipt.json",{"execution_origin":OFFLINE,"status":"fixture_only"})
            with (patch.object(preflight,"CONTROLLER",OFFLINE),
                  patch("portable.images.docker_ready",return_value="offline"),
                  patch.object(preflight,"approved_baseline",return_value=approved),
                  patch.object(preflight,"closure",return_value=facts),
                  patch.object(preflight,"canary_task",return_value=(root/"synthetic-task",{"task_identity":"offline-marker"})),
                  patch("portable.judge.public_boundary.prepare_helper",return_value={"image":{"id":"offline-helper"}}),
                  patch("portable.images.fresh_build",return_value={}),
                  patch.object(preflight,"probe_views"),
                  patch("portable.judge.fixture.full_attempt"),
                  patch("portable.acceptance.baselines",side_effect=baselines),
                  patch.object(boundary.subprocess,"run",side_effect=run),
                  patch.object(boundary.socket,"if_nameindex",side_effect=ifindex)):
                result=preflight.bootstrap(boot,runtime,PROFILES[OFFICIAL],dependency_sha256=sha(original))
            self.assertEqual(len(calls),8)
            record=read(boot/"bootstrap-preflight.json")
            self.assertEqual(result["manifest_sha256"],sha(boot/"bootstrap-preflight.json"))
            self.assertEqual(record["execution_origin"],OFFLINE)
            with patch.object(boundary.subprocess,"run",side_effect=AssertionError("historical query")):
                preflight.verify_bootstrap_routes(boot,record,PROFILES[OFFICIAL])
            inverted=deepcopy(record)
            inverted["route_observations"]["final"]=record["route_observations"]["initial"]
            with self.assertRaisesRegex(Invalid,"distinct route observations"):
                preflight.verify_bootstrap_routes(boot,inverted,PROFILES[OFFICIAL])

    def test_zero_flag_interface_is_observed_but_cannot_supply_an_address_or_route(self):
        original=route_fixture()[0]
        rows=[{**sample,"ifconfig":sample["ifconfig"]+"stf0: flags=0<> mtu 1280\n",
               "ifindices":{**sample["ifindices"],"stf0":3}} for sample in original]
        route=boundary.parse_route_samples(rows)
        self.assertEqual(route.protected,boundary.parse_route_samples(original).protected)
        self.assertEqual(route.roles,boundary.parse_route_samples(original).roles)
        self.assertIn(boundary.InterfaceEvidence("stf0",(),(),3,0,None,False,()),route.interfaces)
        cases=(
            ("ifconfig",lambda raw: raw.replace("flags=0<>","flags=1<>"),Blocked,"Nonzero"),
            ("ifconfig",lambda raw: raw.replace("flags=0<>","flags=0<UP>"),Blocked,"Zero"),
            ("ifconfig",lambda raw: raw+" inet 192.168.2.1 netmask 0xffffff00\n",Blocked,"Incomplete"),
            ("netstat", lambda raw: raw+"192.168.2 link#3 U stf0\n",boundary.UnsupportedTopology,"Unclassified"),
            ("netstat", lambda raw: raw+"default link#3 UCS stf0\n",boundary.UnsupportedTopology,"Unclassified"),
        )
        for key,mutation,error,message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(error,message):
                boundary.parse_route_samples([{**row,key:mutation(row[key])} for row in rows])
        with self.assertRaisesRegex(Blocked,"ifindex observations disagree"):
            boundary.parse_route_samples([{**row,"ifindices":{"en0":4}} for row in rows])
        with self.assertRaisesRegex(boundary.UnsupportedTopology,"one stable physical"):
            boundary.parse_route_samples([{**row,"netstat":row["netstat"]+"default 192.168.1.1 UGI en0\n"} for row in rows])

    def test_tool_route_history_preserves_bytes_and_replays_with_constant_archive_members(self):
        from portable.judge import route_history

        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root=Path(scratch).resolve()
            evidence=root/"observations"
            scope=self.scope()
            holder=boundary.PublicBoundary(None,root,"a"*32,route_evidence=evidence,route_binding=scope)
            run,ifindex,_=self.kernel()
            attempt=SimpleNamespace(remaining=lambda reason: 4)
            with (patch.object(boundary.subprocess,"run",side_effect=run),
                  patch.object(boundary.socket,"if_nameindex",side_effect=ifindex)):
                initial=holder.observe_routes("public-start")
                baseline=set(delivery.manifest_inventory(root))
                one=holder.observe_routes("public-recheck",attempt)
                holder.observe_routes("public-tool-poll",attempt)
            path=evidence/boundary.ROUTE_HISTORY_NAME
            summary=holder.route_history.receipt()
            self.assertEqual(set(delivery.manifest_inventory(root))-baseline,
                             {f"observations/{boundary.ROUTE_HISTORY_NAME}"})
            self.assertEqual({k:summary[k] for k in ("sha256","count","bytes")},
                             {"sha256":sha(path),"count":2,"bytes":path.stat().st_size})
            self.assertFalse((evidence/one.observation["snapshot_id"]).exists())
            with path.open("rb") as stream, tempfile.TemporaryFile() as restored:
                _,stored,snapshot,result,body,_,sizes=next(route_history.frames(stream,summary["bytes"],delivery.CAP))
                self.assertEqual({"snapshot_id":snapshot.hex(),"sha256":result.hex()},one.observation)
                _,locations=route_history.restore(route_history.names(),sizes,stream,stored,restored,body)
                self.assertEqual(route_history.read_control(restored,*locations["1-ifconfig.stdout"]),
                                 route_fixture()[0][0]["ifconfig"].encode())
            with patch.object(boundary.subprocess,"run",side_effect=AssertionError("historical query")):
                boundary.verify_route_history(evidence,summary,scope,OFFLINE,initial)
            with self.assertRaisesRegex(Invalid,"count"):
                boundary.verify_route_history(evidence,{**summary,"count":3},scope,OFFLINE,initial)
            altered={**scope,"run_id":"wrong"}
            with self.assertRaisesRegex(Invalid,"another source"):
                boundary.verify_route_history(evidence,summary,altered,OFFLINE,initial)
            with self.assertRaisesRegex(Invalid,"mixes offline"):
                boundary.verify_route_history(evidence,summary,scope,CONTROLLER,initial)
            run,ifindex,_=self.kernel("timeout")
            with (patch.object(boundary.subprocess,"run",side_effect=run),
                  patch.object(boundary.socket,"if_nameindex",side_effect=ifindex)):
                with self.assertRaises(Blocked):
                    holder.observe_routes("public-tool-poll",attempt)
            failed,=[p for p in evidence.iterdir() if p.is_dir() and p.name!=initial.observation["snapshot_id"]]
            self.assertEqual((failed/"2-netstat.stdout").read_bytes(),b"partial route output\xff")
            self.assertEqual(read(failed/"RESULT.json")["status"],"evidence_incomplete")
            self.assertEqual(holder.route_history.receipt(),summary)
            original=path.read_bytes()
            path.write_bytes(original[:-1])
            with self.assertRaisesRegex(Invalid,"bytes differ"):
                boundary.verify_route_history(evidence,summary,scope,OFFLINE,initial)
            format=route_history.header_format()
            bad=list(format.unpack_from(original))
            bad[2]=1
            reversed_frame=format.pack(*bad)+original[format.size:]
            path.write_bytes(reversed_frame)
            with self.assertRaisesRegex(Invalid,"frame sequence, offset or digest"):
                boundary.verify_route_history(evidence,{**summary,"sha256":sha(path),"bytes":len(reversed_frame)},
                                              scope,OFFLINE,initial)

    def test_route_budget_checks_outer_and_inner_bytes_before_decoding(self):
        import gzip
        from portable.judge import route_history

        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root=Path(scratch).resolve()
            evidence=root/"observations"
            scope=self.scope()
            holder=boundary.PublicBoundary(None,root,"a"*32,route_evidence=evidence,route_binding=scope)
            run,ifindex,_=self.kernel()
            attempt=SimpleNamespace(remaining=lambda reason: 4)
            with (patch.object(boundary.subprocess,"run",side_effect=run),
                  patch.object(boundary.socket,"if_nameindex",side_effect=ifindex)):
                initial=holder.observe_routes("public-start")
                holder.observe_routes("public-recheck",attempt)
            path=evidence/boundary.ROUTE_HISTORY_NAME
            summary=holder.route_history.receipt()
            actual=path.read_bytes()
            bill=delivery.delivery_bytes(root,inventory(root),cap=delivery.CAP)
            physical=sum(r.get("bytes",0) for r in inventory(root).values())
            self.assertLess(physical,bill)
            with patch.object(delivery,"CAP",bill):
                self.assertTrue(delivery.manifest_inventory(root))
            with patch.object(delivery,"CAP",bill-1):
                with self.assertRaisesRegex(Invalid,"delivery byte budget"):
                    delivery.manifest_inventory(root)
                # The next observation is preserved when even the header
                # cannot fit, with the previously synced prefix untouched.
                with (patch.object(boundary.subprocess,"run",side_effect=run),
                      patch.object(boundary.socket,"if_nameindex",side_effect=ifindex),
                      self.assertRaisesRegex(Blocked,"delivery byte budget")):
                    holder.observe_routes("public-tool-poll",attempt)
            self.assertEqual(holder.route_history.receipt(),summary)
            self.assertEqual(path.read_bytes(),actual)
            with patch.object(route_history.zlib,"decompressobj",side_effect=AssertionError("early inflation")):
                with self.assertRaisesRegex(Invalid,"byte budget"):
                    boundary.verify_route_history(evidence,{**summary,"committed_raw_bytes":delivery.CAP+1},
                                                  scope,OFFLINE,initial)
                with patch.object(delivery,"CAP",summary["committed_raw_bytes"]-1):
                    with self.assertRaisesRegex(Invalid,"byte budget"):
                        boundary.verify_route_history(evidence,summary,scope,OFFLINE,initial)
            with patch.object(delivery,"CAP",summary["committed_raw_bytes"]):
                boundary.verify_route_history(evidence,summary,scope,OFFLINE,initial)
            format=route_history.header_format()
            fields=list(format.unpack_from(actual))
            good_body=gzip.decompress(actual[format.size:])
            for payload,expected in (
                (gzip.compress(good_body+b"X"*route_history.CHUNK*3),"exceeds the declared bytes"),
                (actual[format.size:]+gzip.compress(b""),"trailing bytes"),
                (actual[format.size:-1],"Truncated route history"),
                (actual[format.size:]+b"uncommitted","trailing bytes"),
            ):
                with self.subTest(expected=expected):
                    fields[3]=len(payload)
                    path.write_bytes(format.pack(*fields)+payload)
                    altered={**summary,"bytes":path.stat().st_size,"sha256":sha(path)}
                    with self.assertRaisesRegex(Invalid,expected):
                        boundary.verify_route_history(evidence,altered,scope,OFFLINE,initial)
            path.write_bytes(b"A"*(format.size*2))
            with self.assertRaisesRegex(Invalid,"frame sequence"):
                boundary.verify_route_history(evidence,{**summary,"bytes":path.stat().st_size,"sha256":sha(path)},
                                              scope,OFFLINE,initial)

    def test_route_history_failed_commit_preserves_raw_and_committed_prefix(self):
        from portable.judge import route_history

        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root=Path(scratch).resolve()
            evidence=root/"observations"
            scope=self.scope()
            holder=boundary.PublicBoundary(None,root,"a"*32,route_evidence=evidence,route_binding=scope)
            run,ifindex,_=self.kernel()
            attempt=SimpleNamespace(remaining=lambda reason: 4)
            with (patch.object(boundary.subprocess,"run",side_effect=run),
                  patch.object(boundary.socket,"if_nameindex",side_effect=ifindex)):
                initial=holder.observe_routes("public-start")
                holder.observe_routes("public-recheck",attempt)
                pending=boundary.route_snapshot(evidence,scope={**scope,"stage":"public-tool-poll"})
            path=evidence/boundary.ROUTE_HISTORY_NAME
            summary=holder.route_history.receipt()
            original=path.read_bytes()
            raw=inventory(evidence/pending.observation["snapshot_id"])
            for error in (KeyboardInterrupt(),OSError("fsync control")):
                with self.subTest(error=type(error).__name__):
                    with (patch.object(route_history.os,"fsync",side_effect=error),
                          self.assertRaises(type(error)) as caught):
                        holder.route_history.append(pending.observation)
                    self.assertIs(caught.exception,error)
                    self.assertEqual(holder.route_history.receipt(),summary)
                    self.assertEqual(path.read_bytes(),original)
                    self.assertEqual(inventory(evidence/pending.observation["snapshot_id"]),raw)
            def stop_after_header(reason):
                if reason=="route_evidence_commit":
                    raise KeyboardInterrupt("partial frame")

            with self.assertRaisesRegex(KeyboardInterrupt,"partial frame"):
                holder.route_history.append(pending.observation,remaining=stop_after_header)
            self.assertEqual(holder.route_history.receipt(),summary)
            self.assertEqual(path.read_bytes(),original)
            self.assertEqual(inventory(evidence/pending.observation["snapshot_id"]),raw)
            boundary.verify_route_history(evidence,summary,scope,OFFLINE,initial)

    def test_scoped_candidate_envelope_and_structural_refusals(self):
        initial,_=scoped_route_fixture()
        routes=initial[0]["netstat"]
        interfaces=initial[0]["ifconfig"]
        indices=initial[0]["ifindices"]

        def classify(**changes):
            return boundary.parse_route_samples([{**row,**changes} for row in initial])

        captured=classify()
        view=boundary.route_view(captured,"104.50.0.0/16")
        self.assertEqual(view["branch"],boundary.SCOPED_CARRIER)
        self.assertEqual(view["roles"]["p2p_primary"]["interface"],"ppp9")
        self.assertEqual(view["roles"]["scoped_carrier"]["scope"],7)

        def partition(address):
            return next((row for row in view["partitions"]
                         if boundary.IP(row["first"])<=boundary.IP(address)<=boundary.IP(row["last"])),None)

        actual=partition("104.20.19.8")
        self.assertEqual(actual["candidate_roles"],["p2p_primary","scoped_carrier"])
        self.assertEqual({view["routes"][i]["prefix"] for i in actual["matching_rows"]},
                         {"0.0.0.0/0","64.0.0.0/2","104.20.19.8/32"})
        for address in ("104.18.9.32","104.31.7.3","104.31.7.4","192.168.7.1","172.18.8.19",
                        "104.50.0.19","198.18.0.1","169.254.169.254","0.1.2.3"):
            self.assertIsNone(partition(address),address)
        self.assertIsNotNone(partition("104.31.7.5"))  # P2P /24 is not a LAN.
        for positive in ("9.9.9.9 link#12 UHIS ppp9\n","192.168.7 link#7 UCSI en7\n"):
            self.assertEqual(classify(netstat=routes+positive).branch,boundary.SCOPED_CARRIER)

        for label,changes in (
            ("third-interface",{"netstat":routes+"9.9.9.9 link#15 UHWIi en8\n"}),
            ("different-next-hop",{"netstat":routes.replace("104.20.19.8 link#12","104.20.19.8 104.31.7.4")}),
            ("same-scope-conflict",{"netstat":routes+"104.20.19.8 104.31.7.4 UHWIi ppp9\n"}),
            ("unknown-action",{"netstat":routes+"9.9.9.9 link#12 UB ppp9\n"}),
            ("protected-unknown-action",{"netstat":routes+"192.168.7.8 link#7 UR en7\n"}),
            ("scoped-proxy",{"netstat":routes+"192.168.7.8 link#7 UHIY en7\n"}),
            ("carrier-public-host",{"netstat":routes+"9.9.9.9 192.168.7.1 UGHI en7\n"}),
            ("third-default",{"netstat":routes+"default 192.168.8.1 UGI en8\n"}),
            ("competing-default",{"netstat":routes.replace("UGScIg","UGScg",1)}),
            ("wrong-gateway",{"netstat":routes.replace("192.168.7.1","192.168.8.1",1)}),
            ("own-address-as-gateway",{"netstat":routes.replace("192.168.7.1","192.168.7.2",1)}),
            ("bridged-carrier",{"ifconfig":interfaces.replace("member: en8","member: en7")}),
            ("inactive-carrier",{"ifconfig":interfaces.replace("status: active","status: inactive")}),
            ("missing-peer",{"ifconfig":interfaces.replace(" --> 104.31.7.4","")}),
            ("contradictory-mask",{"ifconfig":interfaces.replace("flags=51","flags=41")}),
            ("unknown-interface-flag",{"ifconfig":interfaces.replace("BROADCAST","UNKNOWN",1)}),
            ("wrong-link",{"netstat":routes.replace("link#12","link#99",1)}),
            ("wrong-index",{"ifindices":{**indices,"ppp9":13}}),
            ("duplicate-index",{"ifindices":{**indices,"ppp9":7}}),
            ("zero-flag-device",{"netstat":routes+"192.168.7.8 link#16 U stf7\n"}),
            ("bad-protected-next-hop",{"netstat":routes+"192.168.7.8 garbage U en7\n"}),
            ("non-aligned",{"netstat":routes.replace("64/2","65/2")}),
            ("non-canonical-mask",{"netstat":routes.replace("64/2","64/02")}),
            ("missing-aggregate",{"netstat":routes.replace("1 link#12 UCS ppp9\n","",1)}),
            ("extra-aggregate",{"netstat":routes+"96/3 link#12 UCS ppp9\n"}),
            ("duplicate-aggregate",{"netstat":routes+"64/2 link#12 UCS ppp9\n"}),
            ("duplicate-unprotected-host",{"netstat":routes+"104.20.19.8 link#12 UHI ppp9\n"}),
            ("partial-protection",{"netstat":routes+"104.18.9.32/31 link#15 U en8\n"}),
        ):
            with self.subTest(label=label), self.assertRaises(Blocked):
                classify(**changes)

    def test_scoped_live_and_historical_observation_do_not_share_stale_identity(self):
        initial,_=scoped_route_fixture()
        scope={**self.scope(),"stage":None,"engine":"offline","attempt":"a"*32}
        with tempfile.TemporaryDirectory() as tmp, offline_io():
            root=Path(tmp).resolve()
            evidence=root/"observations"
            docker=lambda *args,**kwargs: SimpleNamespace(stdout="net:[42]" if args[0]=="exec" else "offline")
            holder=boundary.PublicBoundary(docker,root,"a"*32,route_evidence=evidence,route_binding=scope)
            holder.engine_id,holder.netns,holder.ruleset="offline","net:[42]",[]
            owner,network="b"*64,"c"*64
            bridge_net=boundary.NET("104.50.0.0/16")
            bridge={"Id":network,"Name":"portable-egress-"+holder.token,"Driver":"bridge","Scope":"local",
                    "EnableIPv6":False,"Internal":False,"Options":{"com.docker.network.bridge.enable_icc":"false"},
                    "IPAM":{"Config":[{"Subnet":str(bridge_net),"Gateway":"104.50.0.1"}]},
                    "Containers":{owner:{"IPv4Address":"104.50.0.2/16"}},
                    "Labels":{boundary.EGRESS_LABEL:holder.token}}
            holder.initial_bridge=bridge
            attempt=SimpleNamespace(remaining=lambda _:4)
            run,ifindex,_=self.kernel(sample=initial[0])
            with (patch.object(boundary.subprocess,"run",side_effect=run),
                  patch.object(boundary.socket,"if_nameindex",side_effect=ifindex),
                  patch.object(holder,"inspect_network",return_value=bridge),
                  patch.object(holder,"inspect_rules",return_value=[])):
                holder.routes=holder.observe_routes("public-start")
                before=boundary.clock_sample()
                holder.check_live(stage="public-audit")
                after=boundary.clock_sample()
                audited=holder.last_routes
                holder.check_live(attempt)
            protected=boundary.restricted_ranges(holder.routes.protected,[bridge_net])
            proof={"execution_origin":OFFLINE,"route_initial":holder.routes.samples,"route_final":audited.samples,
                   "route_receipts":{"initial":holder.routes.observation,"final":audited.observation},
                   "route_observation":boundary.route_view(holder.routes,bridge_net),
                   "attempt_token":holder.token,"namespace_owner_id":owner,"network_id":network,"engine_id":holder.engine_id,
                   "namespace_before":holder.netns,"namespace_after":holder.netns,"netns":holder.netns,
                   "bridge_initial":bridge,"bridge_final":bridge,"excluded_routes":protected,
                   "kernel_rules":fixture_nft_rows(protected)}
            container={"attempt_token":holder.token,"host_config":{"NetworkMode":"container:"+owner}}
            window={"clock_before":before,"clock_after":after}
            probe={"net_namespace":holder.netns}
            with patch.object(boundary.subprocess,"run",side_effect=AssertionError("historical query")):
                self.assertEqual(boundary.verify_protected_routes(
                    proof,container,holder.engine_id,window,probe,evidence=evidence,scope=scope),protected)
                rule_change={**proof,"excluded_routes":[net for net in protected if net!=str(bridge_net)]}
                with self.assertRaisesRegex(boundary.PolicyMismatch,"deny set"):
                    boundary.verify_protected_routes(
                        rule_change,container,holder.engine_id,window,probe,evidence=evidence,scope=scope)
                boundary.verify_route_history(evidence,holder.route_history.receipt(),scope,OFFLINE,holder.routes)
                for key in ("run_id","engine","source","attempt"):
                    with self.subTest(key=key), self.assertRaisesRegex(Invalid,"another source"):
                        boundary.verify_public_route_receipts(proof,evidence,{**scope,key:"foreign"},bridge_net)
                incorrect=deepcopy(proof)
                incorrect["route_observation"]["partitions"].pop()
                with self.assertRaisesRegex(Invalid,"classified route observations"):
                    boundary.verify_public_route_receipts(incorrect,evidence,scope,bridge_net)
                with self.assertRaisesRegex(Invalid,"classified route observations"):
                    boundary.verify_public_route_receipts(proof,evidence,scope,boundary.NET("104.51.0.0/16"))
                wrong_stage={**proof,"route_receipts":{"initial":audited.observation,"final":holder.routes.observation}}
                with self.assertRaisesRegex(Invalid,"another source"):
                    boundary.verify_public_route_receipts(wrong_stage,evidence,scope,bridge_net)
                with self.assertRaisesRegex(Invalid,"mixes offline"):
                    boundary.verify_public_route_receipts({**proof,"execution_origin":CONTROLLER},evidence,scope,bridge_net)

            # Both rounds agree on each new table. The live consumer must
            # still reject a change from the already installed deny policy.
            for changes in (
                {"netstat":initial[0]["netstat"]+"9.9.9.9 link#12 UHWIi ppp9\n"},
                {"ifconfig":initial[0]["ifconfig"].replace("104.18.9.32","104.18.9.33")},
                {"ifindices":{**initial[0]["ifindices"],"stf7":19}},
            ):
                run,ifindex,_=self.kernel(sample={**initial[0],**changes})
                with (patch.object(boundary.subprocess,"run",side_effect=run),
                      patch.object(boundary.socket,"if_nameindex",side_effect=ifindex),
                      patch.object(holder,"inspect_network",return_value=bridge),
                      patch.object(holder,"inspect_rules",return_value=[]),
                      self.assertRaisesRegex(Blocked,"routes, Engine, namespace")):
                    holder.check_live(attempt)

    def test_bootstrap_reuse_binds_distinct_new_samples_to_caller_and_archive(self):
        self.check_bootstrap_reuse(route_fixture())

    def test_scoped_routes_follow_bootstrap_reuse_and_archive(self):
        self.check_bootstrap_reuse(scoped_route_fixture())

    def check_bootstrap_reuse(self, samples):
        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root=Path(scratch).resolve()
            boot=root/"original"
            (boot/"evidence").mkdir(parents=True)
            write(boot/"dependency-baseline.json",{"execution_origin":OFFLINE})
            run,seal=fixture_run(root,name="caller-run")
            task=run/"frozen/task"
            from portable.cli import run_phase,save_stage_originals
            from portable.workflow import check_seal
            runtime=root/"runtime"
            runtime.mkdir()
            profile=PROFILES[OFFICIAL]
            facts={"project_source":seal["source"],"engine":"offline","system_programs":{}}
            canary={**seal,"example":{"kind":preflight._CANARY_MARKER},"task_identity":"marker"}
            write(boot/"bootstrap-preflight.json",{
                "kind":preflight.BOOTSTRAP_KIND,"execution_origin":OFFLINE,"profile":profile.receipt(),
                "backend":preflight.backend_contract(profile),"started":preflight.clock(),"ended":preflight.clock(),
                "run_id":"old","task_identity":"marker","artifacts":{},"runtime":facts,"baseline_sha256":"test",
                "helper_image":"offline","routes":identity(boundary.route_view(boundary.parse_route_samples(samples[0])))})
            digest=sha(boot/"bootstrap-preflight.json")
            consume,ifindex,calls=self.kernel(sample=samples[0][0])
            with (patch.object(preflight,"CONTROLLER",OFFLINE),
                  patch.object(preflight,"replay_approval"),patch.object(preflight,"verify_bootstrap_routes"),
                  patch.object(preflight,"closure",return_value=facts),patch.object(preflight,"verify_loaded_materials"),
                  patch.object(preflight,"verify_target_probes"),patch("portable.images.docker_ready",return_value="offline"),
                  patch("portable.workflow.check_seal",side_effect=lambda path: (root,canary) if path.name=="canary" else check_seal(path)),
                  patch("portable.images.verified_build",return_value={"docker_engine_id":"offline","image_id":"fixture-image"}),
                  patch("portable.judge.public_boundary.verify_helper",return_value={"image":{"id":"offline"}}),
                  patch("portable.acceptance.verify_baselines_receipt"),
                  patch.object(boundary.subprocess,"run",side_effect=consume),
                  patch.object(boundary.socket,"if_nameindex",side_effect=ifindex)):
                write(run/"state.json",{"state":"task_frozen","id":"caller-run","task_identity":seal["task_identity"],
                                        "execution_origin":OFFLINE})
                write(run/"build/receipt.json",{"execution_origin":OFFLINE})
                with patch("portable.live.require_official"),patch.object(preflight,"probe_views"):
                    targeted=preflight.target(run,runtime,task,seal,"caller-run",boot,digest)
                first=targeted["bootstrap"]
                self.assertEqual(preflight.verify_archived_target(run,task,seal,"caller-run")["bootstrap"],first)
                second=preflight.bootstrap_reference(run,boot,digest,runtime,profile,phase="judge",
                                                      run_id="caller-run",task_identity=seal["task_identity"])
                def native_trial(_exe,_task,dst,name,*args,**kwargs):
                    write(dst/f"{name}-command-result.json",{"exit":0})
                    return {"command_result_sha256":"native"}

                def native_result(job,score,**kwargs):
                    (job/"trial/artifacts/output").mkdir(parents=True)
                    return {"trial":"trial","reward":score,"reward_valid":True}

                with ExitStack() as native:
                    native.enter_context(patch("portable.official.source_identity",return_value=seal["source"]))
                    for name in ("require_engine","harbor_cli","task_receipt"):
                        native.enter_context(patch.object(acceptance,name))
                    native.enter_context(patch.object(acceptance,"current",
                                         side_effect=[OFFLINE,CONTROLLER,*([OFFLINE]*30)]))
                    native.enter_context(patch.object(preflight,"dependency_record",return_value=None))
                    native.enter_context(patch.object(acceptance,"command",side_effect=lambda exe,args,path,**kw:write(path,[])))
                    native.enter_context(patch.object(acceptance,"verifier_serial",return_value=nullcontext()))
                    native.enter_context(patch.object(acceptance,"run_trial",side_effect=native_trial))
                    native.enter_context(patch.object(acceptance,"trial_result",side_effect=native_result))
                    native.enter_context(patch.object(acceptance,"check_trial_engineering",return_value={"status":"passed"}))
                    baseline=run_phase(run,"accept",runtime,lambda:acceptance.baselines(
                                       run,runtime,run/"acceptance",engine_id="offline",run_id="caller-run"))
                save_stage_originals(run,runtime)
                self.assertEqual(len(calls),12)
                evidence=run/"acceptance/receipt.json"
                base=baseline["bootstrap_recheck"]
                self.assertNotEqual(base["recheck"],first["recheck"])
                folder=run/"bootstrap-rechecks"/base["recheck"]["id"]
                with patch.object(boundary.subprocess,"run",side_effect=AssertionError("historical query")):
                    # The public delivery producer and external digest consumer
                    # both call the production completeness rule. All native
                    # I/O in this control was replaced, including canary setup.
                    bundled=delivery.deliver(run,None,root/"delivery")
                    checked=delivery.verify_archive(root/"delivery",bundled["manifest_sha256"])
                    self.assertEqual(checked["execution_origin"],OFFLINE)
                    self.assertFalse(checked["readiness"]["technical_delivery_ready"])
                    for bad in ({}, {"bootstrap_recheck":None}, {"bootstrap_recheck":[]},
                                {"bootstrap_recheck":first},{"bootstrap_recheck":{**base,"sha256":"f"*64}},
                                {"bootstrap_recheck":{**base,"root":"/wrong"}},
                                {"bootstrap_recheck":base,"docker_engine_id":"other"}):
                        row={k:v for k,v in baseline.items() if k!="bootstrap_recheck"}
                        write(evidence,{**row,**bad})
                        with self.assertRaises(Invalid):
                            preflight.verify_archived_rechecks(run,seal,"caller-run",origin=OFFLINE)
                    write(evidence,{k:v for k,v in baseline.items() if k!="bootstrap_recheck"})
                    folder.rename(root/"moved-baseline")
                    with self.assertRaisesRegex(Invalid,"fresh bootstrap reference"):
                        preflight.verify_archived_rechecks(run,seal,"caller-run",origin=OFFLINE)
                    write(evidence,baseline)
                    with self.assertRaisesRegex(Invalid,"observation directory"):
                        preflight.verify_archived_rechecks(run,seal,"caller-run",origin=OFFLINE)
                    (root/"moved-baseline").rename(folder)
                    evidence.unlink()
                    with self.assertRaisesRegex(Invalid,"Completed stage ledger lacks"):
                        preflight.verify_archived_rechecks(run,seal,"caller-run",origin=OFFLINE)
                    write(evidence,baseline)
            self.assertNotEqual(first["recheck"],second["recheck"])
            self.assertEqual(sha(boot/"bootstrap-preflight.json"),digest)
            with patch.object(boundary.subprocess,"run",side_effect=AssertionError("historical query")):
                preflight.verify_archived_rechecks(run,seal,"caller-run",origin=OFFLINE)
            verify=lambda ref, **changes: preflight.verify_bootstrap_recheck(run,ref,profile,origin=OFFLINE,
                   **{"phase":"target-preflight","run_id":"caller-run","task_identity":seal["task_identity"],**changes})
            with self.assertRaisesRegex(Invalid,"different caller"):
                verify(second)
            with self.assertRaisesRegex(Invalid,"different caller"):
                verify(first,run_id="foreign-run")
            with self.assertRaisesRegex(Invalid,"approved basis"):
                verify({**first,"sha256":"0"*64})
            with self.assertRaisesRegex(Invalid,"Missing new bootstrap reuse reference"):
                verify({k:v for k,v in first.items() if k!="recheck"})
            folder=run/"bootstrap-rechecks"/first["recheck"]["id"]
            observation=read(folder/"RESULT.json")["observation"]
            captured=folder/"route-observations"/observation["snapshot_id"]
            (captured/"2-netstat.stdout").unlink()
            with self.assertRaisesRegex(Invalid,"incomplete or changed"):
                verify(first)



def fixture_result(seal, run, build, *, helper="sha256:"+"e"*64):
    cid, holder, network = "a"*64, "b"*64, "c"*64
    window, probe, endpoint = live_evidence(cid)
    initial, final = route_fixture()
    expected = boundary.restricted_ranges(boundary.parse_route_samples(initial).protected, ["172.19.0.0/16"])
    rules = fixture_nft_rows(expected)
    token = "f"*32
    bridge = {"Id":network,"Name":"portable-egress-"+token,"Labels":{boundary.EGRESS_LABEL:token},
              "Driver":"bridge","Scope":"local","EnableIPv6":False,"Internal":False,
              "Options":{"com.docker.network.bridge.enable_icc":"false"},
              "IPAM":{"Config":[{"Subnet":"172.19.0.0/16","Gateway":"172.19.0.1"}]},
              "Containers":{holder:{"IPv4Address":"172.19.0.2/16"}}}
    proof = {"kernel_rules":rules,"kernel_rules_sha256":identity(rules),
             "policy_sha256":identity(boundary.nft_policy(expected)),
             "execution_origin":OFFLINE,"attempt_token":token,"engine_id":build["docker_engine_id"],
             "namespace_before":"net:[42]","namespace_after":"net:[42]","route_initial":initial,"route_final":final,
             "bridge_initial":bridge,"bridge_final":bridge,
             "producer": "live_docker_namespace_public_egress_v1", "helper_image": helper, "netns": "net:[42]",
             "excluded_routes": expected, "excluded_routes_sha256": identity(expected),
             "probe": probe["public_egress"], "host_canary": {"endpoint": endpoint, "host_positive": True, "learner_denied": True},
             "deny_counter_increased": True, "namespace_owner_id": holder, "network_id": network}
    cleanup = {"matched_ids": [cid], "residual_ids": [], "public_boundary": {
        "containers": {"selected": [holder], "remaining":[]}, "networks": {"selected": [network], "remaining":[]}}}
    return {"public_live_window": window, "container": {"image":build["image_id"], "id":cid, "user":"1000:1000", "attempt_token":token,
                                                   "host_config":{"NetworkMode":"container:"+holder}},
            "probe": probe, "public_transport": proof}, cleanup


class PublicEntryTests(unittest.TestCase):
    def test_standalone_entry_exercises_stage_success_failures_and_cleanup(self):
        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root = Path(scratch).resolve()
            for outcome in ("constructor", "audit", "cleanup", "passed"):
                run, seal = fixture_run(root, name=outcome)
                write(run / "prepare.json", {"task_identity": seal["task_identity"], "profile":seal["profile"], "execution_origin":OFFLINE})
                build = {"task_identity": seal["task_identity"], "image_id":"sha256:"+"d"*64, "docker_engine_id":"fixture-engine",
                         "execution_origin":OFFLINE}
                proof, cleanup = fixture_result(seal, run, build)
                visited = []
                class Adapter:
                    def __init__(self, stage, submission, public, **kwargs):
                        visited.append(stage)
                        self.cleanup = {}
                        self.boundary = {}
                        self.stage = stage
                        self.public = public
                        self.case = outcome
                        if outcome == "constructor":
                            raise Blocked("controlled constructor failure")

                    def __enter__(self):
                        return self

                    def audit(self, *, missing):
                        self.assert_trusted_view(missing)
                        if self.case == "audit":
                            raise Blocked("controlled audit failure")
                        return proof

                    def assert_trusted_view(self, missing):
                        assert self.public.parent == self.stage and self.public.is_dir()
                        assert Path(missing[0]).is_file() and not (self.public / Path(missing[0]).name).exists()

                    def __exit__(self, *_exc):
                        visited.append("cleanup")
                        self.cleanup = {} if self.case == "cleanup" else cleanup

                result_path = run / "public-boundary-fixture/RESULT.json"
                with (patch("portable.reproduce.docker_ready", return_value="fixture-engine"),
                      patch("portable.reproduce.verified_build", return_value=build),
                      patch("portable.judge.public_boundary.verify_helper", return_value={"image":{"id":"sha256:"+"e"*64}}),
                      patch("portable.judge.local_judge.DockerShell", Adapter)):
                    if outcome == "passed":
                        result = cli.run_cli("reproduce", ["--example", "spatial-domain", "--run-root", str(run),
                                                         "--phase", "public-boundary-fixture"])
                        self.assertEqual(result["status"], "passed")
                        self.assertEqual(read(run/"reproduction.json")["proofs"]["network_isolation"], sha(result_path))
                        self.assertEqual(verify_public_fixture(result_path.parent, seal, run.name, sha(result_path), build).status, "fixture_only")
                    else:
                        with self.assertRaises(Blocked):
                            cli.run_cli("reproduce", ["--example", "spatial-domain", "--run-root", str(run),
                                                     "--phase", "public-boundary-fixture"])
                        self.assertEqual(read(result_path)["status"],"blocked")
                        self.assertFalse((run/"reproduction.json").exists())
                self.assertFalse(visited[0].exists())
                self.assertEqual(visited[1:], [] if outcome == "constructor" else ["cleanup"])

    def test_fresh_formal_audit_consumes_original_dns_and_terminal_clocks(self):
        with tempfile.TemporaryDirectory() as scratch, offline_io():
            public = Path(scratch)
            cid = "a"*64
            window, sample, endpoint = live_evidence(cid)
            for outcome in ("passed", "empty_dns", "wrong_peer", "tls_failure", "short_lease",
                            "end_equals", "end_after", "no_monotonic", "clock_rollback", "wrong_pid"):
                probe = deepcopy(sample)
                pin = deepcopy(window["pin"])
                end_utc, end_mono = (5,14)
                terminal = dict(window["after"])
                if outcome == "empty_dns":
                    probe["public_egress"]["dns"].update(resolved=[], dns_error="gaierror")
                elif outcome == "wrong_peer":
                    probe["public_egress"]["web"][1]["peer"] = "198.18.1.1"
                elif outcome == "tls_failure":
                    probe["public_egress"]["web"][1]["tls_verified"] = False
                elif outcome == "short_lease":
                    pin["dns_response"]["Answer"][0]["TTL"] = 5
                    raw = json.dumps(pin["dns_response"])
                    pin.update(ttl=5, expires=6, expires_monotonic=15, dns_response_raw=raw,
                               dns_response_sha256=hashlib.sha256(raw.encode()).hexdigest())
                elif outcome == "end_equals":
                    end_utc, end_mono = (51,60)
                elif outcome == "end_after":
                    end_utc, end_mono = (52,61)
                elif outcome == "no_monotonic":
                    pin.pop("received_monotonic")
                elif outcome == "clock_rollback":
                    end_utc, end_mono = (0,14)
                elif outcome == "wrong_pid":
                    terminal["pid"] += 1
                shell = object.__new__(DockerShell)
                shell.boundary = {}
                shell.public = public
                shell.required_packages = {}
                shell.profile = PROFILES[OFFICIAL]
                shell.memory = 8*1024**3
                probe["task_entries"] = public_manifest(public)
                holder = object.__new__(boundary.PublicBoundary)
                holder.netns, holder.denied, holder.gateway = "net:[42]", ["192.168.0.0/16"], "172.19.0.1"
                holder.network, holder.owner, holder.image_id = "c"*64, "b"*64, "sha256:"+"d"*64
                holder.rules, holder.ruleset = "synthetic", []
                holder.routes = holder.last_routes = boundary.parse_route_samples(route_fixture()[0])
                holder.token, holder.engine_id, holder.last_namespace = "f"*32, "fixture-engine", "net:[42]"
                holder.initial_bridge = holder.last_bridge = {}
                holder.execution_origin = OFFLINE
                shell.public_boundary = holder
                with (patch.object(holder, "check_live"), patch.object(holder, "counter", side_effect=[0, 1]),
                      patch.object(shell, "main_identity", side_effect=[window["before"], terminal]),
                      patch.object(shell, "run", return_value={"exit_code":0,"timed_out":False,"output":json.dumps(probe)}) as command,
                      patch("portable.judge.public_boundary.host_canary", return_value=nullcontext(endpoint)),
                      patch("portable.network_controls.issue_pin", return_value=pin),
                      patch("portable.network_controls.host_request_web", return_value=window["host_web"]) as host,
                      patch("time.time", side_effect=[1, 2.5, 3, end_utc]),
                      patch("time.monotonic", side_effect=[10, 11.5, 12, end_mono])):
                    if outcome == "passed":
                        self.assertIn("public_transport", shell.audit())
                    else:
                        with self.assertRaises((Blocked, Invalid), msg=outcome):
                            shell.audit()
                        self.assertNotIn("public_transport", shell.boundary)
                    if outcome in {"short_lease", "no_monotonic"}:
                        host.assert_not_called()
                        command.assert_not_called()


class ScopeAndProtocolTests(unittest.TestCase):
    def test_native_task_source_excludes_selectors_and_noncanonical_local_path(self):
        baseline = job_config()
        common = {"job_name":"oracle","agent":"oracle","task_path":"/fixture/task","kwargs":{}}
        self.assertEqual(acceptance.native_job_config(baseline, **common), baseline)
        for addition in ({"git_url":"https://invalid.example/example"}, {"git_commit_id":"a"*40},
                         {"name":"other","ref":"latest"}, {"source":"unapproved"}, {"override":None},
                         {"path":"relative"}, {"path":"/fixture/../task"}, {"path":"/fixture/other"}):
            changed = {**baseline, "tasks":[{**baseline["tasks"][0], **addition}]}
            with self.assertRaisesRegex(Invalid,"LocalTaskId"):
                acceptance.native_job_config(changed, **common)

    def test_route_protects_concrete_addresses_beneath_proven_tun_transit(self):
        routes = ("Internet:\nDestination Gateway Flags Netif Expire\n"
                  "default 192.168.1.1 UG en0\n0/2 link#9 U utun6\n64/2 link#9 U utun6\n"
                  "128/2 link#9 U utun6\n192/2 link#9 U utun6\n"
                  "104.18.1.12 192.168.1.1 UGHS en0\n"
                  "192.168.1 link#4 U en0\n198.18/15 link#9 U utun6\n")
        interfaces = ("en0: flags=1<UP,RUNNING>\n inet 192.168.1.5 netmask 0xffffff00\n"
                      " inet 104.18.10.20 netmask 0xffffffff\n"
                      "utun6: flags=51<UP,POINTOPOINT,RUNNING>\n"
                      " inet 198.18.0.2 --> 198.18.0.1 netmask 0xffffffff\n")
        names = {"en0":4,"utun6":9}
        protected, _ = boundary.host_routes(routes, interfaces, names)
        denied = boundary.restricted_ranges(protected, ["172.20.0.0/16"])
        import ipaddress
        def denied_ip(address):
            return any(ipaddress.IPv4Address(address) in ipaddress.IPv4Network(net) for net in denied)
        for address in ("192.168.1.2","172.20.0.4","198.18.0.2","104.18.10.20","169.254.169.254"):
            self.assertTrue(denied_ip(address), address)
        for address in ("104.18.1.12","104.20.23.154","1.1.1.1"):
            self.assertFalse(denied_ip(address), address)
        for bad in (routes.replace(" U utun6"," Z utun6",1), routes+"default 192.168.1.2 UG en0\n",
                    routes.replace("64/2 link#9 U utun6","65/2 link#9 U utun6"),
                    routes.replace("64/2 link#9 U utun6","64/2 link#9 UScg utun6"),
                    routes+"104.18.2.20 link#9 UHI utun6\n", routes.replace("128/2 link#9 U utun6\n","")):
            with self.assertRaises(Blocked):
                boundary.host_routes(bad, interfaces, names)
        with self.assertRaises(Blocked):
            boundary.host_routes(routes, interfaces, {**names,"utun6":8})

    def test_nft_initial_semantics_require_dns_then_general_ipv4_transport(self):
        table = {"family":"inet","table":boundary.TABLE}
        rows = fixture_nft_rows()
        boundary.require_kernel_policy(rows, ["192.168.0.0/16"])
        self.assertIn("meta l4proto { tcp, udp } accept", boundary.nft_policy(["192.168.0.0/16"]))
        diverted = deepcopy(rows)
        diverted.insert(4, {"rule":{**table,"chain":"output","expr":[{"accept":None}]}})
        with self.assertRaises(Blocked):
            boundary.require_kernel_policy(diverted, ["192.168.0.0/16"])

    def test_scientific_stage_claim_pins_attachments_and_cannot_clear_known_data(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            _, known = fixture_run(root)
            self.assertTrue(prevents_admission(known, decision={"verdict":"approve"}))
            packet = root / "request.json"
            artifacts = root / "analysis"
            artifacts.mkdir()
            context = {"role":"Reviewer","phase":"scientific-admission","judge_receipt_sha256":"a"*64,
                       "score_receipt_sha256":"b"*64, "control_packet":{
                           name:{"receipt":"controls.json","attachments":["original.log"]}
                           for name in ("comparator","public_answer_recovery","scorer_sensitivity")}}
            write(packet, {"context":context,"inputs":{"controls.json":{"type":"file"},"original.log":{"type":"file"}}})
            decisions = {"context_sha256":identity(context),"outcome":"approve",
                         "calibration":{"judge":"a"*64,"score":"b"*64},
                         "controls":{name:{"method":"Offline interface fixture","evidence":["controls.json","original.log"],"conclusion":"supported"}
                                     for name in ("comparator","public_answer_recovery","scorer_sensitivity")}}
            (artifacts/"review.md").write_text("Synthetic role protocol control only.")
            write(artifacts/"analysis.json",decisions)
            self.assertEqual(claim(packet, artifacts)["phase"],"scientific-admission")
            decisions["controls"]["public_answer_recovery"]["evidence"] = ["unlisted"]
            write(artifacts/"analysis.json",decisions)
            with self.assertRaises(Invalid):
                claim(packet,artifacts)


def synthetic_compose(stage, project, role, attempt, *, sidecar=False):
    from portable.harbor_observer import SIDECAR
    from portable.judge.public_boundary import NFT_IMAGE

    definition = attempt["native_contract"]["definitions"][role]
    ref = "hb__" + definition["environment_id"]
    sandbox = attempt["native_contract"]["task_path"] + "/" + definition["directory"]
    cpu=2 if role=="verifier" else 4
    network=("service:"+SIDECAR if sidecar else "none") if role=="verifier" else None
    definition_fields={"image":ref,"cpus":cpu,"mem_limit":("2048m" if role=="verifier" else "8192m")}
    if network:
        definition_fields["network_mode"]=network
    if sidecar:
        definition_fields["depends_on"]={SIDECAR:{"condition":"service_healthy"}}
    dynamic=json.dumps({"services":{"main":definition_fields}})
    base_yaml = ('services:\n  main:\n    build:\n      context: ${CONTEXT_DIR}\n'
                 '    pull_policy: build\n    command: [ "sh", "-c", "sleep infinity" ]\n')
    sidecar_yaml = ('services:\n  harbor-docker-egress-control-sidecar:\n    image: ${EGRESS_CONTROL_SIDECAR_IMAGE_NAME}\n'
        '    entrypoint: ["/opt/egress-sidecar/entrypoint.sh"]\n    init: true\n    environment:\n'
        '      EGRESS_CONTROL_INITIAL_NETWORK_MODE: ${EGRESS_CONTROL_INITIAL_NETWORK_MODE:-public}\n'
        '      EGRESS_CONTROL_INITIAL_ALLOWED_HOSTS: ${EGRESS_CONTROL_INITIAL_ALLOWED_HOSTS:-}\n'
        '    cap_add:\n      - NET_ADMIN\n      - NET_RAW\n    healthcheck:\n'
        '      test: ["CMD", "test", "-f", "/tmp/harbor-docker-egress-control-sidecar.ready"]\n'
        '      interval: 1s\n      timeout: 5s\n      retries: 30\n')

    def config(layer_ids):
        body = json.dumps({"os":"linux","architecture":"arm64","rootfs":{"type":"layers","diff_ids":layer_ids}}).encode()
        digest = hashlib.sha256(body).hexdigest()
        return {"id":"sha256:"+digest,"diff_ids":layer_ids,"config_sha256":digest}, body

    image, raw = config([*attempt["native_contract"]["base_diff_ids"],"sha256:"+"d"*64])
    base = {"registry_ref":NFT_IMAGE,"id":"sha256:"+"8"*64,"platform":"linux/arm64","layers":["sha256:"+"9"*64]}
    ancillary, ancillary_raw = config([*base["layers"],"sha256:"+"e"*64])
    sidecar_ref = attempt["native_contract"]["sidecar_ref"]
    sources = [("/locked/harbor/environments/docker/docker-compose-build.yaml","static",base_yaml)]
    if sidecar:
        sources.append(("/locked/harbor/environments/docker/docker-compose-egress-control.yaml","static",sidecar_yaml))
    sources.append((str(stage/"tmp/mock"/(project+"-docker-compose-resources.json")),"generated",dynamic))
    filenames = [name for name, _, _ in sources]
    for op in ("build","up"):
        root = stage / "compose-capture" / project / op
        root.mkdir(parents=True)
        files = []
        for i, (path, kind, text) in enumerate(sources):
            archived = f"input-{i:02d}." + ("json" if kind=="generated" else "yaml")
            (root/archived).write_text(text)
            files.append({"file":path,"kind":kind,"artifact":archived,"sha256":sha(root/archived)})
        env={"CONTEXT_DIR":sandbox}
        if sidecar:
            env["EGRESS_CONTROL_SIDECAR_IMAGE_NAME"]=sidecar_ref
        from portable.compose_contract import effective
        write(root/"resolved.json",effective(root,files,env,project,sandbox))
        argv = ["compose","--project-name",project,"--project-directory",sandbox]
        for path in filenames:
            argv.extend(["-f",path])
        argv.extend([op] if op=="build" else ["up","--detach","--wait"])
        write(root/"before.json",{"argv":argv,"cwd":sandbox,"files":files,"resolved_sha256":sha(root/"resolved.json"),
                                 "engine":attempt["docker_engine_id"],"context":definition["entries"],
                                 "operation":op,"execution_origin":OFFLINE,"interpolation":env,"renderer":{"kind":"offline_compose_standin"}})
        (root/"image-config.json").write_bytes(raw)
        holder = None
        if sidecar:
            (root/"sidecar").mkdir()
            (root/"sidecar/image-config.json").write_bytes(ancillary_raw)
            holder={"base":base,"derived":{**ancillary,"ref":sidecar_ref}}
        write(root/"completed.json",{"image":{**image,"ref":ref},"exit":0,"sidecar":holder,
                                     "before_sha256":sha(root/"before.json"),"execution_origin":OFFLINE})
    main = {"id":image["id"],"lookup_id":image["id"],"ref":ref,"os":"linux","architecture":"arm64","layers":image["diff_ids"]}
    helper = {"id":ancillary["id"],"lookup_id":ancillary["id"],"ref":sidecar_ref,
              "os":"linux","architecture":"arm64","layers":ancillary["diff_ids"],"base_layers":base["layers"]}
    return main, helper, filenames



def synthetic_engine_observation(root, name, task, attempt, trial, *, include_sidecar=False):
    """Produce the external Engine event stream and inspect stand-ins for one native trial."""
    from portable.harbor_observer import METHOD, PROJECT_KEY, SERVICE_KEY, SIDECAR, SIDECAR_CONTENT, native_policy_text, observer_policy_digest, projects

    contract = attempt["native_contract"]
    stage = root / f"{name}-runtime"
    rows = []
    inspections = {}
    for index, (project, role) in enumerate(projects(trial).items(), 1):
        cid = str(index)*64
        verifier = role == "verifier"
        use_holder = verifier and include_sidecar
        image, helper, filenames = synthetic_compose(stage,project,role,attempt,sidecar=use_holder)
        ref = image["ref"]
        ram = (2 if verifier else 8)*1024**3
        cpus = 2 if verifier else 4
        row = {"project":project,"service":"main","container_id":cid,"user":"root" if verifier else "solver","mounts":[],
               "image_id":image["id"],"image":image,"compose_files":filenames,
               "host":{"binds":[],"pid_mode":"","ipc_mode":"private","port_bindings":{},"cap_add":[],"privileged":False,"devices":[],
                       "device_requests":[],"ram_limit_bytes":ram,"memory_plus_swap_limit_bytes":2*ram,"cpu_nanos":cpus*10**9,
                       "network_mode":"container:"+"3"*64 if use_holder else "none" if verifier else "bridge"}}
        write(stage/"inspect"/f"{cid}.json",row)
        attributes = {PROJECT_KEY:project,SERVICE_KEY:"main","image":ref}
        rows.append({"Action":"start","Actor":{"ID":cid,"Attributes":attributes},"timeNano":1})

        def exec_events(command, event_id):
            for point, action in enumerate(("exec_create: "+command,"exec_start: "+command,"exec_die")):
                rows.append({"Action":action,"Actor":{"ID":cid,"Attributes":{**attributes,"execID":event_id,"exitCode":"0"}},
                             "timeNano":3_100_000_000 + point*20_000_000})

        paths = {path:{"present":False} for path in ("/data/private","/run/docker.sock","/var/run/docker.sock",
                 "/state/auth.json","/root/.codex","/home/solver/.codex","/tests","/tests/truth","/solution",
                 "/solution/solve.sh","/submission/run.py")}
        for path in (["/tests","/tests/test.sh","/submission/output"] if verifier else ["/task"]):
            paths[path] = {"readable":True,"executable":True,"present":True}
        pin = synthetic_pins()[0]
        probe = {"uid":0 if verifier else 1000,"gid":0 if verifier else 1000,"paths":paths,"content":contract[role],
                 "membership":"0::/","netns":f"net:[{index}]","pin":pin,"pin_sha256":identity(pin),
                 "limits":{"cpu.max":f"{cpus*100000} 100000","memory.max":str(ram)}}
        if verifier:
            nonce = "e"*32
            context = {"subject_sha256":identity(attempt),"trial":trial,"container_id":cid,"role":role,"method":METHOD,
                       "observer_policy_sha256":observer_policy_digest(),"nonce":nonce}
            probe["pair"] = synthetic_pairs(context, probe["netns"])
            if use_holder:
                holder_id = "3"*64
                holder = {**row,"service":SIDECAR,"container_id":holder_id,"image":helper,"image_id":helper["id"],
                          "host":{**row["host"],"cap_add":["NET_ADMIN","NET_RAW"],"network_mode":"bridge",
                                  "ram_limit_bytes":0,"memory_plus_swap_limit_bytes":0,"cpu_nanos":0}}
                write(stage/"inspect"/f"{holder_id}.json",holder)
                write(stage/"inspect"/f"{holder_id}.probe.json",{"netns":probe["netns"]})
                rows.append({"Action":"start","Actor":{"ID":holder_id,"Attributes":{**attributes,SERVICE_KEY:SIDECAR,
                             "image":helper["ref"]}},"timeNano":1})
                inspections[holder_id] = False
                probe["sidecar_policy"] = {"container_id":holder_id,"content":SIDECAR_CONTENT,"allowlist":"",
                                           "resolver":"127.0.0.11","rules":"\n".join(native_policy_text("127.0.0.11"))}
            exec_events("python observed "+nonce,"pair")
            exec_events("bash -c (/tests/test.sh) > /logs/verifier/test-stdout.txt 2>&1","verifier")
        else:
            probe["verifier_tls"] = {"host":pin["host"],"sni":pin["host"],"port":443,"peer":pin["ip"],"connected":True,
                                     "tls_verified":True,"socket_connected":True,"status":200,"started":3,"ended":4,
                                     "started_monotonic":100,"ended_monotonic":101,"clock_domain":"docker-linux-local-monotonic-v1"}
            proc = {"id":cid,"pid":121,"netns":probe["netns"],"running":True,"started_at":"fixture"}
            probe["learner_window"] = {"before":proc,"after":proc,"origin_clock":observed_clock(.5),
                                       "reserve_clock":observed_clock(2.5),"dispatch_clock":observed_clock(2.75),
                                       "collected_clock":observed_clock(4.25),"terminal_clock":observed_clock(4.5)}
            if name == "oracle":
                exec_events("bash -c (/solution/solve.sh) > /logs/agent/oracle.txt 2>&1","oracle")
        write(stage/"inspect"/f"{cid}.probe.json",probe)
        inspections[cid] = False

    stream = stage/"docker-events.jsonl"
    stream.write_text("".join(json.dumps(event)+"\n" for event in rows))
    job = root / "jobs"
    controlled_tmp = str(stage/"tmp")
    receipt = root/f"{name}-command.json"
    write(receipt, {"argv":["/fixture/harbor", *acceptance.trial_command(task, job, name, name)],"tempfile_gettempdir":controlled_tmp})
    result = root/f"{name}-command-result.json"
    write(result, {"subject":attempt,"exit":0,"error":None,"command_sha256":sha(receipt),
                   "harbor_runtime_files":acceptance.HARBOR_RUNTIME_FILES,"execution_origin":OFFLINE,
                   "started_utc":"2026-12-07T00:00:00Z","finished_utc":"2026-12-07T00:02:00Z"})
    observer = stage/"observer.json"
    write(observer, {"producer":"docker_engine_live_observer_v2","subject":attempt,"engine":contract["engine"],"stream_open":True,
                     "execution_origin":OFFLINE,"errors":[],"temporary_files_observed":["tmp/made-by-trial/docker-compose-resources.json"],
                     "inspections":list(inspections),"residual":inspections,"tempdir":controlled_tmp,
                     "artifacts":{p.relative_to(stage).as_posix():sha(p) for p in (stream,*sorted((stage/"inspect").glob("*")),*(p for p in (stage/"compose-capture").rglob("*") if p.is_file()))}})
    return {"observer_sha256":sha(observer),"command_result_sha256":sha(result)}


def synthetic_native_baselines(run, _runtime, destination, *, engine_id, run_id=None):
    from portable.integrity import inventory
    from portable.workflow import check_seal
    from test_stage_b import official_fixture

    task, seal = check_seal(run)
    run_id = run_id or run.name
    write(destination/"lint.json", [])
    trials = {}
    for name, reward in (("oracle",1),("nop",0)):
        trial = "Frozen__ABC"
        job = destination/"jobs"/name
        raw = official_fixture(job/trial/"result.json",task,name,reward=reward)
        write(job/trial/"result.json",raw)
        config = job_config()
        config.update(job_name=name,jobs_dir=str(destination/"jobs"),tasks=[{"path":str(task)}])
        config["environment"]["force_build"] = True
        config["agents"][0].update(raw["config"]["agent"])
        write(job/"config.json",config)
        write(job/"result.json", {"schema_version":1,"n_total_trials":1,"started_at":"2026-12-07T00:00:00",
             "finished_at":"2026-12-07T00:01:00","stats":{"n_completed_trials":1,"n_errored_trials":0,
             "n_cancelled_trials":0,"n_retries":0}})
        frozen = acceptance.attempt_subject(seal,run_id,name,"baselines/"+name,engine_id=engine_id,task=task)
        observations = synthetic_engine_observation(destination,name,task,frozen,trial)
        observed = acceptance.check_trial_engineering(destination,name,observations,frozen,trial,PROFILES[OFFICIAL])
        if observed["status"] != "passed":
            raise AssertionError(observed)
        summary = acceptance.trial_result(job,reward,agent=name,task=task,task_source={"name":"fixture","checksum":"1"*64})
        trials[name] = {**summary,"engine_observation":observations,"engineering":observed}

    output = destination/"jobs/oracle/Frozen__ABC/artifacts/output"
    output.mkdir(parents=True)
    result = {"producer":"harbor_engineering_acceptance_v2","status":"passed","subject":readiness.subject(seal,run_id),"execution_origin":OFFLINE,
              "docker_engine_id":engine_id,"lint_sha256":sha(destination/"lint.json"),"trials":trials,
              "oracle_output":inventory(output)}
    write(destination/"receipt.json",result)
    return result


class TechnicalClosureTests(unittest.TestCase):
    def test_standalone_and_workflow_reverify_engineering_delivery(self):
        import os
        from portable.integrity import inventory
        from test_repair_748 import state_for
        runtime = ROOT/".runtime"
        with tempfile.TemporaryDirectory() as scratch, offline_io():
            root = Path(scratch).resolve()
            for entry in ("reproduce","workflow"):
                prepared,seal = fixture_run(root,name=entry if entry=="reproduce" else "prepare-B", example_name="spatial-domain")
                run = prepared if entry == "reproduce" else root/entry
                write(prepared/"scientific-controls/metrics.json",{"fixture":"offline only"})
                write(prepared/"scientific-equivalence/RESULT.json",{"fixture":"offline only"})
                (prepared/"prepare.log").write_text("Offline construction.")
                (prepared/"scientific-controls.log").write_text("Not scientific evidence.")
                write(prepared/"prepare.json", {"task_identity":seal["task_identity"],"profile":seal["profile"],
                      "backend":seal["backend"],"seal_file_sha256":sha(prepared/"frozen/seal.json"),
                      "prepare_log_sha256":sha(prepared/"prepare.log"),"controls_log_sha256":sha(prepared/"scientific-controls.log"),
                      "execution_origin":OFFLINE,"source":seal["source"],"data":seal["data"],"status":"passed",
                      "run_kind":"example_preparation","original_sources":29,"public_identity":seal["hashes"]["public"],
                      "private_manifest_sha256":sha(prepared/"private/manifest.json"),
                      "science_controls_sha256":sha(prepared/"scientific-controls/metrics.json"),
                      "scientific_equivalence_sha256":sha(prepared/"scientific-equivalence/RESULT.json")})
                if entry == "workflow":
                    argv=["engineering-import-prepared","--run",str(run),"--prepared-run",str(prepared),
                          "--prepared-seal-sha256",sha(prepared/"frozen/seal.json"),
                          "--prepare-receipt-sha256",sha(prepared/"prepare.json")]
                    with self.assertRaises(Invalid):
                        cli.run_cli("workflow", [*argv[:-1],"0"*64])
                    result = cli.run_cli("workflow",argv)
                    self.assertEqual(result["role_backed"],False)
                    self.assertEqual(read(run/"state.json")["proof"],{})
                    for command in ("score","scientific-review-export","revision"):
                        extra = ["--reason","not allowed"] if command=="revision" else []
                        with self.assertRaises(Blocked):
                            cli.run_cli("workflow",[command,"--run",str(run),*extra])
                task = run/"frozen/task"
                build = {"task_identity":seal["task_identity"],"status":"passed","profile":seal["profile"],"source":seal["source"],
                         "image_id":"sha256:"+"d"*64,"docker_engine_id":"fixture-engine",
                         "execution_origin":OFFLINE,"context_sha256":identity(inventory(task/"environment")),"dockerfile_sha256":sha(task/"environment/Dockerfile"),
                         "base":read(ROOT/"locks/upstream.json")["base_image"],
                         "base_config_sha256":sha(ROOT/"locks/base-rootfs.json")}
                common = ["--run-root",str(run),"--example","spatial-domain","--runtime-root",str(runtime)]
                cli_run = ["--run",str(run),"--runtime-root",str(runtime)]
                run_id = read(run/"state.json")["id"] if entry == "workflow" else run.name
                def build_external(_task,_seal,destination):
                    write(destination/"receipt.json",build)
                    write(destination/"cleanup.json",{"residual_ids":[]})
                    return build

                proof, cleanup = fixture_result(seal,run,build)
                helper_image = {"id":"sha256:"+"e"*64,"layers":["sha256:"+"7"*64],
                                "registry_ref":boundary.NFT_IMAGE,"platform":"linux/arm64"}

                def docker_external(*argv, **_options):
                    self.assertEqual(argv, ("image","inspect",boundary.NFT_IMAGE))
                    return SimpleNamespace(stdout=json.dumps([{"Architecture":"arm64","Os":"linux","Id":helper_image["id"],
                        "RootFS":{"Layers":helper_image["layers"]},"Config":{"Volumes":None},
                        "RepoDigests":["gogost/gost@"+boundary.NFT_IMAGE.split("@")[1]]}]))

                class Adapter:
                    def __init__(self,*_args,**_kwargs):
                        self.cleanup = cleanup
                    def __enter__(self):
                        return self
                    def __exit__(self,*_exc):
                        return False
                    def audit(self,*,missing):
                        return proof

                with (patch("portable.images.docker_ready", return_value="fixture-engine"),
                      patch("portable.images.docker", side_effect=docker_external),
                      patch("portable.reproduce.docker_ready", return_value="fixture-engine"),
                      patch("portable.live.docker_ready", return_value="fixture-engine"),
                      patch("portable.cli.live.docker_ready", return_value="fixture-engine"),
                      patch("portable.reproduce.fresh_build", side_effect=build_external),
                      patch("portable.live.fresh_build", side_effect=build_external),
                      patch("portable.reproduce.baselines", side_effect=synthetic_native_baselines),
                      patch("portable.live.baselines", side_effect=synthetic_native_baselines),
                      patch("portable.judge.local_judge.DockerShell",Adapter)):
                    if entry == "reproduce":
                        for phase in ("official","helper","build","public-boundary-fixture","baselines"):
                            result=cli.run_cli("reproduce",[*common,"--phase",phase])
                    else:
                        for phase in ("validate-official","prepare-helper","build","accept","public-export","fixture-public"):
                            result=cli.run_cli("workflow",[phase,*cli_run])

                archive=root/f"{entry}-archive"
                receipt=cli.run_cli("workflow",["archive",*cli_run,"--delivery-root",str(archive)])
                digest=receipt["manifest_sha256"]
                verified=cli.run_cli("workflow",["verify-archive","--archive-root",str(archive),"--expected-manifest-sha256",digest])
                self.assertFalse(verified["readiness"]["technical_delivery_ready"], verified)
                self.assertEqual(verified["execution_origin"],OFFLINE)
                self.assertEqual(verified["readiness"]["axes"]["runtime_reproduction"]["status"],"fixture_only")
                self.assertEqual(verified["readiness"]["axes"]["network_isolation"]["status"],"fixture_only")
                normal = json.loads(subprocess.check_output([str(ROOT/"scripts/workflow"),"verify-archive","--archive-root",
                                                            str(archive),"--expected-manifest-sha256",digest], cwd=ROOT))
                self.assertFalse(normal["readiness"]["technical_delivery_ready"])
                self.assertEqual(normal["execution_origin"],OFFLINE)
                self.assertFalse(verified["readiness"]["submission_ready"])
                self.assertFalse(verified["readiness"]["example_science_ready"])
                self.assertEqual(verified["readiness"]["axes"]["scientific_validity"]["reason"],"blocked_public_label_recovery")
                with self.assertRaises(Invalid):
                    delivery.verify_archive(archive,"0"*64)
                status=root/f"{entry}-candidate"
                if os.environ.get("PORTABLE_E48_TEST_PACKAGE_OUTPUT") == "1":
                    candidate=json.loads(subprocess.check_output([str(ROOT/"scripts/package-release"),"--version","v0.2.0","--output",str(status),"--repro-run-root",str(run),
                          "--delivery-archive-root",str(archive),"--delivery-manifest-sha256",digest],cwd=ROOT))
                    self.assertFalse(candidate["readiness"]["technical_delivery_ready"])
                    self.assertFalse(candidate["readiness"]["submission_ready"])
                raw=archive/"evidence"/run_id/"raw"
                for changed in (raw/"public-helper.json",raw/"acceptance/jobs/nop/config.json"):
                    saved=changed.read_bytes()
                    changed.write_bytes(b"{}")
                    with self.assertRaises(Invalid):
                        delivery.verify_archive(archive,digest)
                    changed.write_bytes(saved)


class IndependentReviewerTests(unittest.TestCase):
    def test_actual_turn_consumer_accepts_only_independent_scoped_protocol(self):
        from uuid import uuid4
        from portable import workflow
        from portable.scientific_review import verified_review
        from test_repair_748 import state_for

        with tempfile.TemporaryDirectory() as scratch:
            root=Path(scratch).resolve()
            run,seal=fixture_run(root,lock=False)
            task=run/"frozen/task"
            write(run/"config.json",{"test":"offline protocol only"})
            state=state_for(run,seal)
            state.update(state="easy",revision=1,history=[],role_import_sha256={},accepted_score_attempt=1,
                         config_sha256=sha(run/"config.json"))
            write(run/"state.json",state)
            judge_thread=str(uuid4())
            write(run/"judge/receipt/receipt.json",{"thread_id":judge_thread})
            write(run/"score-attempts/0001/harbor/receipt.json",{"fixture":"score"})
            write(run/"roles/1-Builder/scientific-controls.json",{"fixture":"isolated control input"})
            (run/"plan").mkdir()
            (run/"plan"/"frozen.md").write_text("Only a synthetic role protocol test.")
            citations=["controls.json","plan/frozen.md"]
            write(run/"role-controls/artifacts/controls.json",{"status":"passed","scope":"offline reviewer fixture"})
            context={"role":"Reviewer","phase":"scientific-admission","revision":1,
                     "subject":readiness.subject(seal,state["id"]),"judge_receipt_sha256":"a"*64,"score_receipt_sha256":"b"*64,
                     "control_packet":{key:{"receipt":citations[0],"attachments":citations[1:]}
                                       for key in ("public_answer_recovery","comparator","scorer_sensitivity")}}
            opts=["--run",str(run)]
            with patch("portable.scientific_review.context_for",return_value=context):
                exported=cli.run_cli("workflow",["scientific-review-export",*opts])
                request=Path(exported["request"])
                artifacts=root/"role-output"
                write(artifacts/"analysis.json",{"outcome":"approve","context_sha256":identity(context),
                      "calibration":{"judge":"a"*64,"score":"b"*64},
                      "controls":{key:{"method":"synthetic protocol control","evidence":citations,"conclusion":"supported"}
                                  for key in context["control_packet"]}})
                (artifacts/"review.md").write_text("Synthetic proof of the consumer only.")
                attested=cli.run_cli("workflow",["role-attest", "--request",str(request),"--artifacts",str(artifacts)])
                turn=str(uuid4())
                log=root/"reviewer-rollout.jsonl"

                def record(thread, *, effort):
                    rows = [
                        {"type":"session_meta","payload":{"id":thread,"session_id":thread,"cli_version":"0.174.0",
                                                        "model_provider":"openai"}},
                        {"type":"event_msg","payload":{"type":"task_started","turn_id":turn}},
                        {"type":"turn_context","payload":{"turn_id":turn,"model":"gpt-6-astra","effort":effort}},
                        {"type":"event_msg","payload":{"type":"task_complete","turn_id":turn,
                                                      "last_agent_message":json.dumps(attested)}}]
                    log.write_text("".join(json.dumps(row)+"\n" for row in rows))

                args=["scientific-review-import",*opts,"--artifacts",str(artifacts),"--rollout",str(log),"--turn-id",turn]
                record(judge_thread,effort="ultra")
                with self.assertRaisesRegex(Invalid,"cannot reuse a Judge"):
                    cli.run_cli("workflow",args)
                independent=str(uuid4())
                record(independent,effort="high")
                with self.assertRaisesRegex(Invalid,"model mismatch"):
                    cli.run_cli("workflow",args)
                record(independent,effort="ultra")
                accepted=cli.run_cli("workflow",args)
                updated=read(run/"state.json")
                self.assertEqual(accepted["decision"],"approve")
                self.assertFalse(workflow.scientific_example_excluded(task,seal,run=run,state=updated))
                self.assertEqual(verified_review(run,task,updated,seal)["verdict"],"approve")
                (run/"roles/1-Reviewer-scientific-admission/rollout.jsonl").write_text("{}\n")
                with self.assertRaisesRegex(Invalid,"artifacts changed"):
                    verified_review(run,task,updated,seal)

    def test_helper_cold_start_uses_only_the_locked_platform_and_subject(self):
        from subprocess import CalledProcessError

        with tempfile.TemporaryDirectory() as scratch:
            run,seal=fixture_run(Path(scratch))
            image={"Architecture":"arm64","Os":"linux","Id":"sha256:"+"a"*64,"RootFS":{"Layers":["sha256:"+"b"*64]},
                   "Config":{"Volumes":None},"RepoDigests":["gogost/gost@"+boundary.NFT_IMAGE.split("@")[1]]}
            with (patch("portable.images.docker_ready",return_value="fixture-engine"),
                  patch("portable.images.docker",side_effect=[CalledProcessError(1,["fixture-inspect"]),
                        SimpleNamespace(stdout="pulled synthetic"),SimpleNamespace(stdout=json.dumps([image])),
                        SimpleNamespace(stdout=json.dumps([image]))]) as docker):
                result=boundary.prepare_helper(run,seal,"this-run","fixture-engine")
                self.assertEqual(result["action"],"pinned_registry_pull")
                self.assertEqual(docker.call_args_list[1].args,("pull","--platform","linux/arm64",boundary.NFT_IMAGE))
                path=run/"public-helper.json"
                self.assertEqual(boundary.verify_helper(path,seal,"this-run","fixture-engine",live=True),result)
                with self.assertRaises(Invalid):
                    boundary.verify_helper(path,seal,"different-run","fixture-engine")
