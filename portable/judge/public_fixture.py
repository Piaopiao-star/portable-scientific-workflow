"""No-model fixture and controller-bound authorization for public Judge attempts."""
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

from portable.evidence_origin import current, evidence_origin, require_origin, operational_status
from portable.integrity import Blocked, Invalid, read, sha, subtree, verify, write
from portable.profiles import OFFICIAL, backend_contract, from_seal
from portable.readiness import VerifiedEvidence, subject

from .public_boundary import PolicyMismatch, UnsupportedTopology, nft_policy, policy_implementation_digest, route_scope, verify_live_window, verify_protected_routes


def require_cleanup(cleanup):
    if (cleanup.get("residual_ids") != [] or set(cleanup.get("public_boundary", {})) != {"containers", "networks"}
            or any(row.get("remaining") != [] for row in cleanup["public_boundary"].values())):
        raise Blocked("Public fixture cleanup could not prove absence of owned containers and networks")


def exercise(public, seal, build, run_id, destination, *, bootstrap_recheck=None):
    from .local_judge import DockerShell

    if (from_seal(seal).name != OFFICIAL or build["task_identity"] != seal["task_identity"]
            or seal.get("backend") != backend_contract(from_seal(seal))):
        raise Invalid("public fixture requires this official run's audited image")
    scope = current()
    require_origin(scope, build)
    captured = subject(seal, run_id)
    manifest = subtree(seal["task"], "environment/public")
    verify(public, manifest)
    destination.mkdir(mode=0o700)
    shell = None
    try:
        with TemporaryDirectory(dir=destination, prefix="live-") as path:
            stage = Path(path)
            snapshot = shutil.copytree(public, stage / "public")
            verify(snapshot, manifest)
            sentinel = stage / "local-fixture-private-sentinel"
            sentinel.write_text("fixture only, no credentials\n")
            shell = DockerShell(stage, stage / "submission", snapshot, fixture=True, build=build,
                                route_evidence=destination/"route-observations",run_id=run_id)
            with shell:
                proof = shell.audit(missing=(str(sentinel),))
                if "public_transport" not in proof:
                    raise Blocked("No effective public namespace proof was produced")
                require_origin(scope, proof["public_transport"])
                write(destination / "boundary.json", proof)
            require_cleanup(shell.cleanup)
            verify(public, manifest)
    except BaseException as error:
        reason = ("unsupported_topology" if isinstance(error, UnsupportedTopology)
                  else "policy_failed" if isinstance(error, PolicyMismatch) else "evidence_incomplete")
        try:
            if shell is not None and getattr(shell, "boundary", {}) and not (destination / "boundary.json").exists():
                write(destination / "boundary-incomplete.json", shell.boundary)
            write(destination / "RESULT.json", {"status":"blocked","failure_kind":reason,"execution_origin":scope,
                  "subject":captured,"reason":str(error),"error_type":type(error).__name__,
                  "secondary_errors":list(getattr(error,"__notes__",())),"cleanup":shell.cleanup if shell else {}})
        except BaseException as storage_error:
            error.add_note(f"Public boundary evidence separately failed: {storage_error}")
        raise
    result = {"status": "passed", "execution_origin": scope, "producer": "portable_public_no_model_fixture_v1", "subject": captured,
              "image_id": build["image_id"], "docker_engine_id": build["docker_engine_id"],
              "boundary_sha256": sha(destination / "boundary.json"), "policy_source": policy_implementation_digest(),
              "full_attempt_seconds": from_seal(seal).seconds, "cleanup": shell.cleanup}
    if bootstrap_recheck is not None:
        result["bootstrap_recheck"]=bootstrap_recheck
    write(destination / "RESULT.json", result)
    return result


def verify_public_fixture(directory, seal, run_id, expected, build, *, helper_image=None):
    binding = subject(seal, run_id)
    try:
        if seal.get("backend") != backend_contract(from_seal(seal)):
            raise Invalid("the frozen backend is stale or missing")
        if sha(directory / "RESULT.json") != expected:
            raise Invalid("fixture digest changed")
        result = read(directory / "RESULT.json")
        scope = evidence_origin(result)
        require_origin(scope, build)
        require_cleanup(result["cleanup"])
        if (result["producer"] != "portable_public_no_model_fixture_v1" or result["status"] != "passed"
                or result["subject"] != binding or result["policy_source"] != policy_implementation_digest()
                or result["image_id"] != build["image_id"] or result["docker_engine_id"] != build["docker_engine_id"]
                or result["boundary_sha256"] != sha(directory / "boundary.json")
                or result["full_attempt_seconds"] != from_seal(seal).seconds):
            raise Invalid("fixture subject, policy, image, resources or cleanup do not match")
        data = read(directory / "boundary.json")
        proof = data["public_transport"]
        require_origin(scope, proof)
        from portable.integrity import identity

        window = data["public_live_window"]
        scope_binding=route_scope(source=build.get("source"),profile=from_seal(seal).receipt(),backend=seal["backend"],
                                  run_id=run_id,stage=None,engine=build["docker_engine_id"],task_identity=seal["task_identity"],
                                  attempt=proof["attempt_token"])
        effective = verify_protected_routes(proof, data["container"], build["docker_engine_id"], window, data["probe"],
                                            evidence=directory/"route-observations",scope=scope_binding)
        network = verify_live_window(window, data["probe"], effective)
        if (proof["producer"] != "live_docker_namespace_public_egress_v1"
                or (helper_image is not None and proof["helper_image"] != helper_image)
                or proof["excluded_routes_sha256"] != identity(proof["excluded_routes"])
                or proof["policy_sha256"] != identity(nft_policy(proof["excluded_routes"]))
                or proof["kernel_rules_sha256"] != identity(proof["kernel_rules"])
                or window["before"]["id"] != data["container"]["id"]
                or result["cleanup"]["matched_ids"] != [data["container"]["id"]]
                or result["cleanup"]["public_boundary"]["containers"]["selected"] != [proof["namespace_owner_id"]]
                or result["cleanup"]["public_boundary"]["networks"]["selected"] != [proof["network_id"]]
                or proof["netns"] != data["probe"]["net_namespace"] or proof["probe"] != network
                or proof["host_canary"].get("host_positive") is not True
                or proof["host_canary"].get("learner_denied") is not True
                or data["container"]["image"] != build["image_id"]
                or data["container"]["user"] != "1000:1000"
                or not proof["deny_counter_increased"] or not data["probe"]["tcp_negative"]
                or any(value["connected"] for value in data["probe"]["tcp_negative"].values())):
            raise Invalid("fixture evidence does not demonstrate the actual bound namespace")
    except (OSError, KeyError, TypeError, ValueError) as error:
        raise Blocked(f"Formal public Judge requires verified public-only egress: {error}") from error
    return VerifiedEvidence("network_isolation", operational_status(scope), expected, binding, scope)
