"""No-model fixture and controller-bound authorization for public Judge attempts."""
import shutil
from tempfile import TemporaryDirectory

from portable.integrity import Blocked, Invalid, read, sha, subtree, verify, write
from portable.profiles import OFFICIAL, from_seal
from portable.network_controls import verify_pin
from portable.readiness import VerifiedEvidence, subject

from .public_boundary import policy_implementation_digest


def exercise(public, seal, build, run_id, destination):
    from .local_judge import DockerShell

    if from_seal(seal).name != OFFICIAL or build["task_identity"] != seal["task_identity"]:
        raise Invalid("public fixture requires this official run's audited image")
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
            shell = DockerShell(stage, stage / "submission", snapshot, fixture=True, build=build)
            with shell:
                proof = shell.audit(missing=(str(sentinel),))
                if "public_transport" not in proof:
                    raise Blocked("No effective public namespace proof was produced")
                write(destination / "boundary.json", proof)
            verify(public, manifest)
    except BaseException as error:
        write(destination / "RESULT.json", {"status": "blocked", "subject": captured, "reason": str(error),
              "cleanup": shell.cleanup if shell else {}})
        raise
    result = {"status": "passed", "producer": "portable_public_no_model_fixture_v1", "subject": captured,
              "image_id": build["image_id"], "docker_engine_id": build["docker_engine_id"],
              "boundary_sha256": sha(destination / "boundary.json"), "policy_source": policy_implementation_digest(),
              "full_attempt_seconds": from_seal(seal).seconds, "cleanup": shell.cleanup}
    write(destination / "RESULT.json", result)
    return result


def verify_public_fixture(directory, seal, run_id, expected, build):
    binding = subject(seal, run_id)
    try:
        if sha(directory / "RESULT.json") != expected:
            raise Invalid("fixture digest changed")
        result = read(directory / "RESULT.json")
        if (result["producer"] != "portable_public_no_model_fixture_v1" or result["status"] != "passed"
                or result["subject"] != binding or result["policy_source"] != policy_implementation_digest()
                or result["image_id"] != build["image_id"] or result["docker_engine_id"] != build["docker_engine_id"]
                or result["boundary_sha256"] != sha(directory / "boundary.json")
                or result["full_attempt_seconds"] != from_seal(seal).seconds
                or result["cleanup"]["residual_ids"] != []
                or set(result["cleanup"]["public_boundary"]) != {"containers", "networks"}
                or any(row["remaining"] != [] for row in result["cleanup"]["public_boundary"].values())):
            raise Invalid("fixture subject, policy, image, resources or cleanup do not match")
        data = read(directory / "boundary.json")
        proof = data["public_transport"]
        pin = verify_pin(data["public_dns_pin"])
        allowed = data["public_host_control"]
        if (proof["producer"] != "live_docker_namespace_public_egress_v1"
                or proof["netns"] != data["probe"]["net_namespace"]
                or proof["probe"] != data["probe"]["public_egress"] or proof["probe"]["status"] != 200
                or allowed.get("peer") != pin["ip"] or allowed.get("status") != 200 or not allowed.get("tls_verified")
                or proof["probe"].get("peer") != pin["ip"] or not proof["probe"].get("tls_verified")
                or not pin["received"] <= allowed["started"] <= allowed["ended"] <= proof["probe"]["started"] <= proof["probe"]["ended"] < pin["expires"]
                or proof["host_canary"].get("host_positive") is not True
                or proof["host_canary"].get("learner_denied") is not True
                or data["container"]["image"] != build["image_id"]
                or data["container"]["user"] != "1000:1000"
                or not proof["deny_counter_increased"] or not data["probe"]["tcp_negative"]
                or any(value["connected"] for value in data["probe"]["tcp_negative"].values())):
            raise Invalid("fixture evidence does not demonstrate the actual bound namespace")
    except (OSError, KeyError, TypeError, ValueError) as error:
        raise Blocked(f"Formal public Judge requires verified public-only egress: {error}") from error
    return VerifiedEvidence("network_isolation", "passed", expected, binding)
