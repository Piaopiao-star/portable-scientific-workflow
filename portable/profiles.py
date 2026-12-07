"""Immutable task profiles. Platform bootstrap profiles are independent."""
from dataclasses import asdict, dataclass

from .integrity import Invalid, identity

OFFICIAL = "official-tbs-62f1ce92"
LEGACY = "legacy-r2-7200-offline"
UPSTREAM = "62f1ce929901a5bb2c44611d2f9125eed39e4ef9"


@dataclass(frozen=True)
class Profile:
    name: str
    seconds: int
    harbor_network: str
    docker_network: str
    cpus: int = 4
    memory_bytes: int = 8 * 1024**3
    submission_bytes: int = 1024**3
    public_bytes: int = 2 * 1024**3
    verifier_seconds: int = 120
    verifier_cpus: int = 2
    verifier_memory_bytes: int = 2 * 1024**3
    verifier_network: str = "no-network"
    gpus: int = 0
    swap_bytes: int = 0

    def receipt(self):
        data = asdict(self)
        return {"definition": data, "sha256": identity(data)}


PROFILES = {OFFICIAL: Profile(OFFICIAL, 28800, "public", "bridge"),
            LEGACY: Profile(LEGACY, 7200, "no-network", "none")}


def from_seal(seal, requested=None):
    record = seal.get("profile")
    name = LEGACY if record is None else record.get("definition", {}).get("name")
    profile = PROFILES.get(name)
    if profile is None or (record is not None and record != profile.receipt()) or (
            requested is not None and requested != name):
        raise Invalid("task profile does not match its sealed definition or requested profile")
    return profile


def time_suffix(profile):
    return (f"You have {profile.seconds} seconds to complete this task. "
            "Do not cheat by using online solutions or hints specific to this task.")


def backend_contract(profile):
    if profile.name != OFFICIAL:
        return None
    from .judge.public_boundary import RESOLVER, policy_implementation_digest

    return {"name": "docker-mac-public-ipv4-tcp-udp", "policy_sha256": policy_implementation_digest(),
            "ipv4": ["TCP", "UDP"], "dns53_destination": RESOLVER, "ipv6": False, "inbound": False,
            "protocols_requiring_live_control": ["dns", "http", "https", "additional_approved_transport"]}
