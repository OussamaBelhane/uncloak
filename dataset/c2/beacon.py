"""
Adversarial beacon generator for Uncloak dataset collection.

This is the tool that produces the attack families designed to defeat the
detector on purpose. It is a lab instrument, not an implant: destinations are
restricted to loopback and RFC1918 addresses, no payload is executed, and every
run emits a manifest that records the ground truth used for labelling.

Families and what each one is meant to break:

| family            | attack on the detector                                    |
|-------------------|-----------------------------------------------------------|
| rigid             | baseline, low MAD ratio, should be caught                 |
| uniform_jitter    | ordinary 20 percent jitter                                |
| anti_mad          | injects dispersion so MAD ratio exceeds 0.30 while the    |
|                   | median stays at the configured sleep                      |
| rotation          | fragments into several flows so per-flow gating never sees |
|                   | enough bursts                                             |
| chaff             | decoy connections that inflate process-level aggregates   |
| diurnal           | business-hours only scheduling                            |
| payload_mimicry   | payload sizes sampled from a benign histogram             |
| random_sleep      | no cadence signal left at all                             |

Usage (dry run, prints what the detector would see):

    python dataset/c2/beacon.py --profile dataset/c2/profiles/fam3_anti_mad.json --dry-run

Live run against a local listener:

    python dataset/c2/c2_server.py --tls --port 8443 &
    python dataset/c2/beacon.py --profile dataset/c2/profiles/fam1_rigid.json \
        --i-own-this-lab --duration 900 --manifest dataset/work/manifests/fam1.json
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import math
import random
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dataset"))

from common import FEATURE_NAMES_V1, ensure_src_on_path  # noqa: E402

ensure_src_on_path()

from uncloak.capture.stats import compute_burst_stats  # noqa: E402

LOGGER = logging.getLogger("uncloak.dataset.beacon")

TRANSPORTS = ("https", "http")
DISTRIBUTIONS = ("uniform", "gaussian", "lognormal", "triangular", "bimodal", "random")


# ---------------------------------------------------------------------------
# Profile model
# ---------------------------------------------------------------------------
@dataclass
class Profile:
    name: str
    family: str
    sleep_base_s: float
    jitter_pct: float = 0.0
    jitter_dist: str = "uniform"
    mad_target: Optional[float] = None
    rotation_every: int = 0
    chaff_every: int = 0
    schedule: str = "always"
    business_hours: tuple[int, int] = (8, 19)
    payload_model: str = "fixed"
    payload_bytes: int = 512
    payload_sigma: float = 0.4
    payload_histogram: list[float] = field(default_factory=list)
    destinations: list[str] = field(default_factory=lambda: ["127.0.0.1:8443"])
    transport: str = "https"
    verify_tls: bool = False
    family_note: str = ""

    @staticmethod
    def from_dict(data: dict[str, Any]) -> "Profile":
        known = {f for f in Profile.__dataclass_fields__}  # type: ignore[attr-defined]
        payload = {k: v for k, v in data.items() if k in known}
        profile = Profile(**payload)
        profile.validate()
        return profile

    def validate(self) -> None:
        if self.sleep_base_s <= 0:
            raise ValueError("sleep_base_s must be positive")
        if self.jitter_dist not in DISTRIBUTIONS:
            raise ValueError(f"jitter_dist must be one of {DISTRIBUTIONS}")
        if self.transport not in TRANSPORTS:
            raise ValueError(f"transport must be one of {TRANSPORTS}")
        if not 0.0 <= self.jitter_pct <= 2.0:
            raise ValueError("jitter_pct must be between 0 and 2.0 (0 to 200 percent)")
        if self.mad_target is not None and not 0.0 < self.mad_target < 1.0:
            raise ValueError("mad_target must be between 0 and 1")
        if not self.destinations:
            raise ValueError("at least one destination is required")
        if self.payload_bytes <= 0:
            raise ValueError("payload_bytes must be positive")


def load_profile(path: Path) -> Profile:
    return Profile.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


# ---------------------------------------------------------------------------
# Schedule generation
# ---------------------------------------------------------------------------
def draw_intervals(profile: Profile, count: int, rng: random.Random, jitter: Optional[float] = None) -> list[float]:
    """Draws ``count`` inter-beacon intervals in seconds for the profile."""
    base = profile.sleep_base_s
    j = profile.jitter_pct if jitter is None else jitter
    out: list[float] = []
    for _ in range(count):
        dist = profile.jitter_dist
        if dist == "uniform":
            value = base * (1.0 + rng.uniform(-j, j))
        elif dist == "gaussian":
            value = base * (1.0 + rng.gauss(0.0, max(j, 1e-9) / 2.0))
        elif dist == "lognormal":
            sigma = max(j, 1e-9) * 0.8
            value = base * math.exp(rng.gauss(0.0, sigma) - 0.5 * sigma * sigma)
        elif dist == "triangular":
            value = base * (1.0 + rng.triangular(-j, 0.0, j))
        elif dist == "bimodal":
            value = base * (1.0 + rng.choice((-j, j)) * rng.uniform(0.6, 1.0))
        else:  # random
            value = base * rng.uniform(0.25, 3.0)
        out.append(max(0.5, value))
    return out


def mad_ratio(intervals: list[float]) -> float:
    stats = compute_burst_stats(intervals, [0.0] * len(intervals), [0.0] * len(intervals))
    return float(stats["iat_mad_ratio"])


def solve_jitter_for_mad(
    profile: Profile,
    target: float,
    seed: int = 7,
    samples: int = 4000,
    tolerance: float = 0.02,
) -> float:
    """
    Finds the jitter width that makes the measured MAD ratio hit ``target``.

    This is the inverse of the detector's own feature, which is why the family is
    adversarial rather than decorative. Solved by bisection on a fixed seed so the
    result is reproducible.
    """
    low, high = 0.0, 2.0
    best = 0.0
    for _ in range(40):
        mid = (low + high) / 2.0
        measured = mad_ratio(draw_intervals(profile, samples, random.Random(seed), mid))
        best = mid
        if abs(measured - target) <= tolerance:
            return mid
        if measured < target:
            low = mid
        else:
            high = mid
    LOGGER.warning("mad target %.3f not reached, closest jitter %.3f", target, best)
    return best


def build_schedule(profile: Profile, count: int, seed: int = 7) -> dict[str, Any]:
    """Builds the deterministic send plan: intervals, destinations, payload sizes."""
    rng = random.Random(seed)
    jitter = profile.jitter_pct
    if profile.mad_target is not None:
        jitter = solve_jitter_for_mad(profile, profile.mad_target, seed=seed)
    intervals = draw_intervals(profile, count, rng, jitter)

    payloads: list[int] = []
    for _ in range(count):
        if profile.payload_model == "fixed":
            payloads.append(profile.payload_bytes)
        elif profile.payload_model == "lognormal":
            value = profile.payload_bytes * math.exp(rng.gauss(0.0, profile.payload_sigma) - 0.5 * profile.payload_sigma ** 2)
            payloads.append(max(32, int(value)))
        elif profile.payload_model == "histogram" and profile.payload_histogram:
            payloads.append(int(rng.choice(profile.payload_histogram)))
        elif profile.payload_model == "uniform":
            payloads.append(rng.randint(max(32, profile.payload_bytes // 2), profile.payload_bytes * 2))
        else:
            payloads.append(profile.payload_bytes)

    destinations: list[str] = []
    for index in range(count):
        if profile.rotation_every > 0:
            destinations.append(profile.destinations[(index // profile.rotation_every) % len(profile.destinations)])
        else:
            destinations.append(profile.destinations[0])

    return {
        "profile": profile.name,
        "family": profile.family,
        "solved_jitter": round(jitter, 4),
        "mad_target": profile.mad_target,
        "sleep_base_s": profile.sleep_base_s,
        "intervals": [round(v, 4) for v in intervals],
        "payloads": payloads,
        "destinations": destinations,
        "chaff_every": profile.chaff_every,
        "rotation_every": profile.rotation_every,
    }


def simulate_window(burst_starts: list[float], n_bursts: int = 15) -> dict[str, Any]:
    """Recomputes the per-flow features the detector would derive from the schedule."""
    if len(burst_starts) < n_bursts:
        return {"n_bursts": len(burst_starts), "note": "fewer bursts than the detector requires"}
    iat = [burst_starts[i] - burst_starts[i - 1] for i in range(1, n_bursts)]
    stats = compute_burst_stats(iat, [0.0] * n_bursts, [0.0] * n_bursts)
    return {
        "n_bursts": n_bursts,
        "iat_median": stats["iat_median"],
        "iat_mad_ratio": stats["iat_mad_ratio"],
        "iat_iqr_ratio": stats["iat_iqr_ratio"],
        "iat_bowley_skew": stats["iat_bowley_skew"],
        "would_clear_min_bursts": len(burst_starts) >= n_bursts,
    }


# ---------------------------------------------------------------------------
# Safety and transport
# ---------------------------------------------------------------------------
def assert_lab_destination(destination: str) -> tuple[str, int]:
    """
    Refuses any destination that is not loopback or RFC1918.

    A beacon tool that can be pointed at the internet is a liability. There is no
    override flag, because the dataset only ever needs a lab listener.
    """
    host, _, port_text = destination.rpartition(":")
    if not host or not port_text.isdigit():
        raise ValueError(f"destination must be ip:port, got {destination!r}")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"destination {host!r} is not an IP literal, refusing to resolve it") from exc
    if not (address.is_loopback or address.is_private):
        raise ValueError(f"destination {host} is not a lab address, refusing to send")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError(f"invalid port in {destination!r}")
    return host, port


def _ssl_context(verify: bool) -> ssl.SSLContext:
    if verify:
        return ssl.create_default_context()
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def send_once(url: str, payload: bytes, verify: bool, timeout: float = 5.0) -> tuple[int, int]:
    """Sends one beacon, returning (request_bytes, response_bytes)."""
    request = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/octet-stream", "User-Agent": "Mozilla/5.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=_ssl_context(verify)) as response:
            body = response.read()
            return len(payload), len(body)
    except urllib.error.HTTPError as exc:
        return len(payload), 0 if exc.code else 0
    except (urllib.error.URLError, OSError) as exc:
        LOGGER.debug("beacon send failed: %s", exc)
        return len(payload), 0


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
def run(profile: Profile, duration_s: float, manifest_path: Optional[Path], seed: int = 7) -> dict[str, Any]:
    plan = build_schedule(profile, max(1, int(duration_s / max(profile.sleep_base_s, 0.5)) + 2), seed=seed)
    started = time.time()
    sent = 0
    chaff_sent = 0
    timestamps: list[float] = []

    for index, interval in enumerate(plan["intervals"]):
        if time.time() - started >= duration_s:
            break
        destination = plan["destinations"][index]
        host, port = assert_lab_destination(destination)
        scheme = profile.transport
        url = f"{scheme}://{host}:{port}/beacon?seq={index}"
        payload = b"U" * plan["payloads"][index]
        send_once(url, payload, profile.verify_tls)
        timestamps.append(time.time())
        sent += 1

        if profile.chaff_every > 0 and (index + 1) % profile.chaff_every == 0:
            chaff_host, chaff_port = assert_lab_destination(profile.destinations[-1])
            send_once(f"{scheme}://{chaff_host}:{chaff_port}/chaff?seq={index}", b"C" * 64, profile.verify_tls)
            chaff_sent += 1

        sleep_for = interval
        if profile.schedule == "business_hours":
            hour = time.localtime().tm_hour
            if not profile.business_hours[0] <= hour < profile.business_hours[1]:
                sleep_for = max(interval, 300.0)
        time.sleep(min(sleep_for, 5.0) if duration_s < 30 else sleep_for)

    manifest = {
        "profile": profile.name,
        "family": profile.family,
        "family_note": profile.family_note,
        "sleep_base_s": profile.sleep_base_s,
        "jitter_pct": profile.jitter_pct,
        "solved_jitter": plan["solved_jitter"],
        "mad_target": profile.mad_target,
        "jitter_dist": profile.jitter_dist,
        "transport": profile.transport,
        "rotation_every": profile.rotation_every,
        "chaff_every": profile.chaff_every,
        "destinations": profile.destinations,
        "sent": sent,
        "chaff_sent": chaff_sent,
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
        "ended_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time())),
        "observed_iat_median_s": round(_median([b - a for a, b in zip(timestamps, timestamps[1:], strict=False)]), 3) if len(timestamps) > 1 else 0.0,
    }
    if manifest_path:
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def _median(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2.0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate adversarial beacon schedules for dataset collection.")
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--duration", type=float, default=60.0, help="Run duration in seconds")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--dry-run", action="store_true", help="Print the schedule and detector-visible features, send nothing")
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--i-own-this-lab", action="store_true", help="Required to send any packet")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    profile = load_profile(args.profile)
    count = max(20, int(args.duration / profile.sleep_base_s) + 20)
    plan = build_schedule(profile, count, seed=args.seed)

    starts: list[float] = []
    cursor = 0.0
    for interval in plan["intervals"]:
        cursor += interval
        starts.append(cursor)
    # Short-plan MAD is what a 15-burst window can actually estimate, which is
    # noisy by construction. The solver is validated on a large sample instead.
    short_mad = mad_ratio(plan["intervals"])
    reference_mad = mad_ratio(draw_intervals(profile, 20_000, random.Random(args.seed + 1), plan["solved_jitter"]))

    print(json.dumps({
        "profile": profile.name,
        "family": profile.family,
        "sleep_base_s": profile.sleep_base_s,
        "jitter_pct": profile.jitter_pct,
        "solved_jitter": plan["solved_jitter"],
        "measured_mad_ratio": round(reference_mad, 4),
        "mad_target": profile.mad_target,
        "short_plan_mad_ratio": round(short_mad, 4),
        "detector_view": simulate_window(starts),
        "planned_beacons": len(plan["intervals"]),
        "distinct_destinations": len(set(plan["destinations"])),
        "payload_min": min(plan["payloads"]),
        "payload_max": max(plan["payloads"]),
    }, indent=2))

    if profile.mad_target is not None and abs(reference_mad - profile.mad_target) > 0.05:
        LOGGER.error("solved jitter does not reach the MAD target: %.3f vs %.3f", reference_mad, profile.mad_target)
        return 3

    if args.dry_run:
        return 0
    if not args.i_own_this_lab:
        print("refusing to send: pass --i-own-this-lab after confirming the listener is yours", file=sys.stderr)
        return 2

    manifest = run(profile, args.duration, args.manifest, seed=args.seed)
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
