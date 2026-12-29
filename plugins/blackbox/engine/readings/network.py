"""Network Shield's machine and traffic readings as public records (``engine.network`` reads them through
``engine.readings``): the system status, the traffic, the Exposure view and the Posture view. Moved out of
``engine/readings`` by the size alarm; ``engine.readings`` re-exports every one, so callers use it as before.

Usage::

    readings.system_record(view)     # -> models.SystemStatus      (Network Shield's system reading)
    readings.traffic_record(view)    # -> models.NetworkTraffic    (its connections reading)
    readings.exposure_record(view)   # -> models.ExposureView;  readings.posture_record(view) -> models.PostureView
"""

from __future__ import annotations

import math
from typing import Any, Mapping, Optional

from ...kernel.json_values import count, json_list, json_map, json_rows, moment, moment_or, whole
from .. import models


def _numbers(value: Any) -> tuple[float, ...]:
    return tuple(float(each) for each in json_list(value) if isinstance(each, (int, float)) and not isinstance(each, bool))


def _memory(found: Mapping[str, Any]) -> models.MemoryUse:
    swap = json_map(found.get("swap"))
    return models.MemoryUse(**{name: count(found.get(name)) for name in
                               ("total", "available", "used", "wired", "active", "inactive", "free")},
                            swap_total=count(swap.get("total")), swap_used=count(swap.get("used")),
                            swap_percent=moment_or(swap.get("percent")))


_INTERFACE_COUNTS = ("speed_mbps", "bytes_in", "bytes_out", "packets_in", "packets_out", "errors", "drops", "rate_in",
                     "rate_out")


def _battery(value: Any) -> Optional[models.Battery]:
    if not isinstance(value, Mapping):
        return None   # a machine with no battery
    left = value.get("seconds_left")
    return models.Battery(percent=moment_or(value.get("percent")), plugged=bool(value.get("plugged")),
                          seconds_left=int(left) if _finite(left) else None)


def system_record(view: Mapping[str, Any]) -> models.SystemStatus:
    """Network Shield's system reading as the public record (the page's and the companion app's System screen)."""
    cpu, disk_io = json_map(view.get("cpu")), json_map(view.get("disk_io"))
    return models.SystemStatus(
        taken_at=moment_or(view.get("taken_at")), cpu_percent=moment_or(cpu.get("percent")),
        memory_percent=moment_or(json_map(view.get("memory")).get("percent")),
        disks=json_rows(lambda disk: models.DiskUse(mount=str(disk.get("mount") or ""), percent=moment(disk.get("percent")),
                                   total=whole(disk.get("total")), used=whole(disk.get("used")),
                                   free=whole(disk.get("free"))), view.get("disks")),
        uptime_seconds=moment_or(view.get("uptime_seconds")), cpu_cores=_numbers(cpu.get("cores")),
        cpu_load=_numbers(cpu.get("load")), cpu_logical=count(cpu.get("logical")),
        cpu_physical=count(cpu.get("physical")), memory=_memory(json_map(view.get("memory"))),
        disk_read_rate=count(disk_io.get("read")), disk_write_rate=count(disk_io.get("write")),
        interfaces=json_rows(lambda row: models.NetworkInterface(name=str(row.get("name") or ""), up=bool(row.get("up")),
                                                 loopback=bool(row.get("loopback")),
                                                 **{name: whole(row.get(name)) for name in _INTERFACE_COUNTS}), view.get("interfaces")),
        processes=count(view.get("processes")), battery=_battery(view.get("battery")))


def _connection(row: Mapping[str, Any]) -> models.AppConnection:
    return models.AppConnection(remote_ip=str(row.get("remote_ip") or ""), remote_port=whole(row.get("remote_port")),
                                direction="in" if row.get("direction") == "in" else "out", local=bool(row.get("local")),
                                threat=str(row.get("threat") or ""), protocol=str(row.get("protocol") or ""),
                                **{name: whole(row.get(name)) for name in _RATES},
                                dropped=bool(row.get("dropped")), cut=bool(row.get("cut")))


#: The byte counts and per-second rates a program and a connection both carry.
_RATES = ("bytes_in", "bytes_out", "rate_in", "rate_out")


def traffic_record(view: Mapping[str, Any]) -> models.NetworkTraffic:
    """Network Shield's connections reading as the public record: each program and its connections."""
    if not view.get("available", True):
        return models.NetworkTraffic(taken_at=moment_or(view.get("taken_at")), available=False,
                                     reason=str(view.get("reason") or ""))
    apps = json_rows(lambda row: models.AppTraffic(name=str(row.get("name") or ""), agent=str(row.get("agent") or ""),
                                   connections=tuple(_connection(json_map(one)) for one in json_list(row.get("connections"))),
                                   pid=whole(row.get("pid")), blackbox=bool(row.get("blackbox")),
                                   **{name: whole(row.get(name)) for name in (*_RATES, "local_rate_in", "local_rate_out")}), view.get("processes"))
    return models.NetworkTraffic(taken_at=moment_or(view.get("taken_at")), rate_in=count(view.get("rate_in")),
                                 rate_out=count(view.get("rate_out")), local_rate_in=count(view.get("local_rate_in")),
                                 local_rate_out=count(view.get("local_rate_out")), apps=apps,
                                 threats=count(view.get("threats")))


def _finite(value: Any) -> bool:   # a JSON number that is not NaN or infinity (json reads both)
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _when(value: Any) -> Optional[float]:
    return float(value) if _finite(value) and value else None


def _signature(found: Any) -> Optional[models.ProgramSignature]:
    if not isinstance(found, Mapping):
        return None
    return models.ProgramSignature(kind=str(found.get("kind") or ""), notarised=bool(found.get("notarised")),
                                   **{name: str(found.get(name) or "") for name in
                                      ("signer", "team", "bundle_id", "app_name", "version")})


def _risk(value: Any) -> str:
    return value if value in models.RISKS else "checking"


def _tamper(found: Any) -> Optional[models.TamperStatus]:
    if not isinstance(found, Mapping):
        return None
    flags = {name: found.get(name) if isinstance(found.get(name), bool) else None for name in ("dns_shield", "dns_ok", "guard")}
    return models.TamperStatus(checked=bool(found.get("checked")), **flags, dns_servers=tuple(str(each) for each in json_list(found.get("dns_servers"))),
                               proxy=tuple(str(each) for each in json_list(found.get("proxy"))),
                               vpn_count=count(found.get("vpn_count")), firewall=str(found.get("firewall") or ""))


def exposure_record(view: Mapping[str, Any]) -> models.ExposureView:
    """Network Shield's Exposure view as the public record (the companion app's Exposure screen)."""
    listeners = json_rows(lambda row: models.ExposedListener(
        protocol=str(row.get("protocol") or ""), address=str(row.get("address") or ""), port=whole(row.get("port")),
        program=str(row.get("program") or ""), pid=whole(row.get("pid")), service=str(row.get("service") or ""),
        risk=_risk(row.get("risk")), why=str(row.get("why") or ""), signature=_signature(row.get("signature")),
        first_seen=_when(row.get("first_seen")), own=bool(row.get("own")), claims_own=bool(row.get("claims_own"))), view.get("listeners"))
    startup = json_rows(lambda row: models.StartupItem(
        kind=str(row.get("kind") or ""), kind_name=str(row.get("kind_name") or ""), id=str(row.get("id") or ""),
        label=str(row.get("label") or ""), program=str(row.get("program") or ""), risk=_risk(row.get("risk")),
        why=str(row.get("why") or ""), signature=_signature(row.get("signature")), added_at=_when(row.get("added_at")),
        own=bool(row.get("own")), claims_own=bool(row.get("claims_own"))), view.get("startup"))
    return models.ExposureView(watching=bool(view.get("watching")), updated_at=_when(view.get("updated_at")),
                               listeners=listeners, startup=startup, tamper=_tamper(view.get("tamper")))


#: A posture check's statuses (the records' own words); anything else reads as unknown.
_CHECK_STATUSES = ("ok", "warn", "bad", "unknown")


def posture_record(view: Mapping[str, Any]) -> models.PostureView:
    """Network Shield's Posture view as the public record (the companion app's Posture screen)."""
    score = view.get("score")
    return models.PostureView(
        watching=bool(view.get("watching")), checked=bool(view.get("checked")), updated_at=_when(view.get("updated_at")),
        score=int(score) if _finite(score) else None,
        checks=json_rows(lambda row: models.PostureCheck(
            id=str(row.get("id") or ""), status=row.get("status") if row.get("status") in _CHECK_STATUSES else "unknown",
            weight=whole(row.get("weight")),
            **{name: str(row.get(name) or "") for name in ("title", "why", "fix", "settings", "detail")}), view.get("checks")),
        wanted=tuple(str(each) for each in json_list(view.get("wanted"))),
        applied=tuple(str(each) for each in json_list(view.get("applied"))))


__all__ = ["exposure_record", "posture_record", "system_record", "traffic_record"]
