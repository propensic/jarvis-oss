"""restic adapter — reads the output of ``restic snapshots --json``; never runs restic.

Snapshots are aggregated into one BackupJob per (hostname, sorted paths). The repository
password is never needed or stored, and credentials embedded in the repository URL are
redacted before the URL is recorded.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from jarvis_oss.graph.models import BackupJobRef, DataSnapshot, DataStoreRef, parse_event_time, utcnow
from jarvis_oss.sources.base import DataSource

_USERINFO = re.compile(r"(?P<scheme>[a-z0-9+.-]+://)[^/@\s]+@", re.IGNORECASE)


def redact_repository(repo: str) -> str:
    return _USERINFO.sub(lambda m: f"{m.group('scheme')}***@", repo)


def job_id(hostname: str, paths: list[str]) -> str:
    digest = hashlib.sha1(f"{hostname}\0{chr(0).join(sorted(paths))}".encode()).hexdigest()
    return digest[:12]


def parse_restic_snapshots(
    snapshots: list[dict[str, Any]],
    *,
    instance: str,
    repository: str | None = None,
    repository_host: str | None = None,
    observed_at: datetime | None = None,
) -> DataSnapshot:
    snap = DataSnapshot(source="restic", instance=instance, observed_at=observed_at or utcnow())
    store_id = "repository"
    snap.stores.append(
        DataStoreRef(
            store_id=store_id,
            name=redact_repository(repository) if repository else instance,
            kind="repository",
            encrypted=True,  # restic repositories are always encrypted at rest
            host=repository_host or None,
        )
    )

    groups: dict[tuple[str, tuple[str, ...]], list[datetime]] = {}
    for raw in snapshots:
        hostname = str(raw.get("hostname") or "").strip()
        paths = tuple(sorted(str(p) for p in raw.get("paths") or []))
        when = raw.get("time")
        if not hostname or not paths or not when:
            continue
        try:
            at = parse_event_time(str(when))
        except (ValueError, TypeError):
            continue
        groups.setdefault((hostname, paths), []).append(at)

    for (hostname, paths), times in sorted(groups.items()):
        times.sort()
        snap.jobs.append(
            BackupJobRef(
                job_id=job_id(hostname, list(paths)),
                name=f"{hostname}:{','.join(paths)}",
                host=hostname,
                paths=list(paths),
                store_id=store_id,
                # A snapshot only exists once restic finished writing it.
                status="ok",
                last_success_at=times[-1],
                last_snapshot_at=times[-1],
                first_snapshot_at=times[0],
                snapshot_count=len(times),
            )
        )
    return snap


class ResticSource(DataSource):
    name = "restic"

    def snapshot(self) -> DataSnapshot:
        opts = self.config.options
        raw = opts.get("snapshots")
        if raw is None:
            path_opt = opts.get("snapshots_path")
            if not path_opt:
                raise ValueError("restic requires snapshots_path (output of `restic snapshots --json`)")
            path = Path(path_opt)
            if not path.is_file():
                raise FileNotFoundError(path)
            raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError("restic snapshots file must be a JSON list")
        observed = opts.get("observed_at")
        return parse_restic_snapshots(
            raw,
            instance=self.instance,
            repository=opts.get("repository"),
            repository_host=opts.get("repository_host"),
            observed_at=parse_event_time(str(observed)) if observed else None,
        )
