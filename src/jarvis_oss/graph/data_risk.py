"""Data risk — independent of RiskScore, SentinelScore, IdentityScore, and AutomationScore."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from jarvis_oss.graph.models import BackupJob, DataScore, ensure_aware, utcnow
from jarvis_oss.graph.store import GraphStore, InMemoryStore, working_memory

BACKUP_FRESH = timedelta(days=7)
# Snipe-IT labels every tracked, assignable device "hardware"; owned hardware is expected backed up.
BACKUP_EXPECTED_KINDS = frozenset(
    {"laptop", "notebook", "desktop", "computer", "workstation", "server", "nas", "endpoint", "hardware"}
)

POINTS = {
    "no_backup": 25,
    "stale_backup": 20,
    "backup_colocated": 15,
    "public_share": 15,
    "orphan_share_access": 10,
}


def backup_expected(mem: InMemoryStore, uid: str) -> bool:
    """An owned endpoint or server. Unclassified owned hardware with a MAC or IP counts."""
    edges = mem.edges_for(uid)
    if not any(e.kind == "ASSIGNED_TO" and not e.stale for e in edges):
        return False
    assertions = mem.assertions_for(uid)
    kinds = {a.value.casefold() for a in assertions if a.field == "kind" and not a.stale}
    if kinds:
        return bool(kinds & BACKUP_EXPECTED_KINDS)
    return any(a.field == "mac" for a in assertions) or any(e.kind == "HAS_IP" and not e.stale for e in edges)


def covering_jobs(mem: InMemoryStore, uid: str) -> dict[str, list[BackupJob]]:
    """Live backup jobs per covered target: the asset itself and each Dataset it hosts."""
    out: dict[str, list[BackupJob]] = {}
    own = [j for j in mem.backups_of(uid) if not j.stale]
    if own:
        out[uid] = own
    for dataset in mem.datasets_hosted_on(uid):
        keys = {e.src_key for e in mem.data_edges_for(kind="BACKS_UP", dst_key=dataset.key)}
        jobs = [mem.backup_jobs[k] for k in sorted(keys) if k in mem.backup_jobs and not mem.backup_jobs[k].stale]
        if jobs:
            out[dataset.key] = jobs
    return out


def _newest(jobs: list[BackupJob]) -> BackupJob:
    floor = datetime.min.replace(tzinfo=timezone.utc)
    return max(jobs, key=lambda j: ensure_aware(j.last_snapshot_at) if j.last_snapshot_at else floor)


def backup_is_fresh(job: BackupJob, now: datetime, fresh: timedelta = BACKUP_FRESH) -> bool:
    if job.status == "failed" or job.last_success_at is None:
        return False
    return now - ensure_aware(job.last_success_at) <= fresh


def _store_host(mem: InMemoryStore, store_key: str) -> set[str]:
    return {mem.resolve_uid(e.dst_key) for e in mem.data_edges_for(kind="HOSTED_BY", src_key=store_key)}


def account_disabled(mem: InMemoryStore, account_key: str) -> bool:
    acct = mem.accounts.get(account_key)
    if acct is not None and acct.stale:
        return True
    return any(
        a.field == "enabled" and a.value == "false" for a in mem.identity_assertions_for(account_key, include_stale=False)
    )


def account_unowned(mem: InMemoryStore, account_key: str) -> bool:
    person = mem.person_for_account(account_key, include_stale=False)
    return person is None or person == account_key


def principals_with_access(mem: InMemoryStore, dataset_key: str) -> set[str]:
    """Accounts granted access directly or through a group ACL (live edges only)."""
    accounts: set[str] = set()
    for edge in mem.data_edges_for(dst_key=dataset_key):
        if edge.kind not in ("CAN_READ", "CAN_WRITE"):
            continue
        if edge.meta.get("src_label") == "IdentityGroup" or edge.src_key in mem.identity_groups:
            accounts |= {
                m.src_key for m in mem.identity_edges_for(dst_key=edge.src_key, kind="MEMBER_OF", include_stale=False)
            }
        else:
            accounts.add(edge.src_key)
    return accounts


def compute_data(store: GraphStore, asset_uid: str, *, now: datetime | None = None) -> DataScore:
    now = ensure_aware(now or utcnow())
    mem = working_memory(store)
    uid = mem.resolve_uid(asset_uid)
    reasons: list[str] = []

    coverage = covering_jobs(mem, uid)
    if not coverage.get(uid) and backup_expected(mem, uid):
        reasons.append("no_backup")
    if any(not backup_is_fresh(_newest(jobs), now) for jobs in coverage.values()):
        reasons.append("stale_backup")
    jobs = {j.key: j for js in coverage.values() for j in js}
    for job in jobs.values():
        targets = {e.dst_key for e in mem.data_edges_for(kind="WRITES_TO", src_key=job.key)}
        if any(uid in _store_host(mem, t) for t in targets):
            reasons.append("backup_colocated")
            break

    hosted = mem.datasets_hosted_on(uid)
    if any(d.public for d in hosted):
        reasons.append("public_share")
    for dataset in hosted:
        if any(account_disabled(mem, a) or account_unowned(mem, a) for a in principals_with_access(mem, dataset.key)):
            reasons.append("orphan_share_access")
            break

    score = sum(POINTS[r] for r in reasons)
    return DataScore(asset_uid=uid, score=min(100, score), reasons=reasons, computed_at=now)
