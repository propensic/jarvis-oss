"""Authelia file-based adapter — users_database.yml + configuration.yml access_control.

Never imports password hashes or secrets.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator

import yaml

from jarvis_oss.graph.models import (
    IdentityAppRef,
    IdentityGroupRef,
    IdentityObservation,
    utcnow,
)
from jarvis_oss.sources.base import IdentitySource


class AutheliaSource(IdentitySource):
    name = "authelia"

    def identify(self) -> Iterator[IdentityObservation]:
        users_data = self.config.options.get("users_data")
        config_data = self.config.options.get("config_data")

        if users_data is None and self.config.options.get("users_database_path"):
            path = Path(self.config.options["users_database_path"])
            if not path.is_file():
                raise FileNotFoundError(path)
            users_data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}

        if config_data is None and self.config.options.get("configuration_path"):
            path = Path(self.config.options["configuration_path"])
            if not path.is_file():
                raise FileNotFoundError(path)
            config_data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}

        if users_data is None:
            # LDAP-backed Authelia without a file dump is skipped
            return

        yield from parse_authelia(users_data, config_data or {})


def _rule_matches_user(rule: dict[str, Any], username: str, groups: set[str]) -> bool:
    subjects = rule.get("subject")
    if not subjects:
        return True
    if isinstance(subjects, str):
        subjects = [[subjects]]
    # Authelia: outer list is OR, inner list is AND
    for item in subjects:
        clause = [item] if isinstance(item, str) else list(item)
        if all(_subject_matches(s, username, groups) for s in clause):
            return True
    return False


def _subject_matches(subject: str, username: str, groups: set[str]) -> bool:
    text = str(subject).strip()
    if text.startswith("user:"):
        return text[len("user:") :] == username
    if text.startswith("group:"):
        return text[len("group:") :] in groups
    return False


def _domains_for_rule(rule: dict[str, Any]) -> list[str]:
    dom = rule.get("domain")
    if isinstance(dom, str) and dom:
        return [dom]
    if isinstance(dom, list):
        return [str(d) for d in dom if d]
    return []


def parse_authelia(
    users_data: dict[str, Any],
    config_data: dict[str, Any],
    *,
    directory: str = "file",
    observed_at=None,
) -> Iterator[IdentityObservation]:
    ts = observed_at or utcnow()
    users_map = users_data.get("users") or {}
    access_control = config_data.get("access_control") or {}
    rules = access_control.get("rules") or []

    # Collect all domains as IdentityApps
    all_domains: dict[str, IdentityAppRef] = {}
    for rule in rules:
        for domain in _domains_for_rule(rule):
            all_domains.setdefault(
                domain,
                IdentityAppRef(
                    app_id=domain,
                    name=domain,
                    url=f"https://{domain}",
                    access_model="restricted",
                    enabled=True,
                ),
            )

    for username, raw_user in users_map.items():
        if not isinstance(raw_user, dict):
            continue
        # Deliberately ignore `password` hash and any secret fields.
        user_groups_list = [str(g) for g in (raw_user.get("groups") or []) if g]
        user_groups_set = set(user_groups_list)
        groups = [IdentityGroupRef(group_id=g, name=g) for g in user_groups_list]

        # Evaluate Authelia rules in order per domain: first matching rule wins
        granted_apps: list[IdentityAppRef] = []
        mfa_required = False
        for domain, app_ref in all_domains.items():
            matched_policy = access_control.get("default_policy", "deny")
            for rule in rules:
                if domain not in _domains_for_rule(rule):
                    continue
                if _rule_matches_user(rule, str(username), user_groups_set):
                    matched_policy = str(rule.get("policy") or "deny")
                    break
            if matched_policy != "deny":
                granted_apps.append(app_ref)
                if matched_policy == "two_factor":
                    mfa_required = True

        mfa_factors = ["two_factor"] if mfa_required else []

        yield IdentityObservation(
            source="authelia",
            directory=directory,
            account_id=str(username),
            observed_at=ts,
            username=str(username),
            display_name=raw_user.get("displayname") or str(username),
            email=raw_user.get("email"),
            enabled=not bool(raw_user.get("disabled", False)),
            mfa_factors=mfa_factors,
            groups=groups,
            granted_apps=granted_apps,
        )
