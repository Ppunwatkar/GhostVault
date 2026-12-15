"""Vault health report: weak, reused and old passwords. Entirely offline."""

import time
from collections import defaultdict

from . import generator

DAY = 86400


def report(vault, now=None, weak_bits=60, max_age_days=365):
    now = int(time.time()) if now is None else now
    with_pw = [e for e in vault.entries if e.get("password")]
    weak = [e for e in with_pw if generator.estimate_bits(e["password"]) < weak_bits]
    by_pw = defaultdict(list)
    for e in with_pw:
        by_pw[e["password"]].append(e)
    reused = [group for group in by_pw.values() if len(group) > 1]
    old = [e for e in with_pw if now - e.get("modified", now) > max_age_days * DAY]
    missing = [e for e in vault.entries if not e.get("password")]
    return {"weak": weak, "reused": reused, "old": old, "missing": missing,
            "total": len(vault.entries)}
