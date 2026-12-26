"""Policy engine: pure function, no I/O (build.md §5)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class Policy:
    max_per_tx_sats: int
    max_per_window_sats: int
    window_seconds: int
    allowlist: list[str] = field(default_factory=list)
    expires_at: datetime | None = None
    approval_mode: bool = True


@dataclass
class Decision:
    allowed: bool
    reason: str
    requires_approval: bool = False


@dataclass
class HistoryEntry:
    sats: int
    recipient: str
    timestamp: datetime
    txid: str = ""


def check(policy: Policy, spend_sats: int, recipient: str,
          now: datetime, history: list[HistoryEntry],
          *, is_change: bool = False) -> Decision:
    if spend_sats <= 0:
        return Decision(False, "spend amount must be positive")
    if policy.expires_at is not None and now > policy.expires_at:
        return Decision(False, "agent authorization expired")
    if not is_change and recipient not in policy.allowlist:
        return Decision(False, "recipient not in allowlist")
    if spend_sats > policy.max_per_tx_sats:
        return Decision(
            False,
            f"spend {spend_sats} sats exceeds per-transaction cap "
            f"{policy.max_per_tx_sats} sats",
        )
    window_start = now.timestamp() - policy.window_seconds
    used = sum(
        e.sats for e in history
        if e.timestamp.timestamp() > window_start
    )
    if used + spend_sats > policy.max_per_window_sats:
        return Decision(
            False,
            f"rolling-window cap exceeded: {used} + {spend_sats} > "
            f"{policy.max_per_window_sats} sats",
        )
    return Decision(True, "within policy", requires_approval=policy.approval_mode)


def window_usage(policy: Policy, now: datetime,
                 history: list[HistoryEntry]) -> int:
    window_start = now.timestamp() - policy.window_seconds
    return sum(e.sats for e in history
               if e.timestamp.timestamp() > window_start)


# --- append-only history log (accounting, not security) ---

def load_history(path: Path) -> list[HistoryEntry]:
    if not path.exists():
        return []
    entries = []
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        entries.append(HistoryEntry(
            sats=int(obj["sats"]),
            recipient=obj["recipient"],
            timestamp=datetime.fromisoformat(obj["timestamp"]),
            txid=obj.get("txid", ""),
        ))
    return entries


def append_history(path: Path, entry: HistoryEntry) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as fh:
        fh.write(json.dumps({
            "sats": entry.sats,
            "recipient": entry.recipient,
            "timestamp": entry.timestamp.astimezone(timezone.utc).isoformat(),
            "txid": entry.txid,
        }) + "\n")
