"""Outbound thread registry, contacted-senders tracking, and thread-history helpers for AgentMail.

Persists three lightweight JSON files under ``~/.hermes/plugin-data/agentmail/``:
  - ``outbound_threads.json``: threads initiated or forked by the assistant (``context_for_reply``,
    ``on_reply``, ``forked_from_thread_id``, ``forked_to_thread_ids``, ``last_message_id``).
  - ``contacted_senders.json``: addresses the assistant has initiated contact with so their replies are
    welcomed even if they start a brand-new thread (while cold-call strangers remain paused).
  - ``thread_state.json``: per-thread prompt-framing state (``session_id``, ``rules_fingerprint``,
    ``forked_to_count``) so follow-up turns stay compact across gateway restarts while automatically
    re-injecting full rules whenever rules change or a session resets.
"""

from __future__ import annotations

import datetime
import json
import logging
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .client import extract_message_body, normalize_email
from .senders import _atomic_write_json, _plugin_data_root, _strip_plus_tag

logger = logging.getLogger(__name__)

_OUTBOUND_LOCK = threading.RLock()
_MAX_OUTBOUND_RECORDS = 1000
_MAX_CONTACTED_RECORDS = 2000
_MAX_THREAD_STATE_RECORDS = 2000


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def _outbound_file(policy=None) -> Path:
    return _plugin_data_root(policy) / "outbound_threads.json"


def _contacted_file(policy=None) -> Path:
    return _plugin_data_root(policy) / "contacted_senders.json"


def _thread_state_file(policy=None) -> Path:
    return _plugin_data_root(policy) / "thread_state.json"


def _load_thread_states(policy=None) -> Dict[str, Dict[str, Any]]:
    path = _thread_state_file(policy)
    with _OUTBOUND_LOCK:
        if not path.exists():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception as exc:
            logger.warning("[AgentMail] Could not read %s: %s", path, exc)
            return {}


def get_thread_prompt_state(chat_id: str, policy=None) -> Optional[Dict[str, Any]]:
    """Return persisted prompt-framing state for ``chat_id`` (survives gateway restarts)."""
    if not chat_id:
        return None
    with _OUTBOUND_LOCK:
        rec = _load_thread_states(policy).get(chat_id)
        return dict(rec) if isinstance(rec, dict) else None


def save_thread_prompt_state(
    chat_id: str,
    *,
    rules_fingerprint: str,
    session_id: str = "",
    forked_to_count: int = 0,
    policy=None,
) -> None:
    """Persist the last injected rules fingerprint and Hermes ``session_id`` for ``chat_id``."""
    if not chat_id:
        return
    now = _now_iso()
    with _OUTBOUND_LOCK:
        data = _load_thread_states(policy)
        existing = data.get(chat_id) if isinstance(data.get(chat_id), dict) else {}
        updated: Dict[str, Any] = {
            "session_id": (session_id or existing.get("session_id") or "").strip(),
            "rules_fingerprint": (rules_fingerprint or "").strip(),
            "forked_to_count": int(forked_to_count or 0),
            "updated_at": now,
        }
        if existing.get("pending_external_outbounds"):
            updated["pending_external_outbounds"] = existing["pending_external_outbounds"]
        data[chat_id] = updated
        if len(data) > _MAX_THREAD_STATE_RECORDS:
            ordered = sorted(data.items(), key=lambda kv: str(kv[1].get("updated_at") or ""))
            data = dict(ordered[-_MAX_THREAD_STATE_RECORDS:])
        _atomic_write_json(_thread_state_file(policy), data)


def record_cross_session_outbound(
    chat_id: str,
    *,
    body: str,
    message_id: str = "",
    origin_session_id: str = "",
    origin_platform: str = "",
    policy=None,
) -> None:
    """Record an outbound reply sent into ``chat_id`` from a different session so the email session sees it on the next reply."""
    if not chat_id or not body:
        return
    now = _now_iso()
    entry = {
        "sent_at": now,
        "message_id": (message_id or "").strip(),
        "origin_session_id": (origin_session_id or "").strip(),
        "origin_platform": (origin_platform or "").strip(),
        "body": body.strip()[:1500],
    }
    with _OUTBOUND_LOCK:
        data = _load_thread_states(policy)
        rec = dict(data.get(chat_id)) if isinstance(data.get(chat_id), dict) else {}
        pending = list(rec.get("pending_external_outbounds") or [])
        pending.append(entry)
        rec["pending_external_outbounds"] = pending[-5:]
        rec["updated_at"] = now
        data[chat_id] = rec
        if len(data) > _MAX_THREAD_STATE_RECORDS:
            ordered = sorted(data.items(), key=lambda kv: str(kv[1].get("updated_at") or ""))
            data = dict(ordered[-_MAX_THREAD_STATE_RECORDS:])
        _atomic_write_json(_thread_state_file(policy), data)


def consume_cross_session_outbounds(chat_id: str, policy=None) -> List[Dict[str, Any]]:
    """Pop and return any outbound replies sent into ``chat_id`` from outside its own email session."""
    if not chat_id:
        return []
    with _OUTBOUND_LOCK:
        data = _load_thread_states(policy)
        rec = data.get(chat_id)
        if not isinstance(rec, dict) or not rec.get("pending_external_outbounds"):
            return []
        pending = [x for x in rec.pop("pending_external_outbounds", []) if isinstance(x, dict)]
        data[chat_id] = rec
        _atomic_write_json(_thread_state_file(policy), data)
        return pending


def _load_all(policy=None) -> Dict[str, Dict[str, Any]]:
    path = _outbound_file(policy)
    with _OUTBOUND_LOCK:
        if not path.exists():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception as exc:
            logger.warning("[AgentMail] Could not read %s: %s", path, exc)
            return {}


def _save_all(data: Dict[str, Dict[str, Any]], policy=None) -> None:
    path = _outbound_file(policy)
    if len(data) > _MAX_OUTBOUND_RECORDS:
        ordered = sorted(
            data.items(),
            key=lambda kv: str(kv[1].get("updated_at") or kv[1].get("created_at") or ""),
        )
        data = dict(ordered[-_MAX_OUTBOUND_RECORDS:])
    _atomic_write_json(path, data)


def _load_contacted(policy=None) -> Dict[str, Dict[str, Any]]:
    path = _contacted_file(policy)
    with _OUTBOUND_LOCK:
        if not path.exists():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception as exc:
            logger.warning("[AgentMail] Could not read %s: %s", path, exc)
            return {}


def _save_contacted(data: Dict[str, Dict[str, Any]], policy=None) -> None:
    path = _contacted_file(policy)
    if len(data) > _MAX_CONTACTED_RECORDS:
        ordered = sorted(
            data.items(),
            key=lambda kv: str(kv[1].get("last_contacted_at") or kv[1].get("first_contacted_at") or ""),
        )
        data = dict(ordered[-_MAX_CONTACTED_RECORDS:])
    _atomic_write_json(path, data)


def record_contacted_senders(
    emails: Iterable[str],
    *,
    thread_id: str = "",
    subject: str = "",
    policy=None,
) -> None:
    """Remember recipients the assistant has reached out to so their replies (same or new thread) are welcomed."""
    now = _now_iso()
    cleaned: List[str] = []
    for raw in emails or ():
        norm = normalize_email(str(raw))
        if norm and norm not in cleaned:
            cleaned.append(norm)
    if not cleaned:
        return
    with _OUTBOUND_LOCK:
        data = _load_contacted(policy)
        for addr in cleaned:
            existing = data.get(addr) if isinstance(data.get(addr), dict) else {}
            threads = list(existing.get("thread_ids") or [])
            if thread_id and thread_id not in threads:
                threads.append(thread_id)
            data[addr] = {
                "email": addr,
                "base_email": _strip_plus_tag(addr),
                "first_contacted_at": existing.get("first_contacted_at") or now,
                "last_contacted_at": now,
                "last_subject": subject or existing.get("last_subject") or "",
                "thread_ids": threads[-20:],
            }
        _save_contacted(data, policy)


def is_contacted_sender(email: str, policy=None) -> bool:
    """Return True if the assistant previously initiated contact with ``email`` (exact or ``+tag`` base match)."""
    norm = normalize_email(email)
    if not norm:
        return False
    base = _strip_plus_tag(norm)
    with _OUTBOUND_LOCK:
        contacted = _load_contacted(policy)
        if norm in contacted:
            return True
        for rec in contacted.values():
            if not isinstance(rec, dict):
                continue
            r_base = str(rec.get("base_email") or _strip_plus_tag(str(rec.get("email") or ""))).strip()
            if r_base and r_base == base:
                return True
        # Also check existing outbound_threads.json entries (covers threads created before contacted_senders.json)
        for rec in _load_all(policy).values():
            if not isinstance(rec, dict):
                continue
            for field in ("to", "cc"):
                for addr in rec.get(field) or ():
                    anorm = normalize_email(str(addr))
                    if anorm and (anorm == norm or _strip_plus_tag(anorm) == base):
                        return True
    return False


def record_outbound_thread(
    *,
    thread_id: str,
    inbox_id: str,
    to: List[str],
    subject: str,
    opening_message_id: str,
    opening_body: str,
    context_for_reply: str,
    on_reply: str = "handle_in_email",
    cc: Optional[List[str]] = None,
    forked_from_thread_id: str = "",
    origin_session_key: str = "",
    origin_session_id: str = "",
    origin_platform: str = "",
    origin_chat_id: str = "",
    is_cron: bool = False,
    policy=None,
) -> Dict[str, Any]:
    now = _now_iso()
    norm_to = [normalize_email(x) or x for x in to if str(x).strip()]
    norm_cc = [normalize_email(x) or x for x in (cc or []) if str(x).strip()]
    forked_from = (forked_from_thread_id or "").strip()
    if forked_from == thread_id:
        forked_from = ""

    rec: Dict[str, Any] = {
        "thread_id": thread_id,
        "inbox_id": inbox_id,
        "to": norm_to,
        "cc": norm_cc,
        "subject": subject,
        "opening_message_id": opening_message_id,
        "last_message_id": opening_message_id,
        "opening_body": opening_body[:4000],
        "context_for_reply": context_for_reply.strip()[:4000],
        "on_reply": on_reply if on_reply in ("wake_origin", "handle_in_email") else "handle_in_email",
        "forked_from_thread_id": forked_from,
        "forked_to_thread_ids": [],
        "origin_session_key": origin_session_key.strip(),
        "origin_session_id": origin_session_id.strip(),
        "origin_platform": origin_platform.strip(),
        "origin_chat_id": origin_chat_id.strip(),
        "is_cron": bool(is_cron),
        "created_at": now,
        "updated_at": now,
        "reply_count": 0,
    }
    with _OUTBOUND_LOCK:
        data = _load_all(policy)
        data[thread_id] = rec
        if forked_from and isinstance(data.get(forked_from), dict):
            parent = data[forked_from]
            children = list(parent.get("forked_to_thread_ids") or [])
            if thread_id not in children:
                children.append(thread_id)
                parent["forked_to_thread_ids"] = children[-20:]
                parent["updated_at"] = now
                data[forked_from] = parent
        _save_all(data, policy)

    record_contacted_senders([*norm_to, *norm_cc], thread_id=thread_id, subject=subject, policy=policy)
    return rec


def get_outbound_thread(thread_id: str, policy=None) -> Optional[Dict[str, Any]]:
    if not thread_id:
        return None
    with _OUTBOUND_LOCK:
        rec = _load_all(policy).get(thread_id)
        return dict(rec) if isinstance(rec, dict) else None


def update_outbound_thread_activity(
    thread_id: str,
    *,
    last_message_id: Optional[str] = None,
    increment_replies: bool = False,
    policy=None,
) -> Optional[Dict[str, Any]]:
    if not thread_id:
        return None
    with _OUTBOUND_LOCK:
        data = _load_all(policy)
        rec = data.get(thread_id)
        if not isinstance(rec, dict):
            return None
        if last_message_id:
            rec["last_message_id"] = last_message_id
        if increment_replies:
            rec["reply_count"] = int(rec.get("reply_count") or 0) + 1
        rec["updated_at"] = _now_iso()
        data[thread_id] = rec
        _save_all(data, policy)
        return dict(rec)


def format_prior_thread_messages(
    thread_payload: Dict[str, Any],
    *,
    exclude_message_id: str = "",
    inbox_id: str = "",
    max_messages: int = 8,
    assistant_name: str = "Assistant",
) -> tuple[str, List[Dict[str, str]]]:
    """Format prior messages from ``client.get_thread(...)`` into a prompt block and transcript seed."""
    raw_msgs = thread_payload.get("messages") if isinstance(thread_payload, dict) else None
    if not isinstance(raw_msgs, list) or not raw_msgs:
        return "", []

    self_label = f"{(assistant_name or 'Assistant').strip()} (you)"
    norm_inbox = normalize_email(inbox_id)
    prior_entries: List[Dict[str, str]] = []
    lines: List[str] = []

    for m in raw_msgs:
        if not isinstance(m, dict):
            continue
        mid = str(m.get("message_id") or m.get("id") or "").strip()
        if exclude_message_id and mid == exclude_message_id:
            continue
        raw_from = m.get("from") or m.get("from_") or ""
        if isinstance(raw_from, list):
            raw_from = raw_from[0] if raw_from else ""
        from_str = str(raw_from).strip()
        is_self = bool(norm_inbox and normalize_email(from_str) == norm_inbox)
        role = "outbound" if is_self else "inbound"
        label = self_label if is_self else (from_str or "sender")
        body = extract_message_body(m)[:2000]
        ts = str(m.get("timestamp") or m.get("created_at") or "").strip()
        prior_entries.append({
            "role": role,
            "from": from_str or label,
            "text": body,
            "at": ts,
        })

    if not prior_entries:
        return "", []

    tail = prior_entries[-max_messages:]
    lines.append("[Prior Messages in This Email Thread]")
    for item in tail:
        who = self_label if item["role"] == "outbound" else item["from"]
        ts_part = f" ({item['at'][:19]})" if item.get("at") else ""
        lines.append(f"- {who}{ts_part}:\n  {item['text'].replace(chr(10), chr(10) + '  ')}")

    return "\n".join(lines), tail
