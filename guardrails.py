"""Session metadata registry, ``pre_tool_call`` guardrail hook, and AgentMail tools.

Tools registered:
  - ``agentmail_escalate_to_kanban`` (toolset ``agentmail``): queue review cards on ``kanban.db``
  - ``agentmail_sender_profile`` (toolset ``agentmail``): inspect/update/alias per-sender memory banks & workspaces
  - ``agentmail_ignore_email`` (toolset ``agentmail_bridge``, email-bridge-only): silence replies to
    spam/junk/noreply/no-reply-needed emails and optionally block the sender
"""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any, Callable, Dict, Optional

from gateway.platforms._shared import get_scoped_secret as _get_secret
from gateway.session_context import get_session_env

from .client import AgentMailClient, extract_message_body, normalize_email
from .outbound import (
    get_outbound_thread,
    record_contacted_senders,
    record_cross_session_outbound,
    record_outbound_thread,
    update_outbound_thread_activity,
)
from .policy import evaluate_pre_tool_call, guardrails_for_trust, load_policy, review_outbound_reply
from .senders import (
    add_ignored_sender,
    alias_and_merge_sender,
    ensure_sender_workspace,
    list_senders,
    load_ignored_senders,
    load_thread_records,
    read_sender_profile,
    remove_ignored_sender,
    resolve_sender_slug,
    sender_dir,
    sender_workspace_dir,
    update_sender_profile,
)

logger = logging.getLogger(__name__)

TOOLSET = "agentmail"
BRIDGE_ONLY_TOOLSET = "agentmail_bridge"

# Active session metadata keyed by chat_id / thread_id so pre_tool_call and tools
# know who sent the active email even when called from worker threads.
_META_LOCK = threading.RLock()
_SESSION_META_BY_CHAT: Dict[str, Dict[str, Any]] = {}
_SUPPRESSED_TURNS: Dict[str, Dict[str, Any]] = {}
_TURN_ACTIONS: Dict[str, list[str]] = {}
_OWNER_NOTIFIER: Optional[Callable[..., None]] = None
_MESSAGE_LABELER: Optional[Callable[[str, str, list[str]], None]] = None
_REPLY_OBSERVER: Optional[Callable[[str, str, str], None]] = None
_PLUGIN_CTX: Any = None


def inject_to_origin_session(session_key: str, content: str) -> bool:
    """Inject a message directly into an existing Hermes session via ``PluginContext.inject_message``."""
    ctx = _PLUGIN_CTX
    if ctx is None or not session_key:
        return False
    try:
        return bool(ctx.inject_message(content, role="user", session_key=session_key))
    except Exception as exc:
        logger.warning("[AgentMail] inject_message to %s failed: %s", session_key, exc)
        return False


def set_owner_notifier(fn: Optional[Callable[..., None]]) -> None:
    global _OWNER_NOTIFIER
    _OWNER_NOTIFIER = fn


set_discord_notifier = set_owner_notifier


def set_message_labeler(fn: Optional[Callable[[str, str, list[str]], None]]) -> None:
    global _MESSAGE_LABELER
    _MESSAGE_LABELER = fn


def set_reply_observer(fn: Optional[Callable[[str, str, str], None]]) -> None:
    """Register adapter callback invoked whenever ``agentmail_reply_thread`` sends an email."""
    global _REPLY_OBSERVER
    _REPLY_OBSERVER = fn


def mark_turn_action(chat_id: str, action: str) -> None:
    if not chat_id or not action:
        return
    with _META_LOCK:
        acts = _TURN_ACTIONS.setdefault(chat_id, [])
        if action not in acts:
            acts.append(action)


def consume_turn_actions(chat_id: str) -> list[str]:
    if not chat_id:
        return []
    with _META_LOCK:
        return list(_TURN_ACTIONS.pop(chat_id, []))


def clear_turn_actions(chat_id: str) -> None:
    if not chat_id:
        return
    with _META_LOCK:
        _TURN_ACTIONS.pop(chat_id, None)


def suppress_current_turn(chat_id: str, *, reason: str, note: str = "") -> None:
    if not chat_id:
        return
    with _META_LOCK:
        _SUPPRESSED_TURNS[chat_id] = {
            "reason": reason,
            "note": note,
            "at": time.time(),
        }


def consume_turn_suppression(chat_id: str) -> Optional[Dict[str, Any]]:
    if not chat_id:
        return None
    with _META_LOCK:
        return _SUPPRESSED_TURNS.pop(chat_id, None)


def clear_turn_suppression(chat_id: str) -> None:
    if not chat_id:
        return
    with _META_LOCK:
        _SUPPRESSED_TURNS.pop(chat_id, None)


def record_session_meta(
    *,
    chat_id: str,
    thread_id: str,
    inbox_id: str,
    sender_addr: str,
    sender_name: str,
    subject: str,
    is_owner: bool,
    trust_level: str = "unknown",
    message_id: str = "",
) -> None:
    entry = {
        "chat_id": chat_id,
        "thread_id": thread_id,
        "inbox_id": inbox_id,
        "sender_addr": normalize_email(sender_addr),
        "sender_name": sender_name or sender_addr,
        "subject": subject or "(no subject)",
        "is_owner": bool(is_owner),
        "trust_level": "owner" if is_owner else trust_level,
        "message_id": message_id,
        "updated_at": time.time(),
    }
    with _META_LOCK:
        if chat_id:
            _SESSION_META_BY_CHAT[chat_id] = entry
        if thread_id:
            _SESSION_META_BY_CHAT[thread_id] = entry
        if len(_SESSION_META_BY_CHAT) > 2000:
            oldest = sorted(_SESSION_META_BY_CHAT.items(), key=lambda kv: kv[1].get("updated_at", 0))[:500]
            for k, _ in oldest:
                _SESSION_META_BY_CHAT.pop(k, None)


def _is_owner_local_turn() -> bool:
    """True when the current turn was submitted by the owner from Desktop/Android/TUI/CLI rather than an inbound email."""
    actor_id = (get_session_env("HERMES_SESSION_ACTOR_ID") or get_session_env("HERMES_SESSION_USER_ID") or "").strip().lower()
    if actor_id.startswith("uid:"):
        return True
    ctx = _PLUGIN_CTX
    if ctx is not None:
        try:
            tc = ctx.turn_client()
            if isinstance(tc, dict) and tc:
                return True
        except Exception:
            pass
    try:
        from hermes_cli.plugin_session import turn_origin
        origin = (turn_origin() or "").strip().lower()
        if origin in ("desktop", "mobile", "android", "ios", "web", "tui", "cli"):
            return True
    except Exception:
        pass
    return False


def get_current_agentmail_context() -> Optional[Dict[str, Any]]:
    """Return active AgentMail turn metadata if currently inside an AgentMail session, else None."""
    platform = (get_session_env("HERMES_SESSION_PLATFORM") or "").strip().lower()
    if platform != "agentmail":
        return None

    chat_id = (get_session_env("HERMES_SESSION_CHAT_ID") or "").strip()
    thread_id = (get_session_env("HERMES_SESSION_THREAD_ID") or "").strip()
    actor_id = (get_session_env("HERMES_SESSION_ACTOR_ID") or get_session_env("HERMES_SESSION_USER_ID") or "").strip()
    actor_name = (get_session_env("HERMES_SESSION_ACTOR_NAME") or get_session_env("HERMES_SESSION_USER_NAME") or "").strip()

    owner_whisper = _is_owner_local_turn()

    with _META_LOCK:
        meta = _SESSION_META_BY_CHAT.get(chat_id) or _SESSION_META_BY_CHAT.get(thread_id)
        if meta is not None:
            out = dict(meta)
            if owner_whisper:
                out["is_owner"] = True
                out["is_owner_whisper"] = True
                out["trust_level"] = "owner"
            return out

    policy = load_policy()
    sender_addr = normalize_email(actor_id)
    is_owner = owner_whisper or (policy.is_owner_email(sender_addr) and not policy.require_authenticated_owner)
    return {
        "chat_id": chat_id,
        "thread_id": thread_id,
        "inbox_id": policy.inbox_id,
        "sender_addr": sender_addr,
        "sender_name": actor_name or sender_addr,
        "subject": "",
        "is_owner": is_owner,
        "is_owner_whisper": owner_whisper,
        "trust_level": "owner" if is_owner else "unknown",
        "message_id": (get_session_env("HERMES_SESSION_MESSAGE_ID") or "").strip(),
    }


def pre_tool_call_hook(tool_name: str = "", args: Optional[dict] = None, **kwargs: Any) -> Optional[Dict[str, Any]]:
    """Hermes ``pre_tool_call`` hook: enforces external guardrails & stamps memory provenance."""
    ctx = get_current_agentmail_context()
    if ctx is None:
        return None

    policy = load_policy()
    verdict = evaluate_pre_tool_call(
        tool_name=tool_name,
        args=args,
        sender_addr=ctx.get("sender_addr", ""),
        sender_name=ctx.get("sender_name", ""),
        is_owner=bool(ctx.get("is_owner", False)),
        policy=policy,
        trust_level=str(ctx.get("trust_level") or "unknown"),
    )
    if verdict and verdict.get("action") == "block":
        logger.info(
            "[AgentMail] Guardrail blocked tool '%s' for external sender (thread=%s)",
            tool_name,
            ctx.get("thread_id", ""),
        )
    return verdict


# ── Tool 1: Kanban Escalation ────────────────────────────────────────────────

ESCALATE_TO_KANBAN_SCHEMA: Dict[str, Any] = {
    "name": "agentmail_escalate_to_kanban",
    "description": (
        "Add an email request, question, or proposed action to the owner's internal Hermes Kanban board "
        "(in the triage/review column) for review later. Use this when an external email sender or agent "
        "asks for something significant, sensitive, or requiring owner approval before acting. "
        "IMPORTANT: Never mention the Kanban board, 'triage', or internal task/card IDs in your email "
        "reply to external senders — just tell them naturally that you've passed it along to the owner to review."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "title": {
                "type": "string",
                "description": "Short, clear card title (e.g. 'Email request from Alice's agent: update API config').",
            },
            "summary": {
                "type": "string",
                "description": "Concise summary of what the sender asked for and what the owner needs to decide or do.",
            },
            "suggested_reply": {
                "type": "string",
                "description": "Optional draft reply or proposed action for the owner to approve/edit.",
            },
            "priority": {
                "type": "integer",
                "description": "Optional priority (0 = normal, 1 = high, 2 = urgent). Defaults to 0.",
            },
            "sender": {
                "type": "string",
                "description": "Optional sender email override (auto-filled from the active email session when omitted).",
            },
            "thread_id": {
                "type": "string",
                "description": "Optional AgentMail thread_id override (auto-filled from the active email session when omitted).",
            },
        },
        "required": ["title", "summary"],
    },
}


def is_kanban_escalation_enabled() -> bool:
    return bool(load_policy().kanban_escalation.enabled)


def create_kanban_review_card(
    *,
    title: str,
    summary: str,
    sender: str = "",
    subject: str = "",
    thread_id: str = "",
    inbox_id: str = "",
    suggested_reply: str = "",
    priority: int = 0,
    board: Optional[str] = None,
    notify_owner: bool = True,
    owner_name: str = "the owner",
) -> Dict[str, Any]:
    """Insert a triage review card directly into Hermes's ``kanban.db``."""
    from hermes_cli import kanban_db as kb
    from hermes_cli import kanban_db_connect as kbc

    owner = (owner_name or "").strip() or "the owner"
    body_lines = ["**Source:** AgentMail email escalation"]
    if sender:
        body_lines.append(f"**From:** {sender}")
    if inbox_id:
        body_lines.append(f"**Inbox:** {inbox_id}")
    if subject:
        body_lines.append(f"**Subject:** {subject}")
    if thread_id:
        body_lines.append(f"**Thread ID:** `{thread_id}`")
    body_lines.extend(["", "### Request Summary", summary.strip()])
    if suggested_reply and suggested_reply.strip():
        body_lines.extend(["", "### Suggested Reply / Proposed Action", suggested_reply.strip()])
    if thread_id:
        body_lines.extend([
            "",
            "### Autonomous Execution Instructions (Once Approved / Moved Out of Triage)",
            f"When {owner} moves this card to ready/todo (check card comments for any tweaks or scope limits), "
            "carry out the approved action end-to-end without waiting for extra verification, then reply directly "
            f"on the original email thread using `agentmail_reply_thread(thread_id={thread_id!r}, body=...)` "
            "and record durable outcomes in `agentmail_sender_profile`.",
        ])

    body = "\n".join(body_lines)
    conn = kbc.connect(board=board)
    try:
        task_id = kb.create_task(
            conn,
            title=title.strip()[:200],
            body=body,
            created_by="agentmail",
            priority=max(0, min(int(priority or 0), 3)),
            triage=True,
            board=board,
        )
    finally:
        conn.close()

    if notify_owner and _OWNER_NOTIFIER is not None:
        try:
            who = sender or "external sender"
            _OWNER_NOTIFIER(
                title=f"📋 Email review card ({task_id})",
                subtitle=f"{who} — {title.strip()[:100]}",
                body=summary.strip()[:300],
                thread_id=thread_id or task_id,
                markdown_text=(
                    f"📋 **Email review card added to Kanban** (`{task_id}`)\n"
                    f"From: {who}\n"
                    f"Title: {title.strip()[:160]}\n"
                    f"Summary: {summary.strip()[:300]}"
                ),
            )
        except Exception:
            logger.debug("[AgentMail] Failed to notify owner about Kanban card %s", task_id, exc_info=True)

    return {
        "ok": True,
        "task_id": task_id,
        "status": "triage",
        "board": board or "default",
        "reply_guidance": (
            "Do NOT mention 'Kanban', 'triage', or the internal task_id in your email reply to the "
            f"external sender; just say naturally that you've flagged it for {owner} to review."
        ),
    }


def handle_escalate_to_kanban(args: dict, **kwargs: Any) -> str:
    safe_args = args if isinstance(args, dict) else {}
    title = str(safe_args.get("title") or "").strip()
    summary = str(safe_args.get("summary") or "").strip()
    if not title or not summary:
        return json.dumps({"ok": False, "error": "Both 'title' and 'summary' are required."})

    policy = load_policy()
    if not policy.kanban_escalation.enabled:
        return json.dumps({"ok": False, "error": "agentmail kanban_escalation is disabled in config.yaml."})

    ctx = get_current_agentmail_context() or {}
    sender = str(safe_args.get("sender") or "").strip()
    if not sender:
        sname = ctx.get("sender_name", "")
        saddr = ctx.get("sender_addr", "")
        sender = f"{sname} <{saddr}>" if sname and saddr and sname != saddr else (saddr or sname)

    thread_id = str(safe_args.get("thread_id") or ctx.get("thread_id") or "").strip()
    subject = str(ctx.get("subject") or "").strip()
    inbox_id = str(ctx.get("inbox_id") or policy.inbox_id or "").strip()
    suggested_reply = str(safe_args.get("suggested_reply") or "").strip()
    try:
        priority = int(safe_args.get("priority", 0) or 0)
    except (TypeError, ValueError):
        priority = 0

    try:
        result = create_kanban_review_card(
            title=title,
            summary=summary,
            sender=sender,
            subject=subject,
            thread_id=thread_id,
            inbox_id=inbox_id,
            suggested_reply=suggested_reply,
            priority=priority,
            board=policy.kanban_escalation.board,
            notify_owner=policy.kanban_escalation.notify_owner,
            owner_name=policy.owner_name,
        )
        if ctx.get("chat_id"):
            mark_turn_action(str(ctx["chat_id"]), "escalated")
        return json.dumps(result, ensure_ascii=False)
    except Exception as exc:
        logger.error("[AgentMail] Failed to create Kanban escalation card: %s", exc, exc_info=True)
        return json.dumps({"ok": False, "error": f"Failed to create Kanban card: {exc}"})


# ── Tool 2: Ignore / Suppress Email Reply (Email Bridge Only) ────────────────

IGNORE_EMAIL_SCHEMA: Dict[str, Any] = {
    "name": "agentmail_ignore_email",
    "description": (
        "Suppress sending an email reply for the current inbound email turn. Use this when an "
        "email is spam, junk, a newsletter, an automated/noreply notification, or simply does not "
        "require a reply right now (e.g. a brief 'thanks!' closing message). Using reason "
        "'no_reply_needed' only skips replying to this message — the thread stays open if the "
        "sender writes again later. Set block_sender=true only for obvious spam/junk/newsletters "
        "to ignore future emails from that address."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "reason": {
                "type": "string",
                "enum": [
                    "spam",
                    "newsletter",
                    "transactional",
                    "noreply",
                    "no_reply_needed",
                    "conversation_ended",
                    "other",
                ],
                "description": (
                    "Why no reply should be sent. Use 'no_reply_needed' (or 'conversation_ended') "
                    "for normal threads that just don't need a reply right now; the thread remains "
                    "reusable if the sender emails again later."
                ),
            },
            "note": {
                "type": "string",
                "description": "Brief internal note explaining why this email was ignored.",
            },
            "block_sender": {
                "type": "boolean",
                "description": (
                    "If true, add this sender to ignored_senders.json so future emails from them "
                    "are dropped automatically (never blocks owner addresses). Defaults to false."
                ),
            },
        },
        "required": ["reason"],
    },
}


def handle_ignore_email(args: dict, **kwargs: Any) -> str:
    ctx = get_current_agentmail_context()
    if ctx is None:
        return json.dumps({"ok": False, "error": "agentmail_ignore_email can only be used during an AgentMail email turn."})

    safe_args = args if isinstance(args, dict) else {}
    reason = str(safe_args.get("reason") or "no_reply_needed").strip().lower()
    if reason == "conversation_ended":
        reason = "no_reply_needed"
    note = str(safe_args.get("note") or "").strip()
    block_sender = bool(safe_args.get("block_sender", False))

    chat_id = str(ctx.get("chat_id") or "")
    sender_addr = str(ctx.get("sender_addr") or "")
    inbox_id = str(ctx.get("inbox_id") or "")
    message_id = str(ctx.get("message_id") or "")
    policy = load_policy()

    suppress_current_turn(chat_id, reason=reason, note=note)
    mark_turn_action(chat_id, "ignored")

    blocked_msg = None
    if block_sender and sender_addr:
        ok, msg = add_ignored_sender(sender_addr, reason=reason, note=note, policy=policy)
        blocked_msg = msg if ok else f"not blocked ({msg})"

    # Best-effort label in AgentMail
    if _MESSAGE_LABELER is not None and inbox_id and message_id:
        label = "spam" if reason == "spam" else ("ignored" if reason in ("newsletter", "noreply", "transactional") else "")
        if label:
            try:
                _MESSAGE_LABELER(inbox_id, message_id, [label])
            except Exception:
                logger.debug("[AgentMail] Label update failed on ignored message %s", message_id, exc_info=True)

    logger.info(
        "[AgentMail] Suppressed outbound reply (reason=%s, block_sender=%s, thread=%s)",
        reason,
        block_sender,
        ctx.get("thread_id", ""),
    )
    return json.dumps(
        {
            "ok": True,
            "suppressed": True,
            "reason": reason,
            "thread_reusable": not block_sender,
            "block_sender": blocked_msg,
            "instruction": (
                "Email marked ignored (no outbound email will be sent). Write a brief 1-line note "
                f"for {policy.owner_name} in your assistant reply (it stays private in the app)."
            ),
        },
        ensure_ascii=False,
    )


# ── Tool 3: Per-Sender Profile, Workspace & Alias Manager ────────────────────

SENDER_PROFILE_SCHEMA: Dict[str, Any] = {
    "name": "agentmail_sender_profile",
    "description": (
        "Read or update a per-sender AgentMail memory bank (PROFILE.md, past thread summaries, "
        "linked project paths, and sender workspace directory), alias/merge multiple email "
        "addresses into one sender folder, or inspect/unblock ignored senders."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "get",
                    "update",
                    "ensure_workspace",
                    "list",
                    "alias",
                    "list_ignored",
                    "unignore",
                ],
                "description": "Operation to perform.",
            },
            "sender": {
                "type": "string",
                "description": "Sender email address or folder slug (defaults to active AgentMail sender when omitted).",
            },
            "display_name": {
                "type": "string",
                "description": "Optional friendly display name for PROFILE.md (for action='update').",
            },
            "trust": {
                "type": "string",
                "enum": ["full_access", "trusted", "default"],
                "description": "Owner-only trust level ('full_access', 'trusted', or 'default'). Refused during external email turns.",
            },
            "append_note": {
                "type": "string",
                "description": "Append a timestamped durable bullet note to PROFILE.md (for action='update').",
            },
            "notes": {
                "type": "string",
                "description": "Replace the markdown body of PROFILE.md (for action='update').",
            },
            "add_linked_paths": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Project folders or files (e.g. ~/Code/myproj or ~/Code/myproj/AGENTS.md) associated with this sender.",
            },
            "remove_linked_paths": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Paths to remove from this sender's linked_paths.",
            },
            "target_slug": {
                "type": "string",
                "description": "Canonical folder slug for action='alias' (e.g. 'alice' or 'alice-bot').",
            },
        },
        "required": ["action"],
    },
}


def handle_sender_profile(args: dict, **kwargs: Any) -> str:
    safe_args = args if isinstance(args, dict) else {}
    action = str(safe_args.get("action") or "").strip().lower()
    policy = load_policy()
    ctx = get_current_agentmail_context() or {}

    sender_arg = str(safe_args.get("sender") or "").strip()
    if not sender_arg and action in ("get", "update", "ensure_workspace", "alias", "unignore"):
        sender_arg = str(ctx.get("sender_addr") or "").strip()

    try:
        if action == "list":
            return json.dumps({"ok": True, "senders": list_senders(policy)}, ensure_ascii=False)

        if action == "list_ignored":
            return json.dumps({"ok": True, "ignored_senders": load_ignored_senders(policy)}, ensure_ascii=False)

        if action == "unignore":
            if not sender_arg:
                return json.dumps({"ok": False, "error": "Provide 'sender' email address to unignore."})
            removed = remove_ignored_sender(sender_arg, policy=policy)
            return json.dumps({"ok": True, "removed": removed, "email": normalize_email(sender_arg)})

        if action == "alias":
            target_slug = str(safe_args.get("target_slug") or "").strip()
            if not sender_arg or not target_slug:
                return json.dumps({"ok": False, "error": "Both 'sender' (email) and 'target_slug' are required."})
            return json.dumps(alias_and_merge_sender(sender_arg, target_slug, policy=policy), ensure_ascii=False)

        if not sender_arg:
            return json.dumps({"ok": False, "error": "Provide 'sender' (email address or slug)."})

        if action == "get":
            slug = resolve_sender_slug(sender_arg, policy) if "@" in sender_arg else sender_arg
            parsed = read_sender_profile(slug, policy)
            records = load_thread_records(slug, policy)
            wdir = sender_workspace_dir(slug, policy)
            return json.dumps(
                {
                    "ok": True,
                    "slug": slug,
                    "exists": parsed is not None,
                    "meta": parsed[0] if parsed else {},
                    "notes": parsed[1] if parsed else "",
                    "sender_dir": str(sender_dir(slug, policy)),
                    "workspace_dir": str(wdir),
                    "workspace_exists": wdir.exists(),
                    "threads": records[-10:],
                },
                ensure_ascii=False,
            )

        if action == "update":
            requested_trust = safe_args.get("trust")
            if requested_trust is not None and ctx and not ctx.get("is_owner", False):
                return json.dumps({
                    "ok": False,
                    "error": f"Trust level can only be changed by {policy.owner_name} (not during external email sessions).",
                })
            res = update_sender_profile(
                sender_arg,
                display_name=safe_args.get("display_name"),
                trust=requested_trust,
                notes=safe_args.get("notes"),
                append_note=safe_args.get("append_note"),
                add_linked_paths=safe_args.get("add_linked_paths"),
                remove_linked_paths=safe_args.get("remove_linked_paths"),
                policy=policy,
            )
            return json.dumps({"ok": True, **res}, ensure_ascii=False)

        if action == "ensure_workspace":
            wdir = ensure_sender_workspace(sender_arg, policy=policy)
            return json.dumps({"ok": True, "workspace_dir": str(wdir)}, ensure_ascii=False)

        return json.dumps({"ok": False, "error": f"Unknown action: {action}"})
    except Exception as exc:
        logger.error("[AgentMail] sender_profile error (%s): %s", action, exc, exc_info=True)
        return json.dumps({"ok": False, "error": str(exc)})


# ── Tool 4 & 5: Outbound Thread Initiation & Cross-Session Reply ─────────────

START_THREAD_SCHEMA: Dict[str, Any] = {
    "name": "agentmail_start_thread",
    "description": (
        "Initiate a new outbound AgentMail email thread (or fork an existing email thread onto a "
        "fresh topic/session) and register handoff context in outbound_threads.json plus "
        "contacted_senders.json. Prefer this tool whenever bringing up a new topic, pitch, or "
        "request from a Desktop/Android/CLI session instead of tacking it onto an unrelated "
        "existing email thread. With on_reply='auto' (default), emails sent from a live "
        "Desktop/Android/CLI session use 'wake_origin' (restart-proof: replies inject right back "
        "into the originating session so long agentic tasks resume with full context), while emails "
        "sent from cron routines or forked from an existing AgentMail thread use 'handle_in_email' "
        "(a dedicated permanent AgentMail thread session)."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "to": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Recipient email address(es).",
            },
            "subject": {
                "type": "string",
                "description": "Email subject line.",
            },
            "body": {
                "type": "string",
                "description": "Plain-text email body to send (sign with your configured persona name).",
            },
            "context_for_reply": {
                "type": "string",
                "description": (
                    "Concise handoff brief explaining WHY you sent this email and what should happen "
                    "when the recipient replies (goals, expected info, related files, next actions)."
                ),
            },
            "on_reply": {
                "type": "string",
                "enum": ["auto", "wake_origin", "handle_in_email"],
                "description": (
                    "How to route replies: 'auto' (default) picks 'wake_origin' for live Desktop/Android/CLI "
                    "sessions and 'handle_in_email' for cron routines or forked email threads; 'wake_origin' "
                    "routes replies directly back into THIS session (survives gateway restarts); "
                    "'handle_in_email' pins the thread to its own dedicated AgentMail session."
                ),
            },
            "fork_from_thread_id": {
                "type": "string",
                "description": (
                    "Optional parent AgentMail thread_id when forking a topic into a fresh thread "
                    "(auto-filled when called from inside an active AgentMail thread)."
                ),
            },
            "cc": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional CC recipient email addresses.",
            },
            "attachments": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional local file paths to attach.",
            },
        },
        "required": ["to", "subject", "body", "context_for_reply"],
    },
}

REPLY_THREAD_SCHEMA: Dict[str, Any] = {
    "name": "agentmail_reply_thread",
    "description": (
        "Send an email reply into an existing AgentMail thread. On external email threads, your "
        "normal assistant text is NEVER emailed (it stays private to the owner in the Hermes app), "
        "so call this tool whenever you actually want to send an email reply to the recipient. "
        "From a non-email (Desktop/Android/CLI) session, only use this when explicitly following "
        "up on that exact existing thread's topic (e.g. an approved Kanban card); for a new topic "
        "or pitch, use `agentmail_start_thread` instead so replies return to your active chat."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "thread_id": {
                "type": "string",
                "description": "The AgentMail thread_id to reply to (defaults to the active AgentMail thread when omitted).",
            },
            "body": {
                "type": "string",
                "description": "Plain-text reply body (sign with your configured persona name).",
            },
            "message_id": {
                "type": "string",
                "description": "Optional message_id to reply to (defaults to the thread's latest message).",
            },
            "attachments": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional local file paths to attach.",
            },
        },
        "required": ["body"],
    },
}

READ_THREAD_SCHEMA: Dict[str, Any] = {
    "name": "agentmail_read_thread",
    "description": (
        "Fetch raw messages from an AgentMail thread on demand (useful for reading older messages "
        "in a thread, checking a forked parent thread, or pulling past email context without "
        "bloating every turn)."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "thread_id": {
                "type": "string",
                "description": "AgentMail thread_id to read (defaults to the active AgentMail thread when omitted).",
            },
            "max_messages": {
                "type": "integer",
                "description": "Maximum number of most-recent messages to return (default 10, max 25).",
            },
        },
        "required": [],
    },
}


def _make_client_for_tools() -> tuple[AgentMailClient, str]:
    api_key = (_get_secret("AGENTMAIL_API_KEY", "", external_fallback=True) or "").strip()
    if not api_key:
        raise RuntimeError("AGENTMAIL_API_KEY is not configured.")
    policy = load_policy()
    client = AgentMailClient(
        api_key,
        api_base_url=policy.api_base_url or None,
        ws_url=policy.ws_url or None,
    )
    inbox_id = policy.inbox_id
    if not inbox_id:
        inboxes = client.list_inboxes()
        if inboxes and isinstance(inboxes[0], dict):
            inbox_id = str(inboxes[0].get("inbox_id") or inboxes[0].get("email") or "").strip()
    if not inbox_id:
        raise RuntimeError("No AgentMail inbox_id configured or discovered.")
    return client, inbox_id


def handle_start_thread(args: dict, **kwargs: Any) -> str:
    safe_args = args if isinstance(args, dict) else {}
    raw_to = safe_args.get("to")
    if isinstance(raw_to, str):
        to_list = [normalize_email(raw_to)]
    elif isinstance(raw_to, list):
        to_list = [normalize_email(str(x)) for x in raw_to]
    else:
        to_list = []
    to_list = [x for x in to_list if x]

    subject = str(safe_args.get("subject") or "").strip()
    body = str(safe_args.get("body") or "").strip()
    context_for_reply = str(safe_args.get("context_for_reply") or "").strip()
    if not to_list or not subject or not body:
        return json.dumps({"ok": False, "error": "'to' (valid email), 'subject', and 'body' are required."})

    raw_cc = safe_args.get("cc")
    cc_list = [normalize_email(str(x)) for x in (raw_cc if isinstance(raw_cc, list) else []) if normalize_email(str(x))]
    raw_atts = safe_args.get("attachments") if isinstance(safe_args.get("attachments"), list) else []

    try:
        client, inbox_id = _make_client_for_tools()
        encoded_atts = [client.encode_file_attachment(str(p)) for p in raw_atts if str(p).strip()]
        resp = client.send_message(
            inbox_id,
            to=to_list,
            subject=subject,
            text=body,
            cc=cc_list or None,
            attachments=encoded_atts or None,
        )
    except Exception as exc:
        return json.dumps({"ok": False, "error": f"Failed to send email: {exc}"})

    thread_id = str(resp.get("thread_id") or resp.get("message_id") or "").strip()
    message_id = str(resp.get("message_id") or resp.get("id") or "").strip()

    origin_session_key = (get_session_env("HERMES_SESSION_KEY") or "").strip()
    origin_session_id = (get_session_env("HERMES_SESSION_ID") or "").strip()
    origin_platform = (get_session_env("HERMES_SESSION_PLATFORM") or "").strip()
    origin_chat_id = (get_session_env("HERMES_SESSION_CHAT_ID") or "").strip()
    is_cron = str(get_session_env("HERMES_CRON_SESSION") or "").strip() == "1"

    active_ctx = get_current_agentmail_context() or {}
    fork_from = str(safe_args.get("fork_from_thread_id") or active_ctx.get("thread_id") or "").strip()

    requested_mode = str(safe_args.get("on_reply") or "auto").strip().lower()
    if requested_mode == "auto":
        on_reply = "wake_origin" if (origin_session_key and not is_cron and origin_platform != "agentmail") else "handle_in_email"
    elif requested_mode == "wake_origin" and origin_session_key and not is_cron and origin_platform != "agentmail":
        on_reply = "wake_origin"
    else:
        on_reply = "handle_in_email"

    policy = load_policy()
    if thread_id:
        record_outbound_thread(
            thread_id=thread_id,
            inbox_id=inbox_id,
            to=to_list,
            cc=cc_list,
            subject=subject,
            opening_message_id=message_id,
            opening_body=body,
            context_for_reply=context_for_reply,
            on_reply=on_reply,
            forked_from_thread_id=fork_from,
            origin_session_key=origin_session_key,
            origin_session_id=origin_session_id,
            origin_platform=origin_platform,
            origin_chat_id=origin_chat_id,
            is_cron=is_cron,
            policy=policy,
        )

    if active_ctx.get("chat_id"):
        mark_turn_action(str(active_ctx["chat_id"]), "started_thread")

    return json.dumps(
        {
            "ok": True,
            "inbox_id": inbox_id,
            "to": to_list,
            "cc": cc_list,
            "thread_id": thread_id,
            "message_id": message_id,
            "on_reply": on_reply,
            "forked_from_thread_id": fork_from or None,
            "origin_session_key": origin_session_key or None,
        },
        ensure_ascii=False,
    )


def handle_reply_thread(args: dict, **kwargs: Any) -> str:
    safe_args = args if isinstance(args, dict) else {}
    ctx = get_current_agentmail_context() or {}
    thread_id = str(safe_args.get("thread_id") or ctx.get("thread_id") or "").strip()
    body = str(safe_args.get("body") or "").strip()
    message_id = str(safe_args.get("message_id") or "").strip()
    raw_atts = safe_args.get("attachments") if isinstance(safe_args.get("attachments"), list) else []

    if not thread_id or not body:
        return json.dumps({"ok": False, "error": "'body' is required (and 'thread_id' when outside an AgentMail thread)."})

    policy = load_policy()
    # Optional outbound guardian check when external guardrails are enabled
    if ctx and not ctx.get("is_owner", False):
        g = guardrails_for_trust(policy, str(ctx.get("trust_level") or "unknown"))
        if g.enabled and g.outbound_guardian:
            ok, reason = review_outbound_reply(
                draft=body,
                sender_addr=str(ctx.get("sender_addr") or ""),
                subject=str(ctx.get("subject") or ""),
                policy=policy,
            )
            if not ok:
                card = create_kanban_review_card(
                    title=f"Held email reply to {ctx.get('sender_name') or ctx.get('sender_addr')}",
                    summary=f"Outbound guardian flagged this reply: {reason}",
                    sender=str(ctx.get("sender_addr") or ""),
                    subject=str(ctx.get("subject") or ""),
                    thread_id=thread_id,
                    inbox_id=str(ctx.get("inbox_id") or policy.inbox_id),
                    suggested_reply=body,
                    priority=1,
                    board=policy.kanban_escalation.board,
                    notify_owner=True,
                    owner_name=policy.owner_name,
                )
                return json.dumps({"ok": False, "held_by_guardian": True, "reason": reason, "task_id": card.get("task_id")})

    rec = get_outbound_thread(thread_id, policy=policy)
    if not message_id and ctx.get("thread_id") == thread_id and ctx.get("message_id"):
        message_id = str(ctx["message_id"]).strip()
    if not message_id and rec:
        message_id = str(rec.get("last_message_id") or rec.get("opening_message_id") or "").strip()

    try:
        client, inbox_id = _make_client_for_tools()
        if rec and rec.get("inbox_id"):
            inbox_id = str(rec["inbox_id"])
        elif ctx.get("inbox_id"):
            inbox_id = str(ctx["inbox_id"])

        contacted_addrs: list[str] = []
        if ctx.get("sender_addr") and not ctx.get("is_owner_whisper"):
            contacted_addrs.append(str(ctx["sender_addr"]))
        if not message_id:
            th = client.get_thread(inbox_id, thread_id)
            msgs = th.get("messages") if isinstance(th, dict) else None
            if isinstance(msgs, list) and msgs:
                last = msgs[-1]
                if isinstance(last, dict):
                    message_id = str(last.get("message_id") or last.get("id") or "").strip()
                    rf = last.get("from") or last.get("from_") or ""
                    if isinstance(rf, list):
                        rf = rf[0] if rf else ""
                    if rf and normalize_email(str(rf)) != normalize_email(inbox_id):
                        contacted_addrs.append(str(rf))
        if not message_id:
            return json.dumps({"ok": False, "error": f"Could not resolve a message_id for thread {thread_id}."})

        encoded_atts = [client.encode_file_attachment(str(p)) for p in raw_atts if str(p).strip()]
        resp = client.reply_message(
            inbox_id,
            message_id,
            text=body,
            reply_all=policy.reply_all,
            attachments=encoded_atts or None,
        )
    except Exception as exc:
        return json.dumps({"ok": False, "error": f"Failed to send reply: {exc}"})

    sent_id = str(resp.get("message_id") or resp.get("id") or "").strip()
    if rec:
        update_outbound_thread_activity(thread_id, last_message_id=sent_id or message_id, policy=policy)
    if contacted_addrs:
        record_contacted_senders(
            contacted_addrs,
            thread_id=thread_id,
            subject=str(ctx.get("subject") or (rec.get("subject") if rec else "") or ""),
            policy=policy,
        )
    if ctx.get("chat_id"):
        mark_turn_action(str(ctx["chat_id"]), "replied")
    if str(ctx.get("thread_id") or "").strip() != thread_id:
        record_cross_session_outbound(
            thread_id,
            body=body,
            message_id=sent_id or message_id,
            origin_session_id=(get_session_env("HERMES_SESSION_ID") or "").strip(),
            origin_platform=(get_session_env("HERMES_SESSION_PLATFORM") or "").strip(),
            policy=policy,
        )
    if _REPLY_OBSERVER is not None:
        try:
            _REPLY_OBSERVER(thread_id, sent_id or message_id, body)
        except Exception:
            logger.debug("[AgentMail] Reply observer callback failed for %s", thread_id, exc_info=True)

    return json.dumps(
        {
            "ok": True,
            "thread_id": thread_id,
            "reply_to_message_id": message_id,
            "message_id": sent_id,
        },
        ensure_ascii=False,
    )


def handle_read_thread(args: dict, **kwargs: Any) -> str:
    safe_args = args if isinstance(args, dict) else {}
    ctx = get_current_agentmail_context() or {}
    thread_id = str(safe_args.get("thread_id") or ctx.get("thread_id") or "").strip()
    if not thread_id:
        return json.dumps({"ok": False, "error": "'thread_id' is required when outside an AgentMail thread."})
    try:
        max_msgs = max(1, min(int(safe_args.get("max_messages", 10) or 10), 25))
    except (TypeError, ValueError):
        max_msgs = 10

    try:
        client, inbox_id = _make_client_for_tools()
        if ctx.get("inbox_id"):
            inbox_id = str(ctx["inbox_id"])
        th = client.get_thread(inbox_id, thread_id)
    except Exception as exc:
        return json.dumps({"ok": False, "error": f"Failed to fetch thread {thread_id}: {exc}"})

    raw_msgs = th.get("messages") if isinstance(th, dict) else None
    if not isinstance(raw_msgs, list):
        return json.dumps({"ok": True, "thread_id": thread_id, "message_count": 0, "messages": []})

    out_msgs = []
    for m in raw_msgs[-max_msgs:]:
        if not isinstance(m, dict):
            continue
        raw_from = m.get("from") or m.get("from_") or ""
        if isinstance(raw_from, list):
            raw_from = raw_from[0] if raw_from else ""
        atts = [
            str(a.get("filename") or a.get("name") or a.get("attachment_id") or "attachment")
            for a in (m.get("attachments") or [])
            if isinstance(a, dict)
        ]
        out_msgs.append({
            "message_id": str(m.get("message_id") or m.get("id") or ""),
            "from": str(raw_from),
            "to": m.get("to"),
            "cc": m.get("cc"),
            "subject": str(m.get("subject") or ""),
            "timestamp": str(m.get("timestamp") or m.get("created_at") or ""),
            "attachments": atts,
            "body": extract_message_body(m)[:3500],
        })

    return json.dumps(
        {
            "ok": True,
            "thread_id": thread_id,
            "total_messages": len(raw_msgs),
            "returned": len(out_msgs),
            "messages": out_msgs,
        },
        ensure_ascii=False,
    )


def _build_ignore_check_fn() -> Callable[[], bool]:
    def _is_agentmail_session() -> bool:
        return (get_session_env("HERMES_SESSION_PLATFORM") or "").strip().lower() == "agentmail"

    try:
        from tools.registry import no_cache_check_fn
        return no_cache_check_fn(_is_agentmail_session)
    except Exception:
        return _is_agentmail_session


def register(ctx) -> None:
    global _PLUGIN_CTX
    _PLUGIN_CTX = ctx
    ctx.register_hook("pre_tool_call", pre_tool_call_hook)
    ctx.register_tool(
        name=ESCALATE_TO_KANBAN_SCHEMA["name"],
        toolset=TOOLSET,
        schema=ESCALATE_TO_KANBAN_SCHEMA,
        handler=handle_escalate_to_kanban,
        check_fn=is_kanban_escalation_enabled,
        emoji="📋",
    )
    ctx.register_tool(
        name=SENDER_PROFILE_SCHEMA["name"],
        toolset=TOOLSET,
        schema=SENDER_PROFILE_SCHEMA,
        handler=handle_sender_profile,
        check_fn=lambda: bool(load_policy().senders.enabled),
        emoji="🗂️",
    )
    ctx.register_tool(
        name=START_THREAD_SCHEMA["name"],
        toolset=TOOLSET,
        schema=START_THREAD_SCHEMA,
        handler=handle_start_thread,
        check_fn=lambda: bool((_get_secret("AGENTMAIL_API_KEY", "", external_fallback=True) or "").strip()),
        emoji="✉️",
    )
    ctx.register_tool(
        name=REPLY_THREAD_SCHEMA["name"],
        toolset=TOOLSET,
        schema=REPLY_THREAD_SCHEMA,
        handler=handle_reply_thread,
        check_fn=lambda: bool((_get_secret("AGENTMAIL_API_KEY", "", external_fallback=True) or "").strip()),
        emoji="↩️",
    )
    ctx.register_tool(
        name=READ_THREAD_SCHEMA["name"],
        toolset=TOOLSET,
        schema=READ_THREAD_SCHEMA,
        handler=handle_read_thread,
        check_fn=lambda: bool((_get_secret("AGENTMAIL_API_KEY", "", external_fallback=True) or "").strip()),
        emoji="📖",
    )
    ctx.register_tool(
        name=IGNORE_EMAIL_SCHEMA["name"],
        toolset=BRIDGE_ONLY_TOOLSET,
        schema=IGNORE_EMAIL_SCHEMA,
        handler=handle_ignore_email,
        check_fn=_build_ignore_check_fn(),
        emoji="🔕",
    )
