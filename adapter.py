"""AgentMail (agentmail.to) Gateway Platform Adapter for Hermes Agent.

Connects via persistent WebSocket (``wss://ws.agentmail.to/v0``) for real-time
``message.received`` events and replies in-thread via the AgentMail REST API.

Key features:
  - Verified owner routing (``owner_emails`` + SPF/DKIM/DMARC check) gets full,
    unrestricted Hermes access with automatic in-thread email replies.
  - External senders / external agents use tool-call-only egress (so the owner can
    privately chat with Hermes inside any email thread), 4-tier trust levels,
    cold-call stranger pausing, initiated-contact tracking, restart-proof
    ``wake_origin`` routing, thread forking, per-sender memory banks with PDF
    auto-ingestion, mobile push / Discord visibility alerts, Kanban escalation,
    and a live-reloaded guardrail framework.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from gateway.config import Platform, PlatformConfig
from gateway.platforms._shared import (
    get_scoped_secret as _get_secret,
    seed_extra_from_env as _seed_extra_from_env,
    send_error,
)
from gateway.platforms.base import (
    BasePlatformAdapter,
    SendResult,
    cache_document_from_bytes,
    cache_image_from_bytes,
)
from gateway.platforms.event import MessageEvent, MessageType
from gateway.platforms.helpers import MessageDeduplicator, cancel_task, hash_for_log
from gateway.platforms.send_targets import StandaloneSendPolicy, regex_stripped_parser

from .client import (
    AgentMailAPIError,
    AgentMailClient,
    check_sender_authentication,
    extract_display_name,
    extract_headers_dict,
    extract_message_body,
    normalize_email,
)
from .guardrails import (
    clear_turn_actions,
    clear_turn_suppression,
    consume_turn_actions,
    consume_turn_suppression,
    create_kanban_review_card,
    inject_to_origin_session,
    record_session_meta,
    set_message_labeler,
    set_owner_notifier,
    set_reply_observer,
)
from .outbound import (
    consume_cross_session_outbounds,
    format_prior_thread_messages,
    get_outbound_thread,
    get_thread_prompt_state,
    is_contacted_sender,
    save_thread_prompt_state,
    update_outbound_thread_activity,
)
from .policy import (
    AgentMailPolicy,
    can_wake_origin,
    external_rules_fingerprint,
    format_external_inbound_prompt,
    format_wake_origin_message,
    guardrails_for_trust,
    is_automated_sender,
    load_policy,
    resolve_external_toolsets,
    review_outbound_reply,
)
from .senders import (
    archive_attachment,
    archive_long_body,
    build_sender_context_block,
    ensure_sender_folder,
    format_ingested_attachments_block,
    ingest_attachment,
    is_ignored_sender,
    resolve_sender_slug,
    sender_trust_level,
    upsert_thread_summary,
)

logger = logging.getLogger(__name__)

MAX_MESSAGE_LENGTH = 50_000
_IMAGE_EXTS = frozenset({".jpg", ".jpeg", ".png", ".gif", ".webp"})
_SEND_TARGET_RE = re.compile(r"^\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s*$")
_WS_BACKOFF_MIN = 2.0
_WS_BACKOFF_MAX = 60.0

_PLATFORM_HINT = (
    "You are operating inside an AgentMail email session. "
    "On verified OWNER email threads (when the owner emails you from an address in owner_emails), your final "
    "assistant response is emailed straight back to the owner automatically. "
    "On ALL EXTERNAL email threads (anyone other than the owner), your assistant text is NEVER emailed out — "
    "it stays strictly private to the owner in the Hermes Desktop/Android app so the owner can also chat with you "
    "inside the same thread! To actually send an email reply to an external sender, you MUST call "
    "`agentmail_reply_thread` (or `agentmail_start_thread` to fork a fresh topic into a new email thread). "
    "Always introduce yourself and sign emails using your configured persona name."
)


@dataclass
class _ThreadState:
    chat_id: str
    thread_id: str
    inbox_id: str
    sender_addr: str
    sender_name: str
    subject: str
    is_owner: bool
    trust_level: str = "unknown"
    initiated_contact: bool = False
    is_cold_stranger: bool = False
    awaiting_inbound_turn_finish: bool = False
    consecutive_auto_replies: int = 0
    last_rules_fingerprint: str = ""
    last_session_id: str = ""
    last_forked_to_count: int = 0
    last_message_id: str = ""
    inbound_count: int = 0
    outbound_count: int = 0
    summarized_msg_count: int = 0
    started_at: float = field(default_factory=time.time)
    last_activity_at: float = field(default_factory=time.time)
    start_notified: bool = False
    stop_notified: bool = False
    first_inbound_snippet: str = ""
    last_reply_preview: str = ""
    transcript: List[Dict[str, str]] = field(default_factory=list)
    pending_attachments: List[tuple[str, bytes]] = field(default_factory=list)
    archived_attachments: List[str] = field(default_factory=list)
    idle_timer: Optional[asyncio.Task] = None


def check_requirements() -> bool:
    """Passive dependency probe (never installs packages)."""
    try:
        import websockets  # noqa: F401
        return True
    except ImportError:
        return False


def _resolve_api_key(config: Optional[PlatformConfig] = None) -> str:
    if config is not None:
        key = (getattr(config, "api_key", None) or getattr(config, "token", None) or "").strip()
        if key:
            return key
    return (_get_secret("AGENTMAIL_API_KEY", "", external_fallback=True) or "").strip()


def validate_config(config: PlatformConfig) -> bool:
    return bool(_resolve_api_key(config))


def is_connected(config: PlatformConfig) -> bool:
    return bool(_resolve_api_key(config))


def _env_enablement() -> Optional[dict]:
    """Seed PlatformConfig.extra from env vars when configured via env."""
    if not (_get_secret("AGENTMAIL_API_KEY", "") or "").strip():
        return None
    spec = (
        ("AGENTMAIL_INBOX_ID", "inbox_id", str),
        ("AGENTMAIL_API_BASE_URL", "api_base_url", str),
        ("AGENTMAIL_WS_URL", "ws_url", str),
    )
    return _seed_extra_from_env(spec, home_env="AGENTMAIL_HOME_ADDRESS")


class AgentMailAdapter(BasePlatformAdapter):
    """Hermes gateway adapter for ``agentmail.to`` (WebSocket inbound + REST replies)."""

    MAX_MESSAGE_LENGTH = MAX_MESSAGE_LENGTH

    def __init__(self, config: PlatformConfig):
        super().__init__(config, Platform("agentmail"))
        self._api_key = _resolve_api_key(config)
        self._policy: AgentMailPolicy = load_policy(config.extra)
        self._client = AgentMailClient(
            self._api_key,
            api_base_url=self._policy.api_base_url or None,
            ws_url=self._policy.ws_url or None,
        )
        self._inbox_id: str = self._policy.inbox_id
        self._dedup = MessageDeduplicator()
        self._running = False
        self._ws_task: Optional[asyncio.Task] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._threads: Dict[str, _ThreadState] = {}
        self._sender_reply_timestamps: Dict[str, List[float]] = {}

    def _refresh_policy(self) -> AgentMailPolicy:
        self._policy = load_policy(self.config.extra)
        return self._policy

    async def connect(self, *, is_reconnect: bool = False) -> bool:
        self._loop = asyncio.get_running_loop()
        policy = self._refresh_policy()
        self._api_key = _resolve_api_key(self.config)
        if not self._api_key:
            msg = "AGENTMAIL_API_KEY is not configured."
            logger.error("[AgentMail] %s", msg)
            self._set_fatal_error("agentmail_missing_api_key", msg, retryable=False)
            return False

        self._client = AgentMailClient(
            self._api_key,
            api_base_url=policy.api_base_url or None,
            ws_url=policy.ws_url or None,
        )

        # Verify API key and resolve inbox_id (auto-discover if omitted)
        try:
            inboxes = await asyncio.to_thread(self._client.list_inboxes)
        except Exception as exc:
            logger.error("[AgentMail] Failed to verify API key / list inboxes: %s", exc)
            self._set_fatal_error("agentmail_api_connect_error", str(exc), retryable=True)
            return False

        inbox_ids = [
            str(item.get("inbox_id") or item.get("email") or item.get("id") or "").strip()
            for item in inboxes
            if isinstance(item, dict)
        ]
        inbox_ids = [x for x in inbox_ids if x]

        if not self._inbox_id:
            if not inbox_ids:
                msg = "No AgentMail inboxes found for AGENTMAIL_API_KEY. Create an inbox first."
                logger.error("[AgentMail] %s", msg)
                self._set_fatal_error("agentmail_no_inbox", msg, retryable=False)
                return False
            self._inbox_id = inbox_ids[0]
            logger.info("[AgentMail] Auto-selected inbox %s", hash_for_log(self._inbox_id))
        elif inbox_ids and self._inbox_id not in inbox_ids:
            logger.warning(
                "[AgentMail] Configured inbox_id not in list_inboxes (%d found); proceeding with configured value",
                len(inbox_ids),
            )

        self._running = True
        self._loop = asyncio.get_running_loop()
        set_owner_notifier(self._schedule_owner_notify)
        set_message_labeler(self._label_message_sync)
        set_reply_observer(self._on_external_reply_sent_sync)
        self._ws_task = asyncio.create_task(self._ws_loop(), name="agentmail-ws")
        self._mark_connected()
        self._wire_plugin_handlers(None)
        logger.info("[AgentMail] Connected (inbox=%s, reconnect=%s)", hash_for_log(self._inbox_id), is_reconnect)
        return True

    async def disconnect(self) -> None:
        self._running = False
        set_owner_notifier(None)
        set_message_labeler(None)
        set_reply_observer(None)
        await cancel_task(self._ws_task)
        self._ws_task = None
        # Flush any active threads with unsummarized replies cleanly on shutdown
        for state in list(self._threads.values()):
            await cancel_task(state.idle_timer)
            state.idle_timer = None
            if state.outbound_count > 0 and (state.inbound_count + state.outbound_count) > state.summarized_msg_count:
                await self._finalize_quiet_thread(state)
        self._mark_disconnected()
        logger.info("[AgentMail] Disconnected.")

    def _label_message_sync(self, inbox_id: str, message_id: str, add_labels: List[str]) -> None:
        try:
            self._client.update_message_labels(inbox_id, message_id, add_labels=add_labels, remove_labels=["unread"])
        except Exception:
            logger.debug("[AgentMail] Best-effort label update failed for %s", message_id, exc_info=True)

    async def _peek_active_session_id(self, source) -> str:
        """Return the current non-resetting Hermes ``session_id`` for ``source``, or ``""`` if none/resetting."""
        runner = getattr(self, "gateway_runner", None)
        if runner is None:
            return ""
        try:
            skey = self._source_session_key(source)
            entry = await runner.async_session_store.lookup_by_session_key(skey)
            if entry is None:
                return ""
            if getattr(entry, "suspended", False) or getattr(entry, "is_fresh_reset", False):
                return ""
            store = getattr(runner, "session_store", None)
            if store is not None:
                reset_fn = getattr(store, "_route_reset_reason", None)
                if callable(reset_fn) and reset_fn(entry):
                    return ""
            return str(entry.session_id or "").strip()
        except Exception:
            return ""

    async def _ensure_origin_session_mounted(self, origin_session_key: str) -> bool:
        """Cold-restore a stored local (Desktop/Android/CLI) session into SessionAuthority after a gateway restart.

        Uses Hermes's official ``prepare_local_session`` (off-loop) + ``publish_local_session`` (on-loop)
        from ``gateway.session_local_recovery`` so ``wake_origin`` survives gateway restarts cleanly with
        full local-adapter routing, policy, and lineage intact.
        """
        runner = getattr(self, "gateway_runner", None)
        if runner is None or not origin_session_key:
            return False
        try:
            from gateway.session_authorities import authority_for_home
            from gateway.session_history_mount import is_history_mount
            from gateway.session_identity import replace_source
            from gateway.session_local_recovery import prepare_local_session, publish_local_session
            from hermes_constants import get_hermes_home

            entry = await runner.async_session_store.lookup_by_session_key(origin_session_key)
            if entry is None or entry.origin is None:
                return False
            source = replace_source(runner._restored_source(entry))
            if source.platform != Platform.LOCAL:
                return True

            home = Path(get_hermes_home())
            authority = authority_for_home(runner, home)
            if authority is None:
                return False

            sid = str(source.chat_id or entry.session_id or "").strip()
            if not sid:
                return False

            live = authority.sessions.get(sid)
            if live is not None and live.route == origin_session_key and not is_history_mount(live):
                return True

            prepared = await asyncio.to_thread(prepare_local_session, authority, sid)
            publish_local_session(authority, sid, prepared)
            logger.info(
                "[AgentMail] Restored stored local session %s into session authority for wake_origin",
                sid,
            )
            return True
        except Exception as exc:
            logger.warning("[AgentMail] Could not restore local session %s: %s", origin_session_key, exc)
            return False

    def _on_external_reply_sent_sync(self, thread_id: str, message_id: str, body: str) -> None:
        """Thread-safe hook invoked when ``agentmail_reply_thread`` sends an outbound email."""
        loop = getattr(self, "_loop", None)
        if loop is None or loop.is_closed():
            return
        try:
            asyncio.run_coroutine_threadsafe(
                self._on_external_reply_sent(thread_id, message_id, body),
                loop,
            )
        except Exception:
            logger.debug("[AgentMail] Failed to schedule reply observer for %s", thread_id, exc_info=True)

    async def _on_external_reply_sent(self, thread_id: str, message_id: str, body: str) -> None:
        policy = self._refresh_policy()
        state = self._threads.get(thread_id)
        if state is None:
            for cand in self._threads.values():
                if cand.thread_id == thread_id:
                    state = cand
                    break
        if state is None or state.is_owner:
            return

        state.outbound_count += 1
        state.consecutive_auto_replies += 1
        state.last_activity_at = time.time()
        state.last_reply_preview = " ".join((body or "").split())[:180]
        state.transcript.append({
            "role": "outbound",
            "from": self._inbox_id,
            "text": (body or "")[:4000],
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
        if len(state.transcript) > 60:
            state.transcript = state.transcript[-60:]
        self._sender_reply_timestamps.setdefault(state.sender_addr, []).append(time.time())

        if policy.senders.enabled:
            try:
                slug, _ = await asyncio.to_thread(
                    ensure_sender_folder,
                    state.sender_addr,
                    state.sender_name,
                    policy,
                )
                if state.pending_attachments:
                    staged = list(state.pending_attachments)
                    state.pending_attachments.clear()
                    for fname, fbytes in staged:
                        try:
                            saved = await asyncio.to_thread(
                                archive_attachment,
                                slug,
                                state.thread_id,
                                fname,
                                fbytes,
                                policy,
                            )
                            state.archived_attachments.append(str(saved))
                        except Exception as exc:
                            logger.debug("[AgentMail] Deferred attachment archive skipped (%s): %s", fname, exc)
            except Exception as exc:
                logger.debug("[AgentMail] Sender folder creation skipped: %s", exc)

        if self._should_notify_visibility(state, policy):
            if not state.start_notified and policy.visibility.notify_on_thread_start:
                state.start_notified = True
                await self._notify_thread_start(state, state.first_inbound_snippet)
            elif state.consecutive_auto_replies >= 6 and state.consecutive_auto_replies % 6 == 0:
                await self._notify_owner(
                    title=f"🔁 Ongoing email exchange ({state.consecutive_auto_replies} replies)",
                    subtitle=f"{state.sender_name} — {state.subject[:100]}",
                    body=f"{policy.assistant_name} has exchanged {state.consecutive_auto_replies} consecutive replies with {state.sender_addr} without you chiming in.",
                    thread_id=state.thread_id,
                )

        self._reset_thread_idle_timer(state, policy)
        logger.info("[AgentMail] Recorded tool-sent reply (%s, thread=%s)", message_id or "ok", state.thread_id)

    # ── WebSocket Inbound Loop ───────────────────────────────────────────────

    async def _ws_loop(self) -> None:
        import websockets

        backoff = _WS_BACKOFF_MIN
        uri = self._client.build_ws_uri()

        while self._running:
            try:
                async with websockets.connect(
                    uri,
                    ping_interval=30,
                    ping_timeout=20,
                    close_timeout=10,
                    max_size=16 * 1024 * 1024,
                ) as ws:
                    subscribe_frame = {
                        "type": "subscribe",
                        "event_types": ["message.received"],
                        "inbox_ids": [self._inbox_id],
                    }
                    await ws.send(json.dumps(subscribe_frame))
                    backoff = _WS_BACKOFF_MIN
                    logger.info("[AgentMail] WebSocket subscribed to message.received")

                    async for raw in ws:
                        if not self._running:
                            break
                        if isinstance(raw, bytes):
                            raw = raw.decode("utf-8", errors="replace")
                        try:
                            frame = json.loads(raw)
                        except json.JSONDecodeError:
                            logger.debug("[AgentMail] Ignoring non-JSON WebSocket frame")
                            continue
                        if not isinstance(frame, dict):
                            continue
                        await self._handle_ws_frame(frame)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                if not self._running:
                    break
                delay = min(_WS_BACKOFF_MAX, backoff) + random.uniform(0.0, 1.5)
                logger.warning("[AgentMail] WebSocket disconnected (%s); reconnecting in %.1fs", exc, delay)
                await asyncio.sleep(delay)
                backoff = min(_WS_BACKOFF_MAX, backoff * 2.0)

    async def _handle_ws_frame(self, frame: Dict[str, Any]) -> None:
        ftype = str(frame.get("type") or "").strip().lower()
        if ftype == "subscribed":
            logger.debug("[AgentMail] Subscription confirmed: %s", frame.get("inbox_ids"))
            return
        if ftype == "error":
            logger.error("[AgentMail] WebSocket error frame: %s", frame.get("message") or frame)
            return

        event_type = str(frame.get("event_type") or "").strip().lower()
        if event_type != "message.received":
            return

        event_id = str(frame.get("event_id") or "").strip()
        msg = frame.get("message")
        if not isinstance(msg, dict):
            return
        message_id = str(msg.get("message_id") or msg.get("id") or "").strip()
        dedup_key = event_id or message_id
        if dedup_key and self._dedup.is_duplicate(dedup_key):
            logger.debug("[AgentMail] Skipping duplicate event %s", dedup_key)
            return

        try:
            await self._process_inbound_message(msg)
        except Exception:
            logger.exception("[AgentMail] Error processing inbound message %s", message_id or dedup_key)

    async def _process_inbound_message(self, ws_msg: Dict[str, Any]) -> None:
        policy = self._refresh_policy()
        inbox_id = str(ws_msg.get("inbox_id") or self._inbox_id).strip()
        message_id = str(ws_msg.get("message_id") or ws_msg.get("id") or "").strip()
        thread_id = str(ws_msg.get("thread_id") or message_id).strip()

        # Fetch full message for headers/labels/attachments when possible
        msg = dict(ws_msg)
        if message_id and inbox_id:
            try:
                fetched = await asyncio.to_thread(self._client.get_message, inbox_id, message_id)
                if isinstance(fetched, dict) and fetched:
                    msg.update(fetched)
            except Exception as exc:
                logger.debug("[AgentMail] get_message fallback to WS payload (%s)", exc)

        raw_from = msg.get("from") or msg.get("from_") or ""
        if isinstance(raw_from, list):
            raw_from = raw_from[0] if raw_from else ""
        sender_addr = normalize_email(str(raw_from))
        sender_name = extract_display_name(str(raw_from)) or sender_addr
        subject = str(msg.get("subject") or "(no subject)").strip()

        if not sender_addr:
            logger.debug("[AgentMail] Dropping message with unparseable From header")
            return

        # Prevent self-reply loops
        if sender_addr == normalize_email(inbox_id) or sender_addr == normalize_email(self._inbox_id):
            logger.debug("[AgentMail] Ignoring self-sent message %s", message_id)
            return

        # Determine verified owner vs external sender
        is_owner = False
        if policy.is_owner_email(sender_addr):
            auth_ok, auth_reason = check_sender_authentication(msg)
            if policy.require_authenticated_owner and not auth_ok:
                logger.warning(
                    "[AgentMail] Dropping unauthenticated email claiming owner address (%s): %s",
                    hash_for_log(sender_addr),
                    auth_reason,
                )
                await self._notify_owner(
                    title="⚠️ Spoofed owner email blocked",
                    subtitle=subject[:120],
                    body=f"Blocked unauthenticated email claiming owner address. Reason: {auth_reason}",
                    thread_id=thread_id,
                    markdown_text=(
                        f"⚠️ **Blocked spoofed/unauthenticated email claiming owner address**\n"
                        f"Subject: *{subject[:120]}*\nReason: {auth_reason}"
                    ),
                )
                return
            is_owner = True

        # Check early whether this is a reply to an outbound thread Hermes initiated or a trusted sender
        outbound_rec = get_outbound_thread(thread_id, policy=policy)
        pre_trust = "owner" if is_owner else sender_trust_level(sender_addr, policy)

        # Automated/noreply filter (skip for owners, trusted/full_access contacts, and replies to our own outbound threads!)
        headers = extract_headers_dict(msg)
        if (
            not is_owner
            and outbound_rec is None
            and pre_trust not in ("full_access", "trusted")
            and policy.skip_automated_senders
            and is_automated_sender(sender_addr, headers)
        ):
            logger.info("[AgentMail] Skipping automated/noreply sender %s", hash_for_log(sender_addr))
            return

        # Local ignored_senders.json check (external senders only; never blocks owner)
        if not is_owner:
            ignored, ign_reason = is_ignored_sender(sender_addr, policy)
            if ignored:
                logger.info("[AgentMail] Dropping email from ignored sender %s (%s)", hash_for_log(sender_addr), ign_reason)
                return

        # Sender allowlist / blocklist / pause check
        allowed, deny_reason = policy.is_sender_allowed(sender_addr, is_owner=is_owner)
        if not allowed:
            logger.info("[AgentMail] Dropping email from %s (%s)", hash_for_log(sender_addr), deny_reason)
            return

        if (
            not is_owner
            and policy.external_guardrails.enabled
            and thread_id in policy.external_guardrails.paused_threads
        ):
            logger.info("[AgentMail] Thread %s is paused; ignoring inbound message", thread_id)
            return

        body = extract_message_body(msg)
        media_urls, media_types, has_doc, has_img, raw_attachments = await self._download_attachments(inbox_id, message_id, msg)

        chat_id = thread_id if policy.session_scope == "thread" else sender_addr
        # Clear any prior turn's suppression / action markers
        clear_turn_suppression(chat_id)
        clear_turn_actions(chat_id)

        # Update thread state (sender folder & thread-start push happen lazily on first actual reply)
        is_new_thread = chat_id not in self._threads
        state = self._threads.get(chat_id)
        if state is None:
            state = _ThreadState(
                chat_id=chat_id,
                thread_id=thread_id,
                inbox_id=inbox_id,
                sender_addr=sender_addr,
                sender_name=sender_name,
                subject=subject,
                is_owner=is_owner,
            )
            self._threads[chat_id] = state
        state.last_message_id = message_id
        state.sender_addr = sender_addr
        state.sender_name = sender_name
        if subject and subject != "(no subject)":
            state.subject = subject
        state.inbound_count += 1
        state.last_activity_at = time.time()
        state.stop_notified = False
        if not state.first_inbound_snippet:
            state.first_inbound_snippet = " ".join(body.split())[:180]
        state.transcript.append({
            "role": "inbound",
            "from": f"{sender_name} <{sender_addr}>",
            "text": body[:4000],
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
        if len(state.transcript) > 60:
            state.transcript = state.transcript[-60:]

        # Determine verified trust level for external senders before attachment ingestion & metadata
        trust_level = "owner" if is_owner else sender_trust_level(sender_addr, policy)
        auth_warning = ""
        if not is_owner and trust_level in ("full_access", "trusted") and policy.require_authenticated_trusted:
            t_auth_ok, t_auth_reason = check_sender_authentication(msg)
            if not t_auth_ok:
                logger.warning(
                    "[AgentMail] Downgrading unauthenticated email claiming %s sender (%s): %s",
                    trust_level,
                    hash_for_log(sender_addr),
                    t_auth_reason,
                )
                auth_warning = f"sender matches {trust_level} list but failed authentication ({t_auth_reason})"
                trust_level = "unknown"

        state.trust_level = trust_level
        initiated_contact = bool(
            not is_owner and (outbound_rec is not None or is_contacted_sender(sender_addr, policy))
        )
        is_cold_stranger = bool(not is_owner and trust_level == "unknown" and not initiated_contact)
        state.initiated_contact = initiated_contact
        state.is_cold_stranger = is_cold_stranger
        state.awaiting_inbound_turn_finish = not is_owner

        # Auto-archive & ingest attachments immediately for trusted/full_access senders, outbound/initiated
        # threads, or already-replied threads; stage lazily for cold-call unknown senders to avoid spam clutter.
        ingested_attachments: List[Dict[str, Any]] = []
        if raw_attachments and not is_owner and policy.senders.enabled:
            should_ingest_now = (
                trust_level in ("full_access", "trusted")
                or initiated_contact
                or state.outbound_count > 0
            )
            if should_ingest_now:
                slug, _ = await asyncio.to_thread(ensure_sender_folder, sender_addr, sender_name, policy)
                for fname, fbytes in raw_attachments:
                    try:
                        saved = await asyncio.to_thread(archive_attachment, slug, thread_id, fname, fbytes, policy)
                        state.archived_attachments.append(str(saved))
                        info = await asyncio.to_thread(ingest_attachment, saved)
                        ingested_attachments.append(info)
                    except Exception as exc:
                        logger.debug("[AgentMail] Attachment archive/ingest skipped (%s): %s", fname, exc)
                if ingested_attachments and trust_level in ("full_access", "trusted"):
                    fnames = ", ".join(x.get("filename", "file") for x in ingested_attachments[:4])
                    await self._notify_owner(
                        title=f"📎 Attachment ingested from {sender_name}",
                        subtitle=f"{subject[:100]} — {fnames[:120]}",
                        body=f"Archived & extracted {len(ingested_attachments)} attachment(s) from {sender_addr}: {fnames}",
                        thread_id=thread_id,
                    )
            else:
                state.pending_attachments.extend(raw_attachments)

        if is_cold_stranger and self._should_notify_visibility(state, policy):
            await self._notify_owner(
                title=f"📩 Cold email paused ({sender_name})",
                subtitle=subject[:120],
                body=f"New cold email from unknown sender {sender_addr}. Paused for your review in the thread.",
                thread_id=thread_id,
            )

        # Hybrid body overflow: keep normal emails inline (<=4000 chars); save giant bodies to disk with a pointer
        display_body = body or "(empty email)"
        if not is_owner and len(display_body) > 4000 and policy.senders.enabled:
            try:
                slug = resolve_sender_slug(sender_addr, policy)
                if not is_cold_stranger:
                    ensure_sender_folder(sender_addr, sender_name, policy)
                    saved_body = await asyncio.to_thread(archive_long_body, slug, thread_id, message_id, display_body, policy)
                    display_body = (
                        display_body[:4000].rstrip()
                        + f"\n\n... [Email truncated at 4000 chars; full {len(body)} chars saved at `{saved_body}` — use `read_file` if needed]"
                    )
                else:
                    display_body = (
                        display_body[:4000].rstrip()
                        + f"\n\n... [Cold email truncated at 4000 chars; use `agentmail_read_thread(thread_id='{thread_id}')` if needed]"
                    )
            except Exception:
                display_body = display_body[:4000].rstrip() + "\n\n... [truncated]"

        ingested_att_block = format_ingested_attachments_block(ingested_attachments)

        # Update outbound thread metadata if Hermes initiated this thread
        if outbound_rec is not None:
            update_outbound_thread_activity(thread_id, last_message_id=message_id, increment_replies=True, policy=policy)

        # Case 1: Outbound thread registered with on_reply="wake_origin" -> wake the originating session!
        if (
            outbound_rec is not None
            and outbound_rec.get("on_reply") == "wake_origin"
            and outbound_rec.get("origin_session_key")
            and can_wake_origin(trust_level, policy)
        ):
            wake_text = format_wake_origin_message(
                sender_name=sender_name,
                sender_addr=sender_addr,
                subject=state.subject,
                thread_id=thread_id,
                message_id=message_id,
                body=display_body,
                trust_level=trust_level,
                policy=policy,
                context_for_reply=str(outbound_rec.get("context_for_reply") or ""),
                auth_warning=auth_warning,
                archived_attachments=list(state.archived_attachments),
            )
            if ingested_att_block:
                wake_text = f"{wake_text}\n\n{ingested_att_block}"
            origin_key = str(outbound_rec["origin_session_key"])
            await self._ensure_origin_session_mounted(origin_key)
            injected = await asyncio.to_thread(inject_to_origin_session, origin_key, wake_text)
            if injected:
                logger.info(
                    "[AgentMail] Woke originating session %s with email reply (thread=%s, trust=%s)",
                    origin_key,
                    thread_id,
                    trust_level,
                )
                return
            logger.info(
                "[AgentMail] Originating session %s unavailable for wake; falling back to email session (thread=%s)",
                origin_key,
                thread_id,
            )

        record_session_meta(
            chat_id=chat_id,
            thread_id=thread_id,
            inbox_id=inbox_id,
            sender_addr=sender_addr,
            sender_name=sender_name,
            subject=state.subject,
            is_owner=is_owner,
            trust_level=trust_level,
            message_id=message_id,
        )

        source = self.build_source(
            chat_id=chat_id,
            chat_name=f"{sender_name} — {state.subject[:60]}",
            chat_type="dm",
            user_id=sender_addr,
            user_name=sender_name,
            thread_id=thread_id,
            message_id=message_id,
        )

        # Check persisted thread prompt state + active Hermes session_id so follow-up turns stay
        # compact across gateway restarts, while automatically re-injecting full opening context
        # whenever a session resets (/new, idle/daily reset) or rules/trust tier change.
        active_session_id = await self._peek_active_session_id(source)
        persisted_state = get_thread_prompt_state(chat_id, policy=policy)
        same_session_in_ram = bool(
            not is_new_thread
            and (not active_session_id or not state.last_session_id or state.last_session_id == active_session_id)
        )
        same_session_on_disk = bool(
            persisted_state
            and active_session_id
            and str(persisted_state.get("session_id") or "").strip() == active_session_id
        )
        is_opening_turn = not (same_session_in_ram or same_session_on_disk)
        prior_rules_fp = (
            state.last_rules_fingerprint
            if same_session_in_ram
            else (str(persisted_state.get("rules_fingerprint") or "") if same_session_on_disk else "")
        )
        prev_forked_to_count = (
            state.last_forked_to_count
            if same_session_in_ram
            else (int(persisted_state.get("forked_to_count") or 0) if same_session_on_disk else 0)
        )

        # Hybrid prior-thread handling: seed state.transcript silently for summaries on first load
        # after startup, and include the pointer block only on opening turns for a session.
        prior_thread_block = ""
        looks_like_reply = bool(
            outbound_rec is not None
            or msg.get("in_reply_to")
            or subject.lower().startswith("re:")
        )
        if is_new_thread and looks_like_reply and thread_id:
            try:
                th_payload = await asyncio.to_thread(self._client.get_thread, inbox_id, thread_id)
                _, prior_entries = format_prior_thread_messages(
                    th_payload,
                    exclude_message_id=message_id,
                    inbox_id=inbox_id,
                    assistant_name=policy.assistant_name,
                )
                if prior_entries:
                    state.transcript = [*prior_entries, *state.transcript][-60:]
                    if is_opening_turn:
                        prior_thread_block = (
                            f"[Prior Thread History: {len(prior_entries)} earlier message(s) in thread `{thread_id}`. "
                            f"Call `agentmail_read_thread(thread_id='{thread_id}')` if you need verbatim prior messages.]"
                        )
            except Exception as exc:
                logger.debug("[AgentMail] Thread backfill skipped for %s: %s", thread_id, exc)

        outbound_handoff = ""
        forked_to_ids = list(outbound_rec.get("forked_to_thread_ids") or []) if outbound_rec else []
        if outbound_rec is not None:
            if is_opening_turn:
                handoff_lines = [f"[Outbound Thread Context — {policy.assistant_name} Initiated This Thread]"]
                if outbound_rec.get("context_for_reply"):
                    handoff_lines.append(f"Goal / handoff context: {outbound_rec['context_for_reply']}")
                if outbound_rec.get("opening_body"):
                    opening_snip = " ".join(str(outbound_rec["opening_body"]).split())[:500]
                    handoff_lines.append(f"Your opening message snippet: {opening_snip}")
                if outbound_rec.get("origin_session_id") and outbound_rec.get("origin_platform") != "agentmail":
                    handoff_lines.append(
                        f"Originating planning session: `{outbound_rec['origin_session_id']}` "
                        f"(platform={outbound_rec.get('origin_platform') or 'unknown'}; "
                        "use `lcm_load_session` or `session_search` if you need deeper backstory)."
                    )
                if outbound_rec.get("forked_from_thread_id"):
                    parent_tid = outbound_rec["forked_from_thread_id"]
                    handoff_lines.append(
                        f"Forked from parent thread `{parent_tid}` (use `agentmail_read_thread(thread_id='{parent_tid}')` if needed)."
                    )
                if forked_to_ids:
                    kids = ", ".join(f"`{k}`" for k in forked_to_ids[-4:])
                    handoff_lines.append(
                        f"NOTE: Topics from this thread were previously forked to: {kids}. "
                        "If this reply belongs on a forked thread, answer there or steer the sender back cleanly."
                    )
                outbound_handoff = "\n".join(handoff_lines)
            elif len(forked_to_ids) > prev_forked_to_count:
                kids = ", ".join(f"`{k}`" for k in forked_to_ids[-4:])
                outbound_handoff = (
                    f"[Fork Note: Topics from this thread were forked to {kids}. "
                    "If this reply belongs on a forked thread, answer there or steer the sender back cleanly.]"
                )

        cross_outbounds = consume_cross_session_outbounds(thread_id, policy=policy)
        if not cross_outbounds and chat_id != thread_id:
            cross_outbounds = consume_cross_session_outbounds(chat_id, policy=policy)
        if cross_outbounds:
            cross_lines = [f"[Outbound Reply Sent From Another Session — {policy.assistant_name}]"]
            for item in cross_outbounds:
                orig_plat = item.get("origin_platform") or "another session"
                orig_sid = item.get("origin_session_id") or ""
                src_label = f"{orig_plat} `{orig_sid}`" if orig_sid else orig_plat
                ts_label = str(item.get("sent_at") or "")[:19]
                cross_lines.append(f"- Sent via {src_label} ({ts_label}):\n  " + str(item.get("body") or "").replace("\n", "\n  "))
            cross_block = "\n".join(cross_lines)
            outbound_handoff = f"{outbound_handoff}\n\n{cross_block}" if outbound_handoff else cross_block

        # Format inbound prompt (trust-aware framing + handoff + hybrid pointers)
        rules_fp = ""
        send_full_rules = False
        if is_owner:
            parts = []
            if outbound_handoff:
                parts.append(outbound_handoff)
            if prior_thread_block:
                parts.append(prior_thread_block)
            if subject and not subject.lower().startswith("re:"):
                parts.append(f"[Subject: {subject}]\n\n{body}" if body else f"[Subject: {subject}]")
            else:
                parts.append(body or "(empty email)")
            prompt_text = "\n\n".join(p for p in parts if p)
        else:
            sender_ctx = ""
            if is_opening_turn and policy.senders.enabled:
                try:
                    sender_ctx = await asyncio.to_thread(
                        build_sender_context_block,
                        sender_addr,
                        current_thread_id=thread_id,
                        policy=policy,
                    )
                except Exception as exc:
                    logger.debug("[AgentMail] Sender context build skipped: %s", exc)
            rules_fp = external_rules_fingerprint(
                sender_addr=sender_addr,
                policy=policy,
                trust_level=trust_level,
                auth_warning=auth_warning,
                is_cold_stranger=is_cold_stranger,
                initiated_contact=initiated_contact,
            )
            send_full_rules = bool(
                is_opening_turn
                or is_cold_stranger
                or bool(auth_warning)
                or prior_rules_fp != rules_fp
            )
            prompt_text = format_external_inbound_prompt(
                sender_name=sender_name,
                sender_addr=sender_addr,
                subject=subject,
                thread_id=thread_id,
                message_id=message_id,
                body=display_body,
                policy=policy,
                sender_context=sender_ctx,
                trust_level=trust_level,
                auth_warning=auth_warning,
                outbound_handoff=outbound_handoff,
                prior_thread_block=prior_thread_block,
                is_cold_stranger=is_cold_stranger,
                initiated_contact=initiated_contact,
                compact=not send_full_rules,
            )
            state.last_rules_fingerprint = rules_fp
            state.last_forked_to_count = len(forked_to_ids)
            if active_session_id:
                state.last_session_id = active_session_id
            if ingested_att_block:
                prompt_text = f"{prompt_text}\n\n{ingested_att_block}"

        msg_type = (
            MessageType.DOCUMENT
            if has_doc
            else MessageType.PHOTO
            if has_img
            else MessageType.TEXT
        )

        event = MessageEvent(
            text=prompt_text,
            message_id=message_id,
            message_type=msg_type,
            source=source,
            media_urls=media_urls,
            media_types=media_types,
            reply_to_message_id=str(msg.get("in_reply_to") or "") or None,
        )

        logger.info(
            "[AgentMail] Dispatching inbound email (%s, thread=%s, %d chars, %d attachments, compact=%s)",
            "owner" if is_owner else "external",
            thread_id,
            len(body),
            len(media_urls),
            "n/a" if is_owner else str(not send_full_rules),
        )
        await self.handle_message(event)

        if not is_owner and rules_fp:
            post_session_id = await self._peek_active_session_id(source) or active_session_id
            if post_session_id:
                state.last_session_id = post_session_id
            save_thread_prompt_state(
                chat_id,
                rules_fingerprint=rules_fp,
                session_id=post_session_id,
                forked_to_count=len(forked_to_ids),
                policy=policy,
            )

    async def _download_attachments(
        self,
        inbox_id: str,
        message_id: str,
        msg: Dict[str, Any],
    ) -> tuple[List[str], List[str], bool, bool, List[tuple[str, bytes]]]:
        raw_atts = msg.get("attachments") or []
        if not isinstance(raw_atts, list) or not raw_atts or not message_id:
            return [], [], False, False, []

        urls: List[str] = []
        types: List[str] = []
        raw_saved: List[tuple[str, bytes]] = []
        has_doc = False
        has_img = False

        for att in raw_atts:
            if not isinstance(att, dict):
                continue
            att_id = str(att.get("attachment_id") or att.get("id") or "").strip()
            if not att_id:
                continue
            try:
                data, filename, content_type = await asyncio.to_thread(
                    self._client.download_attachment_bytes,
                    inbox_id,
                    message_id,
                    att_id,
                )
                ext = Path(filename).suffix.lower()
                if content_type.startswith("image/") or ext in _IMAGE_EXTS:
                    cached = cache_image_from_bytes(data, ext or ".png")
                    has_img = True
                else:
                    cached = cache_document_from_bytes(data, filename)
                    has_doc = True
                urls.append(cached)
                types.append(content_type)
                raw_saved.append((filename, data))
            except Exception as exc:
                logger.warning("[AgentMail] Skipping attachment %s: %s", att_id, exc)

        return urls, types, has_doc, has_img, raw_saved

    # ── Per-Source Toolset Override ──────────────────────────────────────────

    def toolsets_for_source(self, source) -> Optional[List[str]]:
        """Owner and verified full_access senders get full default toolsets; trusted/unknown honor their guardrail tier."""
        policy = self._refresh_policy()
        state = self._threads.get(str(source.chat_id or ""))
        if state is not None and (state.is_owner or state.trust_level == "full_access"):
            return None
        if state is None and policy.is_owner_email(str(source.user_id or "")) and not policy.require_authenticated_owner:
            return None
        trust = state.trust_level if state is not None else "unknown"
        return resolve_external_toolsets(policy, trust_level=trust)

    # ── Outbound Sending & Optional Guardrails ───────────────────────────────

    def _check_reply_caps(self, state: _ThreadState, policy: AgentMailPolicy) -> Optional[str]:
        if state.is_owner or state.trust_level == "full_access":
            return None
        g = guardrails_for_trust(policy, state.trust_level)
        if not g.enabled:
            return None
        if g.max_replies_per_thread > 0 and state.outbound_count >= g.max_replies_per_thread:
            return (
                f"Reached max_replies_per_thread ({g.max_replies_per_thread}) "
                f"for thread {state.thread_id}"
            )
        if g.max_replies_per_sender_per_hour > 0:
            now = time.time()
            cutoff = now - 3600.0
            recent = [ts for ts in self._sender_reply_timestamps.get(state.sender_addr, []) if ts >= cutoff]
            self._sender_reply_timestamps[state.sender_addr] = recent
            if len(recent) >= g.max_replies_per_sender_per_hour:
                return (
                    f"Reached max_replies_per_sender_per_hour ({g.max_replies_per_sender_per_hour}) "
                    f"for sender {state.sender_addr}"
                )
        return None

    async def _send_core(
        self,
        chat_id: str,
        content: str,
        *,
        reply_to: Optional[str] = None,
        attachments: Optional[List[Dict[str, Any]]] = None,
    ) -> SendResult:
        policy = self._refresh_policy()
        state = self._threads.get(chat_id)

        # Hard suppression when the agent called agentmail_ignore_email during this turn
        suppressed = consume_turn_suppression(chat_id)
        actions = consume_turn_actions(chat_id)

        # Tool-call-only egress for ALL external email threads: assistant text stays private to the owner
        # in the Hermes app (never emailed out). Outbound emails only leave via agentmail_reply_thread /
        # agentmail_start_thread. Verified owner threads keep normal auto-reply!
        if state is not None and not state.is_owner:
            if suppressed is not None and state.outbound_count == 0:
                state.pending_attachments.clear()
            if state.awaiting_inbound_turn_finish:
                state.awaiting_inbound_turn_finish = False
                # Ghosting safety net: alert the owner if the assistant processed a trusted/initiated email
                # without calling reply, start_thread, ignore, or escalate so silent ghosting is never invisible.
                if (
                    not state.is_cold_stranger
                    and (state.trust_level in ("full_access", "trusted") or state.initiated_contact)
                    and not actions
                    and suppressed is None
                    and self._should_notify_visibility(state, policy)
                ):
                    await self._notify_owner(
                        title=f"💬 Email read without reply ({state.sender_name})",
                        subtitle=state.subject[:120],
                        body=f"{policy.assistant_name} processed {state.sender_addr}'s email and left a note in the thread without calling agentmail_reply_thread.",
                        thread_id=state.thread_id,
                    )
            else:
                # Owner chatted privately in the thread -> reset consecutive bot-to-bot counter
                state.consecutive_auto_replies = 0
            logger.debug(
                "[AgentMail] Kept assistant text private on external thread %s (actions=%s)",
                state.thread_id,
                actions or "none",
            )
            return SendResult(success=True, message_id=None)

        if suppressed is not None:
            logger.info(
                "[AgentMail] Dropped outbound reply (suppressed by agentmail_ignore_email: %s, chat=%s)",
                suppressed.get("reason"),
                chat_id,
            )
            return SendResult(success=True, message_id=None)

        if state is not None:
            # Optional external reply caps (0 = unlimited by default)
            cap_err = self._check_reply_caps(state, policy)
            if cap_err:
                logger.warning("[AgentMail] Holding reply: %s", cap_err)
                await self._notify_owner(
                    title="🛑 AgentMail reply cap reached",
                    subtitle=f"{state.sender_name} — {state.subject[:100]}",
                    body=f"Paused auto-reply to {state.sender_addr}. {cap_err}",
                    thread_id=state.thread_id,
                    markdown_text=(
                        f"🛑 **AgentMail reply cap reached** — paused auto-reply\n"
                        f"With: {state.sender_name} <{state.sender_addr}>\n"
                        f"Subject: *{state.subject[:120]}*\nReason: {cap_err}"
                    ),
                )
                return SendResult(success=False, error=cap_err)

            # Optional outbound guardian LLM check (off by default; bypassed for owner & full_access)
            tier_g = guardrails_for_trust(policy, state.trust_level)
            if (
                not state.is_owner
                and state.trust_level != "full_access"
                and tier_g.enabled
                and tier_g.outbound_guardian
            ):
                approved, reason = await asyncio.to_thread(
                    review_outbound_reply,
                    draft=content,
                    sender_addr=state.sender_addr,
                    subject=state.subject,
                    policy=policy,
                )
                if not approved:
                    logger.warning("[AgentMail] Outbound guardian held reply on thread %s: %s", state.thread_id, reason)
                    try:
                        await asyncio.to_thread(
                            create_kanban_review_card,
                            title=f"Held email reply to {state.sender_name}: {state.subject[:80]}",
                            summary=f"Outbound guardian flagged this draft reply: {reason}",
                            sender=f"{state.sender_name} <{state.sender_addr}>",
                            subject=state.subject,
                            thread_id=state.thread_id,
                            inbox_id=state.inbox_id,
                            suggested_reply=content,
                            priority=1,
                            board=policy.kanban_escalation.board,
                            notify_owner=True,
                            owner_name=policy.owner_name,
                        )
                    except Exception:
                        logger.debug("[AgentMail] Failed to file held draft on Kanban", exc_info=True)
                    return SendResult(success=False, error=f"Held by outbound guardian: {reason}")

            target_msg_id = (reply_to or state.last_message_id or "").strip()
            inbox_id = state.inbox_id or self._inbox_id
            try:
                if target_msg_id:
                    try:
                        resp = await asyncio.to_thread(
                            self._client.reply_message,
                            inbox_id,
                            target_msg_id,
                            text=content,
                            reply_all=policy.reply_all,
                            attachments=attachments,
                        )
                    except AgentMailAPIError as exc:
                        if exc.status_code == 404 and state.last_message_id and target_msg_id != state.last_message_id:
                            resp = await asyncio.to_thread(
                                self._client.reply_message,
                                inbox_id,
                                state.last_message_id,
                                text=content,
                                reply_all=policy.reply_all,
                                attachments=attachments,
                            )
                        elif exc.status_code == 404:
                            resp = await asyncio.to_thread(
                                self._client.send_message,
                                inbox_id,
                                to=[state.sender_addr],
                                subject=f"Re: {state.subject}" if not state.subject.lower().startswith("re:") else state.subject,
                                text=content,
                                attachments=attachments,
                            )
                        else:
                            raise
                else:
                    resp = await asyncio.to_thread(
                        self._client.send_message,
                        inbox_id,
                        to=[state.sender_addr],
                        subject=f"Re: {state.subject}" if not state.subject.lower().startswith("re:") else state.subject,
                        text=content,
                        attachments=attachments,
                    )
            except Exception as exc:
                logger.error("[AgentMail] Reply send failed on thread %s: %s", state.thread_id, exc)
                return SendResult(success=False, error=str(exc))

            sent_id = str(resp.get("message_id") or resp.get("id") or "")
            state.outbound_count += 1
            state.last_activity_at = time.time()
            state.last_reply_preview = " ".join((content or "").split())[:180]
            state.transcript.append({
                "role": "outbound",
                "from": self._inbox_id,
                "text": (content or "")[:4000],
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            })
            if len(state.transcript) > 60:
                state.transcript = state.transcript[-60:]
            self._sender_reply_timestamps.setdefault(state.sender_addr, []).append(time.time())

            # Lazily create per-sender folder & flush staged attachments on first actual reply
            if not state.is_owner and policy.senders.enabled:
                try:
                    slug, _ = await asyncio.to_thread(
                        ensure_sender_folder,
                        state.sender_addr,
                        state.sender_name,
                        policy,
                    )
                    if state.pending_attachments:
                        staged = list(state.pending_attachments)
                        state.pending_attachments.clear()
                        for fname, fbytes in staged:
                            try:
                                saved = await asyncio.to_thread(
                                    archive_attachment,
                                    slug,
                                    state.thread_id,
                                    fname,
                                    fbytes,
                                    policy,
                                )
                                state.archived_attachments.append(str(saved))
                            except Exception as exc:
                                logger.debug("[AgentMail] Deferred attachment archive skipped (%s): %s", fname, exc)
                except Exception as exc:
                    logger.debug("[AgentMail] Sender folder creation skipped: %s", exc)

            if policy.mark_handled_label and target_msg_id:
                try:
                    await asyncio.to_thread(
                        self._client.update_message_labels,
                        inbox_id,
                        target_msg_id,
                        add_labels=[policy.mark_handled_label],
                        remove_labels=["unread"],
                    )
                except Exception:
                    logger.debug("[AgentMail] Label update skipped for %s", target_msg_id, exc_info=True)

            # Fire thread-started notification on first actual reply (so ignored spam never buzzes Android!)
            if self._should_notify_visibility(state, policy):
                if not state.start_notified and policy.visibility.notify_on_thread_start:
                    state.start_notified = True
                    await self._notify_thread_start(state, state.first_inbound_snippet)
            # Always arm quiet-window timer for external threads (handles both summary upsert & wrap-up push)
            if not state.is_owner or policy.visibility.notify_owner_threads:
                self._reset_thread_idle_timer(state, policy)

            logger.info("[AgentMail] Sent reply (%s, thread=%s)", sent_id or "ok", state.thread_id)
            return SendResult(success=True, message_id=sent_id or None)

        # Proactive outbound send when chat_id is an email address (e.g. cron/home-channel to owner).
        # If chat_id is a thread UUID with no in-memory state (e.g. the owner chatting in an older email
        # session from Desktop/Android after a gateway restart), keep the assistant reply private in
        # the app cleanly without erroring or emailing out.
        to_addr = normalize_email(chat_id)
        if not to_addr:
            logger.debug("[AgentMail] Kept post-restart assistant reply private on thread %s", chat_id)
            return SendResult(success=True, message_id=None)
        try:
            resp = await asyncio.to_thread(
                self._client.send_message,
                self._inbox_id,
                to=[to_addr],
                subject=f"Message from {policy.assistant_name}",
                text=content,
                attachments=attachments,
            )
            sent_id = str(resp.get("message_id") or resp.get("id") or "")
            return SendResult(success=True, message_id=sent_id or None)
        except Exception as exc:
            logger.error("[AgentMail] Proactive send failed to %s: %s", hash_for_log(to_addr), exc)
            return SendResult(success=False, error=str(exc))

    async def send(
        self,
        chat_id: str,
        content: str,
        reply_to: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> SendResult:
        # Never leak internal interim/timeout/status banners to external email senders.
        state = self._threads.get(chat_id)
        if (
            state is not None
            and not state.is_owner
            and isinstance(metadata, dict)
            and metadata.get("_interim_send")
        ):
            logger.debug("[AgentMail] Suppressed interim notice on external thread %s", state.thread_id)
            return SendResult(success=True, message_id=None)
        return await self._send_core(chat_id, content, reply_to=reply_to)

    async def send_exec_approval(
        self,
        chat_id: str,
        command: str,
        session_key: str,
        description: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
        allow_permanent: bool = True,
        allow_session: bool = True,
        smart_denied: bool = False,
        request_id: Optional[str] = None,
    ) -> SendResult:
        """Route exec/tool approvals to the owner only — NEVER email approval prompts to external senders."""
        state = self._threads.get(chat_id)
        is_owner = bool(state and state.is_owner)

        # Unlock the approval request so the owner can approve/deny from the Hermes app / desktop.
        if session_key and request_id:
            try:
                from approval.gate import restrict_gateway_approval_card_to_deny
                restrict_gateway_approval_card_to_deny(session_key, request_id, restricted=False)
            except Exception:
                logger.debug("[AgentMail] Could not clear deny-only flag on approval %s", request_id, exc_info=True)

        if is_owner:
            # Verified owner emailing Hermes: send the approval prompt to the owner's thread so they
            # can reply /approve by email OR approve from the Hermes mobile/desktop app.
            return await super().send_exec_approval(
                chat_id=chat_id,
                command=command,
                session_key=session_key,
                description=description,
                metadata=metadata,
                allow_permanent=allow_permanent,
                allow_session=allow_session,
                smart_denied=smart_denied,
                request_id=request_id,
            )

        # External sender: NEVER send approval details or /approve instructions to the sender!
        who = (
            f"{state.sender_name} <{state.sender_addr}>"
            if state and state.sender_name and state.sender_name != state.sender_addr
            else (state.sender_addr if state else chat_id)
        )
        subj = state.subject if state else "(email thread)"
        logger.info(
            "[AgentMail] Suppressed exec approval email to external sender (thread=%s, request_id=%s); owner notified on app/visibility",
            state.thread_id if state else chat_id,
            request_id,
        )

        # Hermes mobile connector automatically pushes native "Approval needed" via on_human_input_request.
        # If Discord visibility is also enabled (or push adapter isn't active), notify via _notify_owner too.
        policy = self._refresh_policy()
        runner = getattr(self, "gateway_runner", None)
        adapters = getattr(runner, "adapters", {}) or {}
        push_active = False
        try:
            push_active = adapters.get(Platform("push")) is not None
        except Exception:
            push_active = False

        if "discord" in policy.visibility.targets or not push_active:
            cmd_preview = str(command or "").strip()[:300]
            reason_line = str(description or "Tool approval required").strip()[:200]
            await self._notify_owner(
                title="🔐 Approval needed (external email)",
                subtitle=f"{who} — {subj[:100]}",
                body=f"{reason_line}\nCommand: {cmd_preview}",
                thread_id=state.thread_id if state else chat_id,
                markdown_text=(
                    f"🔐 **Approval needed during external email thread**\n"
                    f"**From:** {who}\n**Subject:** {subj[:120]}\n"
                    f"**Reason:** {reason_line}\n```\n{cmd_preview}\n```\n"
                    f"Open the Hermes app/desktop to approve or deny."
                ),
            )
        return SendResult(success=True, message_id=f"agentmail-owner-approval-{request_id or 'pending'}")

    async def _send_exec_approval_prompt(self, prompt) -> SendResult:
        """Used only for verified owner threads (external threads are handled in send_exec_approval)."""
        state = self._threads.get(prompt.chat_id)
        if state is None or not state.is_owner:
            return SendResult(success=True, message_id=f"agentmail-owner-approval-{prompt.request_id or 'pending'}")
        body = f"{prompt.text}\n\nReply with /approve, /approve session, /approve always, or /deny (or approve in the Hermes app)."
        return await self._send_core(prompt.chat_id, body)

    async def send_slash_confirm(
        self,
        chat_id: str,
        title: str,
        message: str,
        session_key: str,
        confirm_id: str,
        metadata: Optional[dict[str, Any]] = None,
    ) -> SendResult:
        """Never email slash-command confirmation prompts to external senders."""
        state = self._threads.get(chat_id)
        if state is None or not state.is_owner:
            logger.info("[AgentMail] Suppressed slash confirmation email on external thread %s", chat_id)
            return SendResult(success=True, message_id=f"agentmail-owner-confirm-{confirm_id}")
        return await self._send_core(chat_id, f"{title}\n\n{message}\n\nReply /approve, /always, or /cancel.")

    async def send_image(
        self,
        chat_id: str,
        image_url: str,
        caption: Optional[str] = None,
        reply_to: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> SendResult:
        text = f"{caption or ''}\n\nImage: {image_url}".strip()
        return await self._send_core(chat_id, text, reply_to=reply_to)

    async def send_image_file(
        self,
        chat_id: str,
        image_path: str,
        caption: Optional[str] = None,
        reply_to: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
        **kwargs: Any,
    ) -> SendResult:
        try:
            att = await asyncio.to_thread(self._client.encode_file_attachment, image_path)
        except Exception as exc:
            return SendResult(success=False, error=f"Failed to read image attachment: {exc}")
        return await self._send_core(chat_id, caption or "(attached image)", reply_to=reply_to, attachments=[att])

    async def send_document(
        self,
        chat_id: str,
        file_path: str,
        caption: Optional[str] = None,
        file_name: Optional[str] = None,
        reply_to: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
        **kwargs: Any,
    ) -> SendResult:
        try:
            att = await asyncio.to_thread(self._client.encode_file_attachment, file_path, file_name)
        except Exception as exc:
            return SendResult(success=False, error=f"Failed to read document attachment: {exc}")
        return await self._send_core(chat_id, caption or "(attached file)", reply_to=reply_to, attachments=[att])

    async def get_chat_info(self, chat_id: str) -> dict[str, Any]:
        state = self._threads.get(chat_id)
        if state is not None:
            return {
                "name": f"{state.sender_name} — {state.subject}",
                "type": "dm",
                "chat_id": chat_id,
                "thread_id": state.thread_id,
                "sender": state.sender_addr,
            }
        return {"name": chat_id, "type": "dm", "chat_id": chat_id}

    # ── Owner Visibility Helpers (Hermes Mobile Push / Discord) ──────────────

    @staticmethod
    def _should_notify_visibility(state: _ThreadState, policy: AgentMailPolicy) -> bool:
        if not policy.visibility.targets:
            return False
        if "push" not in policy.visibility.targets and not policy.visibility.discord_channel_id:
            return False
        if state.is_owner and not policy.visibility.notify_owner_threads:
            return False
        return True

    def _reset_thread_idle_timer(self, state: _ThreadState, policy: AgentMailPolicy) -> None:
        if not policy.visibility.notify_on_thread_stop and not policy.senders.enabled:
            return
        if state.idle_timer is not None and not state.idle_timer.done():
            state.idle_timer.cancel()

        delay = max(15, int(policy.visibility.thread_stop_idle_seconds))

        async def _wait_and_finalize() -> None:
            try:
                await asyncio.sleep(delay)
                await self._finalize_quiet_thread(state)
            except asyncio.CancelledError:
                pass

        state.idle_timer = asyncio.create_task(_wait_and_finalize(), name=f"agentmail-idle-{state.thread_id[:16]}")

    async def _finalize_quiet_thread(self, state: _ThreadState) -> None:
        """Upsert the thread's summary in place and send the wrap-up notification if new replies occurred."""
        policy = self._refresh_policy()
        total_msgs = state.inbound_count + state.outbound_count
        if state.outbound_count == 0 or total_msgs <= state.summarized_msg_count:
            return

        headline = ""
        if not state.is_owner and policy.senders.enabled:
            try:
                headline, _ = await asyncio.to_thread(
                    upsert_thread_summary,
                    email=state.sender_addr,
                    display_name=state.sender_name,
                    thread_id=state.thread_id,
                    subject=state.subject,
                    transcript=list(state.transcript),
                    inbound_count=state.inbound_count,
                    outbound_count=state.outbound_count,
                    archived_attachments=list(state.archived_attachments),
                    policy=policy,
                )
            except Exception as exc:
                logger.warning("[AgentMail] Thread summary upsert failed on %s: %s", state.thread_id, exc)

        state.summarized_msg_count = total_msgs
        if self._should_notify_visibility(state, policy) and policy.visibility.notify_on_thread_stop and not state.stop_notified:
            await self._notify_thread_stop(state, headline=headline)

    async def _notify_thread_start(self, state: _ThreadState, snippet: str) -> None:
        who = (
            f"{state.sender_name} <{state.sender_addr}>"
            if state.sender_name and state.sender_name != state.sender_addr
            else state.sender_addr
        )
        short_who = state.sender_name or state.sender_addr
        md_lines = [
            f"📧 **Email thread started** with **{who}**",
            f"**Subject:** {state.subject[:140]}",
            f"**Thread:** `{state.thread_id}`",
        ]
        if snippet:
            md_lines.append(f"> {snippet}")
        await self._notify_owner(
            title="📧 Email thread started",
            subtitle=f"{short_who} — {state.subject[:100]}",
            body=snippet or f"New email from {who}",
            thread_id=state.thread_id,
            markdown_text="\n".join(md_lines),
        )

    async def _notify_thread_stop(self, state: _ThreadState, *, headline: str = "") -> None:
        state.stop_notified = True
        who = (
            f"{state.sender_name} <{state.sender_addr}>"
            if state.sender_name and state.sender_name != state.sender_addr
            else state.sender_addr
        )
        short_who = state.sender_name or state.sender_addr
        duration_s = max(0, int(state.last_activity_at - state.started_at))
        mins, secs = divmod(duration_s, 60)
        dur_str = f"{mins}m {secs}s" if mins else f"{secs}s"
        counts = f"{state.inbound_count} received, {state.outbound_count} sent ({dur_str})"
        if headline:
            push_body = f"{headline} ({counts})"
        elif state.last_reply_preview:
            push_body = f"{counts}. Last reply: {state.last_reply_preview}"
        else:
            push_body = counts
        md_lines = [
            f"✅ **Email thread quiet / wrapped up** with **{who}**",
            f"**Subject:** {state.subject[:140]}",
            f"**Activity:** {counts} · `{state.thread_id}`",
        ]
        if headline:
            md_lines.append(f"**Summary:** {headline}")
        elif state.last_reply_preview:
            md_lines.append(f"**Last reply:** {state.last_reply_preview}")
        await self._notify_owner(
            title="✅ Email thread wrapped up",
            subtitle=f"{short_who} — {state.subject[:100]}",
            body=push_body,
            thread_id=state.thread_id,
            markdown_text="\n".join(md_lines),
        )

    def _schedule_owner_notify(
        self,
        *,
        title: str,
        body: str,
        subtitle: str = "",
        thread_id: str = "",
        markdown_text: Optional[str] = None,
    ) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        coro = self._notify_owner(
            title=title,
            body=body,
            subtitle=subtitle,
            thread_id=thread_id,
            markdown_text=markdown_text,
        )
        try:
            running = asyncio.get_running_loop()
            if running is loop:
                loop.create_task(coro)
                return
        except RuntimeError:
            pass
        asyncio.run_coroutine_threadsafe(coro, loop)

    async def _notify_owner(
        self,
        *,
        title: str,
        body: str,
        subtitle: str = "",
        thread_id: str = "",
        markdown_text: Optional[str] = None,
    ) -> None:
        policy = self._refresh_policy()
        targets = policy.visibility.targets
        if not targets:
            return
        runner = getattr(self, "gateway_runner", None)
        if runner is None:
            logger.debug("[AgentMail] Cannot send visibility ping (no gateway_runner)")
            return
        adapters = getattr(runner, "adapters", {}) or {}

        if "push" in targets:
            push_adapter = None
            try:
                push_adapter = adapters.get(Platform("push"))
            except Exception:
                push_adapter = None
            if push_adapter is None:
                logger.debug("[AgentMail] Push adapter not active; skipping mobile notification")
            else:
                group_id = f"agentmail:{thread_id}" if thread_id else "agentmail"
                meta = {
                    "title": title,
                    "subtitle": subtitle,
                    "thread_id": group_id,
                    "kind": "delivery",
                }
                try:
                    res = await push_adapter.send(group_id, body, metadata=meta)
                    if not getattr(res, "success", True):
                        logger.warning("[AgentMail] Push visibility send failed: %s", getattr(res, "error", ""))
                except Exception as exc:
                    logger.warning("[AgentMail] Push visibility notify error: %s", exc)

        if "discord" in targets and policy.visibility.discord_channel_id:
            discord_adapter = adapters.get(Platform.DISCORD)
            if discord_adapter is None:
                logger.debug("[AgentMail] Discord adapter not active; skipping visibility ping")
            else:
                text = markdown_text or f"**{title}**\n{subtitle}\n{body}".strip()
                try:
                    res = await discord_adapter.send(policy.visibility.discord_channel_id, text)
                    if not getattr(res, "success", True):
                        logger.warning("[AgentMail] Discord visibility send failed: %s", getattr(res, "error", ""))
                except Exception as exc:
                    logger.warning("[AgentMail] Discord visibility notify error: %s", exc)


# ── Standalone Sender (out-of-process cron / send_message) ───────────────────

async def _standalone_send(
    pconfig,
    chat_id: str,
    message: str,
    *,
    thread_id: Optional[str] = None,
    media_files: Optional[list[str]] = None,
    force_document: bool = False,
) -> dict[str, Any]:
    api_key = _resolve_api_key(pconfig)
    if not api_key:
        return send_error("AGENTMAIL_API_KEY is not configured")
    policy = load_policy(getattr(pconfig, "extra", None))
    client = AgentMailClient(
        api_key,
        api_base_url=policy.api_base_url or None,
        ws_url=policy.ws_url or None,
    )
    inbox_id = policy.inbox_id
    if not inbox_id:
        try:
            inboxes = await asyncio.to_thread(client.list_inboxes)
            if inboxes and isinstance(inboxes[0], dict):
                inbox_id = str(inboxes[0].get("inbox_id") or inboxes[0].get("email") or "").strip()
        except Exception as exc:
            return send_error(f"Could not resolve AgentMail inbox: {exc}")
    if not inbox_id:
        return send_error("No AgentMail inbox_id configured or discovered")

    to_addr = normalize_email(chat_id)
    if not to_addr:
        return send_error(f"Invalid email target for standalone AgentMail send: {chat_id}")

    attachments: List[Dict[str, Any]] = []
    for path in media_files or ():
        try:
            attachments.append(await asyncio.to_thread(client.encode_file_attachment, path))
        except Exception as exc:
            logger.warning("[AgentMail] Standalone send skipping attachment %s: %s", path, exc)

    try:
        resp = await asyncio.to_thread(
            client.send_message,
            inbox_id,
            to=[to_addr],
            subject=f"Message from {policy.assistant_name}",
            text=message,
            attachments=attachments or None,
        )
        return {
            "success": True,
            "platform": "agentmail",
            "chat_id": to_addr,
            "message_id": str(resp.get("message_id") or resp.get("id") or ""),
        }
    except Exception as exc:
        return send_error(f"AgentMail standalone send failed: {exc}")


def register(ctx) -> None:
    """Register the AgentMail gateway platform adapter."""
    ctx.register_platform(
        name="agentmail",
        label="AgentMail",
        adapter_factory=AgentMailAdapter,
        check_fn=check_requirements,
        validate_config=validate_config,
        is_connected=is_connected,
        required_env=["AGENTMAIL_API_KEY"],
        install_hint="Uses websockets + Python stdlib (already bundled with Hermes)",
        dashboard_description="Two-way real-time email chat via AgentMail (agentmail.to) WebSockets + REST.",
        docs_url="https://docs.agentmail.to",
        dashboard_env_vars=("AGENTMAIL_API_KEY", "AGENTMAIL_INBOX_ID", "AGENTMAIL_OWNER_EMAILS"),
        dashboard_required_env=("AGENTMAIL_API_KEY",),
        env_enablement_fn=_env_enablement,
        cron_deliver_env_var="AGENTMAIL_HOME_ADDRESS",
        standalone_sender_fn=_standalone_send,
        standalone_send=StandaloneSendPolicy(text_direct=True),
        target_ref_syntax_fn=regex_stripped_parser(_SEND_TARGET_RE),
        allowed_users_env="AGENTMAIL_ALLOWED_USERS",
        allow_all_env="AGENTMAIL_ALLOW_ALL_USERS",
        max_message_length=MAX_MESSAGE_LENGTH,
        pii_safe=True,
        emoji="✉️",
        allow_update_command=True,
        platform_hint=_PLATFORM_HINT,
        display_tier="minimal",
    )
