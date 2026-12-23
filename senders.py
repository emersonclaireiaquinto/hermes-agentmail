"""Per-sender memory bank, project workspaces, aliasing, thread summaries, and ignore list.

Layout (defaults under ``~/.hermes/plugin-data/agentmail/``):
  aliases.json                    # {"addr@example.com": "canonical-slug"}
  ignored_senders.json            # {"spam@example.com": {"reason": ..., "note": ..., "added_at": ...}}
  senders/
    <slug>/
      PROFILE.md                  # YAML frontmatter (emails, linked_paths, display_name) + notes
      THREADS.jsonl               # One upserted JSON index row per thread_id
      threads/<thread_id>.md      # Rich 1-3 paragraph wrap-up + related file/project pointers
      attachments/<thread_id>/    # Created lazily when attachments arrive on a replied thread
      workspace/                  # Created lazily when Hermes or the owner uses it for project files
"""

from __future__ import annotations

import contextlib
import datetime
import json
import logging
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from hermes_constants import get_hermes_home

from .client import normalize_email

logger = logging.getLogger(__name__)

_IO_LOCK = threading.RLock()
_SLUG_SAFE_RE = re.compile(r"[^a-z0-9._-]+")
_FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n?(.*)$", re.DOTALL)


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _atomic_write_json(path: Path, data: Any) -> None:
    _atomic_write_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def _plugin_data_root(policy=None) -> Path:
    custom_senders = ""
    if policy is not None:
        senders_cfg = getattr(policy, "senders", None)
        custom_senders = str(getattr(senders_cfg, "root_dir", "") or "").strip()
    if custom_senders:
        p = Path(os.path.expanduser(custom_senders)).resolve(strict=False)
        return p.parent
    return Path(get_hermes_home()) / "plugin-data" / "agentmail"


def senders_root_dir(policy=None) -> Path:
    if policy is not None:
        senders_cfg = getattr(policy, "senders", None)
        custom = str(getattr(senders_cfg, "root_dir", "") or "").strip()
        if custom:
            return Path(os.path.expanduser(custom)).resolve(strict=False)
    return _plugin_data_root(policy) / "senders"


def _aliases_file(policy=None) -> Path:
    return _plugin_data_root(policy) / "aliases.json"


def _ignored_file(policy=None) -> Path:
    return _plugin_data_root(policy) / "ignored_senders.json"


def sanitize_slug(raw: str) -> str:
    cleaned = raw.strip().lower().replace("@", "_at_")
    cleaned = _SLUG_SAFE_RE.sub("_", cleaned).strip("._-")
    return cleaned[:100] or "unknown"


def safe_filename(raw: str, fallback: str = "file") -> str:
    name = Path(str(raw or "")).name
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return name[:120] or fallback


# ── Aliases ──────────────────────────────────────────────────────────────────

def load_aliases(policy=None) -> Dict[str, str]:
    aliases: Dict[str, str] = {}
    # Load persisted aliases.json first
    path = _aliases_file(policy)
    with _IO_LOCK:
        if path.exists():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    for k, v in raw.items():
                        nk = normalize_email(k)
                        nv = sanitize_slug(str(v))
                        if nk and nv:
                            aliases[nk] = nv
            except Exception as exc:
                logger.warning("[AgentMail] Could not read %s: %s", path, exc)
    # Config aliases overlay
    if policy is not None:
        cfg_aliases = getattr(getattr(policy, "senders", None), "aliases", None) or {}
        if isinstance(cfg_aliases, dict):
            for k, v in cfg_aliases.items():
                nk = normalize_email(k)
                nv = sanitize_slug(str(v))
                if nk and nv:
                    aliases[nk] = nv
    return aliases


def resolve_sender_slug(email: str, policy=None) -> str:
    norm = normalize_email(email)
    if not norm:
        return sanitize_slug(email)
    aliases = load_aliases(policy)
    if norm in aliases:
        return aliases[norm]
    return sanitize_slug(norm)


def sender_dir(slug: str, policy=None) -> Path:
    return senders_root_dir(policy) / sanitize_slug(slug)


def sender_workspace_dir(slug: str, policy=None) -> Path:
    return sender_dir(slug, policy) / "workspace"


def sender_attachments_dir(slug: str, policy=None) -> Path:
    return sender_dir(slug, policy) / "attachments"


def _profile_path(slug: str, policy=None) -> Path:
    return sender_dir(slug, policy) / "PROFILE.md"


def _threads_index_path(slug: str, policy=None) -> Path:
    return sender_dir(slug, policy) / "THREADS.jsonl"


def _thread_summary_path(slug: str, thread_id: str, policy=None) -> Path:
    safe_tid = re.sub(r"[^A-Za-z0-9._-]+", "_", str(thread_id or "thread")).strip("._")[:100] or "thread"
    return sender_dir(slug, policy) / "threads" / f"{safe_tid}.md"


# ── Ignored Senders (local blocklist managed by agentmail_ignore_email) ──────

def load_ignored_senders(policy=None) -> Dict[str, Dict[str, Any]]:
    path = _ignored_file(policy)
    with _IO_LOCK:
        if not path.exists():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception as exc:
            logger.warning("[AgentMail] Could not read %s: %s", path, exc)
            return {}


def is_ignored_sender(email: str, policy=None) -> Tuple[bool, str]:
    norm = normalize_email(email)
    if not norm:
        return False, ""
    if policy is not None and policy.is_owner_email(norm):
        return False, ""
    ignored = load_ignored_senders(policy)
    entry = ignored.get(norm)
    if isinstance(entry, dict):
        reason = str(entry.get("reason") or "ignored")
        note = str(entry.get("note") or "").strip()
        return True, f"{reason}: {note}" if note else reason
    return False, ""


def add_ignored_sender(email: str, *, reason: str, note: str = "", policy=None) -> Tuple[bool, str]:
    norm = normalize_email(email)
    if not norm:
        return False, "invalid email address"
    if policy is not None and policy.is_owner_email(norm):
        return False, "refusing to block an owner email address"
    path = _ignored_file(policy)
    with _IO_LOCK:
        data = load_ignored_senders(policy)
        data[norm] = {
            "reason": reason.strip() or "spam",
            "note": note.strip()[:300],
            "added_at": _now_iso(),
        }
        _atomic_write_json(path, data)
    return True, f"added {norm} to ignored_senders.json"


def remove_ignored_sender(email: str, policy=None) -> bool:
    norm = normalize_email(email)
    if not norm:
        return False
    path = _ignored_file(policy)
    with _IO_LOCK:
        data = load_ignored_senders(policy)
        if norm not in data:
            return False
        data.pop(norm, None)
        _atomic_write_json(path, data)
    return True


# ── PROFILE.md parsing & writing ─────────────────────────────────────────────

def _parse_profile_md(raw: str) -> Tuple[Dict[str, Any], str]:
    meta: Dict[str, Any] = {}
    body = raw
    m = _FRONTMATTER_RE.match(raw)
    if m:
        fm_text, body = m.group(1), m.group(2)
        current_list_key: Optional[str] = None
        for line in fm_text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("- ") and current_list_key:
                meta.setdefault(current_list_key, []).append(stripped[2:].strip().strip('"').strip("'"))
                continue
            current_list_key = None
            if ":" in stripped:
                key, _, val = stripped.partition(":")
                key = key.strip()
                val = val.strip()
                if val == "[]":
                    meta[key] = []
                elif val == "":
                    meta[key] = []
                    current_list_key = key
                else:
                    meta[key] = val.strip('"').strip("'")
    return meta, body.strip()


def _render_profile_md(meta: Dict[str, Any], body: str) -> str:
    lines = ["---"]
    for key in ("slug", "display_name", "trust", "created_at", "updated_at"):
        val = str(meta.get(key) or ("default" if key == "trust" else "")).replace('"', '\\"')
        lines.append(f'{key}: "{val}"')
    for list_key in ("emails", "linked_paths"):
        items = [str(x).strip() for x in (meta.get(list_key) or []) if str(x).strip()]
        if not items:
            lines.append(f"{list_key}: []")
        else:
            lines.append(f"{list_key}:")
            for item in items:
                safe_item = item.replace('"', '\\"')
                lines.append(f'  - "{safe_item}"')
    lines.append("---")
    lines.append("")
    if body.strip():
        lines.append(body.strip())
    else:
        lines.append("## Notes")
        lines.append("(No notes recorded yet.)")
    lines.append("")
    return "\n".join(lines)


def read_sender_profile(slug: str, policy=None) -> Optional[Tuple[Dict[str, Any], str]]:
    path = _profile_path(slug, policy)
    with _IO_LOCK:
        if not path.exists():
            return None
        try:
            return _parse_profile_md(path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("[AgentMail] Could not read %s: %s", path, exc)
            return None


def sender_linked_paths(email_or_slug: str, policy=None) -> List[str]:
    slug = resolve_sender_slug(email_or_slug, policy) if "@" in email_or_slug else sanitize_slug(email_or_slug)
    parsed = read_sender_profile(slug, policy)
    if not parsed:
        return []
    meta, _ = parsed
    return [str(x).strip() for x in (meta.get("linked_paths") or []) if str(x).strip()]


def _strip_plus_tag(email: str) -> str:
    """Return ``local@domain`` with any ``+subaddress`` tag removed from ``local``."""
    norm = normalize_email(email)
    if "@" not in norm:
        return norm
    local, domain = norm.split("@", 1)
    base_local = local.split("+", 1)[0]
    return f"{base_local}@{domain}" if base_local else norm


def sender_trust_level(email_or_slug: str, policy=None) -> str:
    """Return ``'full_access'``, ``'trusted'``, or ``'unknown'``.

    Matches exact email, canonical slug, or base email without ``+tag`` subaddressing
    (e.g. ``alice+bot@example.com`` inherits trust from ``alice@example.com``
    while keeping its own per-bot PROFILE.md folder).
    """
    norm = normalize_email(email_or_slug) if "@" in email_or_slug else ""
    base_norm = _strip_plus_tag(norm) if norm else ""
    slug = resolve_sender_slug(norm or email_or_slug, policy) if "@" in email_or_slug else sanitize_slug(email_or_slug)
    if policy is not None:
        full_cfg = getattr(policy, "full_access_senders", None) or []
        full_slugs = {sanitize_slug(x) for x in full_cfg}
        if (norm and norm in full_cfg) or (base_norm and base_norm in full_cfg) or (slug and slug in full_slugs):
            return "full_access"
        trusted_cfg = getattr(policy, "trusted_senders", None) or []
        trusted_slugs = {sanitize_slug(x) for x in trusted_cfg}
        if (norm and norm in trusted_cfg) or (base_norm and base_norm in trusted_cfg) or (slug and slug in trusted_slugs):
            return "trusted"
    parsed = read_sender_profile(slug, policy)
    if parsed:
        meta, _ = parsed
        tval = str(meta.get("trust") or "").strip().lower()
        if tval in ("full_access", "trusted"):
            return tval
    return "unknown"


def ensure_sender_folder(email: str, display_name: str = "", policy=None) -> Tuple[str, Path]:
    """Lazily create ``senders/<slug>/PROFILE.md`` on first real reply or profile write."""
    norm = normalize_email(email)
    slug = resolve_sender_slug(norm or email, policy)
    sdir = sender_dir(slug, policy)
    ppath = _profile_path(slug, policy)
    now = _now_iso()

    with _IO_LOCK:
        sdir.mkdir(parents=True, exist_ok=True)
        if not ppath.exists():
            tl = sender_trust_level(norm or slug, policy)
            meta = {
                "slug": slug,
                "display_name": (display_name or norm or slug).strip(),
                "trust": tl if tl in ("full_access", "trusted") else "default",
                "emails": [norm] if norm else [],
                "linked_paths": [],
                "created_at": now,
                "updated_at": now,
            }
            body = (
                f"# {meta['display_name']}\n\n"
                "## Notes\n"
                "- First email interaction recorded automatically.\n"
            )
            _atomic_write_text(ppath, _render_profile_md(meta, body))
        else:
            parsed = read_sender_profile(slug, policy)
            if parsed is not None:
                meta, body = parsed
                changed = False
                emails = list(meta.get("emails") or [])
                if norm and norm not in emails:
                    emails.append(norm)
                    meta["emails"] = emails
                    changed = True
                if display_name and display_name != norm and (not meta.get("display_name") or meta.get("display_name") == norm):
                    meta["display_name"] = display_name.strip()
                    changed = True
                if changed:
                    meta["updated_at"] = now
                    _atomic_write_text(ppath, _render_profile_md(meta, body))
    return slug, sdir


def update_sender_profile(
    email_or_slug: str,
    *,
    display_name: Optional[str] = None,
    trust: Optional[str] = None,
    notes: Optional[str] = None,
    append_note: Optional[str] = None,
    add_linked_paths: Optional[List[str]] = None,
    remove_linked_paths: Optional[List[str]] = None,
    policy=None,
) -> Dict[str, Any]:
    """Create/update a sender's ``PROFILE.md``."""
    is_email = "@" in email_or_slug
    slug, sdir = ensure_sender_folder(
        email_or_slug if is_email else "",
        display_name=display_name or ("" if is_email else email_or_slug),
        policy=policy,
    ) if is_email else (sanitize_slug(email_or_slug), sender_dir(email_or_slug, policy))

    if not is_email:
        with _IO_LOCK:
            if not _profile_path(slug, policy).exists():
                ensure_sender_folder("", display_name=display_name or slug, policy=policy)
                # Ensure under requested slug
                sdir.mkdir(parents=True, exist_ok=True)
                now = _now_iso()
                meta = {
                    "slug": slug,
                    "display_name": (display_name or slug).strip(),
                    "emails": [],
                    "linked_paths": [],
                    "created_at": now,
                    "updated_at": now,
                }
                _atomic_write_text(_profile_path(slug, policy), _render_profile_md(meta, f"# {meta['display_name']}\n\n## Notes\n"))

    with _IO_LOCK:
        parsed = read_sender_profile(slug, policy)
        meta, body = parsed if parsed else ({"slug": slug, "display_name": slug, "emails": [], "linked_paths": [], "created_at": _now_iso()}, "")
        if display_name and display_name.strip():
            meta["display_name"] = display_name.strip()
        if trust is not None:
            tval = str(trust).strip().lower()
            if tval in ("full_access", "trusted", "default", "unknown"):
                meta["trust"] = tval if tval in ("full_access", "trusted") else "default"
        if notes is not None:
            body = notes.strip()
        if append_note and append_note.strip():
            stamp = datetime.datetime.now().strftime("%Y-%m-%d")
            cleaned_note = re.sub(r"^\[?\d{4}-\d{2}-\d{2}\]?\s*[:\-–—]?\s*", "", append_note.strip())
            line = f"- [{stamp}] {cleaned_note or append_note.strip()}"
            body = f"{body.rstrip()}\n{line}" if body.strip() else f"## Notes\n{line}"
        linked = list(meta.get("linked_paths") or [])
        for p in add_linked_paths or ():
            cleaned = str(p).strip()
            if cleaned and cleaned not in linked:
                linked.append(cleaned)
        if remove_linked_paths:
            rem = {str(p).strip() for p in remove_linked_paths}
            linked = [p for p in linked if p not in rem]
        meta["linked_paths"] = linked
        meta["updated_at"] = _now_iso()
        _atomic_write_text(_profile_path(slug, policy), _render_profile_md(meta, body))

    return {
        "slug": slug,
        "profile_path": str(_profile_path(slug, policy)),
        "workspace_path": str(sender_workspace_dir(slug, policy)),
        "meta": meta,
    }


def ensure_sender_workspace(email_or_slug: str, policy=None) -> Path:
    slug = resolve_sender_slug(email_or_slug, policy) if "@" in email_or_slug else sanitize_slug(email_or_slug)
    if "@" in email_or_slug:
        ensure_sender_folder(email_or_slug, policy=policy)
    wdir = sender_workspace_dir(slug, policy)
    wdir.mkdir(parents=True, exist_ok=True)
    return wdir


def archive_attachment(slug: str, thread_id: str, filename: str, data: bytes, policy=None) -> Path:
    """Lazily create ``senders/<slug>/attachments/<thread_id>/`` and save attachment bytes."""
    safe_tid = re.sub(r"[^A-Za-z0-9._-]+", "_", str(thread_id or "thread")).strip("._")[:80] or "thread"
    target_dir = sender_attachments_dir(slug, policy) / safe_tid
    target_dir.mkdir(parents=True, exist_ok=True)
    safe_name = safe_filename(filename, "attachment")
    dest = target_dir / safe_name
    if dest.exists():
        stem, suffix = dest.stem, dest.suffix
        idx = 2
        while (target_dir / f"{stem}_{idx}{suffix}").exists():
            idx += 1
        dest = target_dir / f"{stem}_{idx}{suffix}"
    dest.write_bytes(data)
    return dest


_TEXT_INGEST_EXTS = frozenset({
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".yaml", ".yml",
    ".toml", ".xml", ".html", ".htm", ".log", ".ini", ".cfg", ".conf",
    ".py", ".js", ".ts", ".sh", ".go", ".rs", ".c", ".h", ".sql",
})


def ingest_attachment(saved_path: Path, *, max_extract_chars: int = 6000) -> Dict[str, Any]:
    """Extract readable text from an archived attachment (PDF or text/code) for immediate LLM ingestion.

    For PDFs, saves a sibling ``<stem>.extracted.txt`` file alongside the PDF so future sessions can
    read or search it without re-running extraction. Never raises on malformed files.
    """
    path = Path(saved_path)
    ext = path.suffix.lower()
    size_bytes = path.stat().st_size if path.exists() else 0
    extracted_text = ""
    extracted_path: Optional[str] = None
    note = ""

    try:
        if ext == ".pdf":
            pdf_text = ""
            pdftotext = shutil.which("pdftotext")
            if pdftotext:
                proc = subprocess.run(
                    [pdftotext, "-layout", str(path), "-"],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    pdf_text = proc.stdout.strip()
            if not pdf_text:
                try:
                    import pdfplumber
                    pages: List[str] = []
                    with pdfplumber.open(str(path)) as pdf:
                        for i, page in enumerate(pdf.pages[:50], 1):
                            pt = (page.extract_text() or "").strip()
                            if pt:
                                pages.append(f"--- Page {i} ---\n{pt}")
                    pdf_text = "\n\n".join(pages).strip()
                except Exception as exc:
                    note = f"PDF text extraction unavailable ({exc})"
            if pdf_text:
                extracted_text = pdf_text
                sidecar = path.with_name(f"{path.stem}.extracted.txt")
                _atomic_write_text(sidecar, pdf_text + "\n")
                extracted_path = str(sidecar)
            elif not note:
                note = "PDF contained no extractable text (possibly scanned image)."
        elif ext in _TEXT_INGEST_EXTS and size_bytes <= 2 * 1024 * 1024:
            extracted_text = path.read_text(encoding="utf-8", errors="replace").strip()
        else:
            note = f"Archived binary/media attachment ({ext or 'unknown'}, {size_bytes} bytes)."
    except Exception as exc:
        logger.warning("[AgentMail] Attachment ingestion error for %s: %s", path, exc)
        note = f"Extraction failed ({exc}); raw file is archived."

    truncated = len(extracted_text) > max_extract_chars
    preview = extracted_text[:max_extract_chars]
    if truncated:
        preview = preview.rstrip() + "\n... [truncated; read full file on disk]"

    return {
        "path": str(path),
        "filename": path.name,
        "size_bytes": size_bytes,
        "extracted_path": extracted_path,
        "preview_text": preview,
        "truncated": truncated,
        "note": note,
    }


def format_ingested_attachments_block(ingested: List[Dict[str, Any]]) -> str:
    """Format auto-ingested attachment pointers (archived on disk + extracted text sidecar).

    Keeps the inbound message lean and readable; the assistant pulls full extracted text on demand
    via ``read_file`` instead of dumping multi-thousand-char blobs inline.
    """
    if not ingested:
        return ""
    lines = [
        "[Attachments — Archived & Extracted on Disk]",
        "Use `read_file` on the extracted text path (or raw file) when you need to inspect an attachment. "
        "For trusted/full-access senders, save durable takeaways into `agentmail_sender_profile`.",
    ]
    for item in ingested:
        fname = item.get("filename") or "attachment"
        fpath = item.get("path") or ""
        ext_path = item.get("extracted_path") or ""
        size = int(item.get("size_bytes") or 0)
        size_label = f"{size / 1024:.1f} KB" if size >= 1024 else f"{size} B"
        line = f"- **{fname}** ({size_label}) -> raw: `{fpath}`"
        if ext_path:
            line += f" | extracted text: `{ext_path}`"
        if item.get("note"):
            line += f" ({item['note']})"
        lines.append(line)
    return "\n".join(lines)


def archive_long_body(slug: str, thread_id: str, message_id: str, body: str, policy=None) -> Path:
    """Persist an oversized inbound email body (>4000 chars) on disk so the prompt stays compact."""
    safe_mid = re.sub(r"[^A-Za-z0-9._-]+", "_", str(message_id or "msg")).strip("._")[:48] or "msg"
    return archive_attachment(slug, thread_id, f"email_{safe_mid}.txt", body.encode("utf-8"), policy=policy)


@contextlib.contextmanager
def _profile_secret_scope():
    """Bind the launch profile's secret scope for background idle-timer LLM calls under multiplexing."""
    try:
        from agent.secret_scope import is_multiplex_active, reset_secret_scope, set_secret_scope
        from tui_gateway.launch_profile_policy import launch_body, owner_secret_scope
    except Exception:
        yield
        return

    if not is_multiplex_active():
        with launch_body():
            yield
        return
    home = Path(get_hermes_home())
    token = set_secret_scope(owner_secret_scope(home), profile_home=str(home))
    try:
        yield
    finally:
        reset_secret_scope(token)


# ── Thread Index & Rich Upserted Summaries ───────────────────────────────────

def load_thread_records(slug: str, policy=None) -> List[Dict[str, Any]]:
    idx_path = _threads_index_path(slug, policy)
    with _IO_LOCK:
        if not idx_path.exists():
            return []
        records: List[Dict[str, Any]] = []
        for line in idx_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict) and obj.get("thread_id"):
                    records.append(obj)
            except json.JSONDecodeError:
                continue
        return records


def _save_thread_records(slug: str, records: List[Dict[str, Any]], policy=None) -> None:
    idx_path = _threads_index_path(slug, policy)
    text = "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + ("\n" if records else "")
    _atomic_write_text(idx_path, text)


def _generate_llm_thread_summary(
    *,
    sender_label: str,
    subject: str,
    thread_id: str,
    transcript: List[Dict[str, str]],
    archived_attachments: List[str],
    workspace_path: str,
    linked_paths: List[str],
    owner_name: str = "the owner",
    assistant_name: str = "Hermes",
) -> Optional[Dict[str, Any]]:
    """Call Hermes's auxiliary LLM to generate a 1-3 paragraph wrap-up + file/project pointers."""
    try:
        from agent.auxiliary_client import call_llm
    except Exception:
        return None

    turns_text: List[str] = []
    for item in transcript[-30:]:
        role = item.get("role", "msg")
        who = item.get("from", role)
        txt = str(item.get("text") or "").strip()[:2500]
        turns_text.append(f"[{role.upper()} — {who}]\n{txt}")
    convo_block = "\n\n".join(turns_text)[:18000]

    extra_context = []
    if workspace_path:
        extra_context.append(f"Sender workspace directory: {workspace_path}")
    if linked_paths:
        extra_context.append("Known linked paths: " + ", ".join(linked_paths))
    if archived_attachments:
        extra_context.append("Archived attachments from this thread: " + ", ".join(archived_attachments))

    owner = (owner_name or "").strip() or "the owner"
    assistant = (assistant_name or "").strip() or "Hermes"
    system_prompt = (
        f"You summarize completed or quiet email threads between {owner}'s AI assistant ({assistant}) "
        f"and an external sender/agent so {assistant} has crisp, high-signal continuity in future threads.\n"
        "Respond with valid JSON ONLY matching:\n"
        "{\n"
        '  "headline": "1-2 short sentences suitable for a mobile push notification (<= 220 chars)",\n'
        '  "summary": "1 to 3 concise markdown paragraphs covering: what was discussed, decisions/outcomes, and open follow-ups.",\n'
        '  "related_paths": ["/abs/or/tilde/paths/to/AGENTS.md/or/project/folders/or/files mentioned or relevant"]\n'
        "}\n"
        "Only include paths in related_paths that were actually mentioned, touched, or provided in context."
    )
    user_prompt = (
        f"Sender: {sender_label}\n"
        f"Subject: {subject}\n"
        f"Thread ID: {thread_id}\n"
        + ("\n".join(extra_context) + "\n" if extra_context else "")
        + f"\nTranscript:\n{convo_block}"
    )

    try:
        with _profile_secret_scope():
            resp = call_llm(
                task="flush_memories",
                temperature=0.2,
                max_tokens=1500,
                timeout=45.0,
                reasoning_config={"effort": "low"},
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            )
        raw = (resp.choices[0].message.content or "").strip() if resp and getattr(resp, "choices", None) else ""
        if not raw:
            logger.warning("[AgentMail] Auxiliary thread summary returned empty content")
            return None
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw, flags=re.IGNORECASE | re.DOTALL).strip()
        match = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if not match:
            # Accept plain text markdown if the model didn't wrap in JSON
            first_line = next((ln.strip("# -*") for ln in cleaned.splitlines() if ln.strip()), "")[:220]
            return {"headline": first_line, "summary": cleaned, "related_paths": []}
        parsed = json.loads(match.group(0))
        if not isinstance(parsed, dict):
            return None
        headline = str(parsed.get("headline") or "").strip()[:240]
        summary = str(parsed.get("summary") or "").strip()
        related = [str(x).strip() for x in (parsed.get("related_paths") or []) if str(x).strip()]
        if not summary and not headline:
            return None
        return {
            "headline": headline or summary.splitlines()[0][:220],
            "summary": summary or headline,
            "related_paths": related,
        }
    except Exception as exc:
        logger.warning("[AgentMail] Auxiliary thread summary failed (%s); using fallback", exc)
        return None


def upsert_thread_summary(
    *,
    email: str,
    display_name: str,
    thread_id: str,
    subject: str,
    transcript: List[Dict[str, str]],
    inbound_count: int,
    outbound_count: int,
    archived_attachments: Optional[List[str]] = None,
    policy=None,
) -> Tuple[str, Path]:
    """Create or update in-place the summary for ``thread_id`` in the sender's folder."""
    slug, _ = ensure_sender_folder(email, display_name=display_name, policy=policy)
    wdir = sender_workspace_dir(slug, policy)
    workspace_str = str(wdir) if wdir.exists() else ""
    linked = sender_linked_paths(slug, policy)
    attachments = list(archived_attachments or [])
    sender_label = f"{display_name} <{email}>" if display_name and display_name != email else email

    use_llm = True
    if policy is not None:
        use_llm = bool(getattr(getattr(policy, "senders", None), "summarize_with_llm", True))

    llm_out = None
    if use_llm and transcript:
        llm_out = _generate_llm_thread_summary(
            sender_label=sender_label,
            subject=subject,
            thread_id=thread_id,
            transcript=transcript,
            archived_attachments=attachments,
            workspace_path=workspace_str,
            linked_paths=linked,
            owner_name=str(getattr(policy, "owner_name", "") or "the owner"),
            assistant_name=str(getattr(policy, "assistant_name", "") or "Hermes"),
        )

    if llm_out:
        headline = llm_out["headline"]
        summary_body = llm_out["summary"]
        related_paths = list(dict.fromkeys([*llm_out["related_paths"], *attachments]))
    else:
        last_out = next((t["text"] for t in reversed(transcript) if t.get("role") == "outbound"), "")
        last_in = next((t["text"] for t in reversed(transcript) if t.get("role") == "inbound"), "")
        preview = " ".join((last_out or last_in).split())[:200]
        headline = f"{inbound_count} received, {outbound_count} sent — {preview}" if preview else f"{inbound_count} received, {outbound_count} sent"
        summary_body = (
            f"Email thread with {sender_label} regarding \"{subject}\". "
            f"Exchanged {inbound_count} inbound and {outbound_count} outbound messages.\n\n"
            + (f"Latest reply excerpt: {preview}" if preview else "")
        ).strip()
        related_paths = list(dict.fromkeys([*attachments, *([workspace_str] if workspace_str else [])]))

    now = _now_iso()
    summary_file = _thread_summary_path(slug, thread_id, policy)
    md_lines = [
        f"# {subject or '(no subject)'}",
        "",
        f"- **Thread ID:** `{thread_id}`",
        f"- **Sender:** {sender_label}",
        f"- **Messages:** {inbound_count} received, {outbound_count} sent",
        f"- **Updated:** {now}",
        "",
        "## Summary",
        "",
        summary_body,
    ]
    if related_paths:
        md_lines.extend(["", "## Related Files & Project Pointers", ""])
        for rp in related_paths:
            md_lines.append(f"- `{rp}`")
    md_lines.append("")

    with _IO_LOCK:
        _atomic_write_text(summary_file, "\n".join(md_lines))
        records = load_thread_records(slug, policy)
        existing = next((r for r in records if r.get("thread_id") == thread_id), None)
        first_seen = existing.get("first_seen", now) if existing else now
        new_rec = {
            "thread_id": thread_id,
            "subject": subject or "(no subject)",
            "first_seen": first_seen,
            "last_activity": now,
            "inbound_count": inbound_count,
            "outbound_count": outbound_count,
            "summarized_msg_count": inbound_count + outbound_count,
            "headline": headline,
            "summary_path": str(summary_file),
            "related_paths": related_paths,
        }
        records = [r for r in records if r.get("thread_id") != thread_id]
        records.append(new_rec)
        _save_thread_records(slug, records, policy)

    return headline, summary_file


# ── Opening-Turn Context Injection ───────────────────────────────────────────

def build_sender_context_block(email: str, *, current_thread_id: str = "", policy=None) -> str:
    """Build a compact hybrid pointer block for the opening turn of a thread."""
    if policy is not None and not getattr(getattr(policy, "senders", None), "enabled", True):
        return ""
    slug = resolve_sender_slug(email, policy)
    parsed = read_sender_profile(slug, policy)
    records = load_thread_records(slug, policy)
    wdir = sender_workspace_dir(slug, policy)
    ppath = _profile_path(slug, policy)

    max_threads = 5
    if policy is not None:
        max_threads = max(1, int(getattr(getattr(policy, "senders", None), "inject_max_threads", 5) or 5))

    prior_records = [r for r in records if r.get("thread_id") != current_thread_id][-max_threads:]

    lines: List[str] = [f"[Sender Context Pointers: {slug}]"]
    if parsed is not None:
        meta, body = parsed
        lines.append(f"- Profile: `{ppath}` (read_file for full notes; update via `agentmail_sender_profile`)")
        linked = meta.get("linked_paths") or []
        if linked:
            lines.append("- Linked paths: " + ", ".join(f"`{p}`" for p in linked))
        if wdir.exists():
            lines.append(f"- Workspace: `{wdir}`")
        if body:
            trimmed = body[:600] + ("…" if len(body) > 600 else "")
            lines.append("- Profile snippet:\n" + trimmed)
    else:
        lines.append(f"- New sender (no prior profile yet; folder `{sender_dir(slug, policy)}` created on reply/update).")

    if prior_records:
        lines.append("- Past threads (pull with `read_file` or `agentmail_read_thread` if needed):")
        for rec in reversed(prior_records):
            date_str = str(rec.get("last_activity") or "")[:10]
            subj = rec.get("subject", "(no subject)")
            tid = rec.get("thread_id", "")
            spath = rec.get("summary_path", "")
            line = f"  - [{date_str}] \"{subj}\" (`{tid}`)"
            if spath:
                line += f" -> `{spath}`"
            lines.append(line)

    return "\n".join(lines)


# ── Alias & Merge ────────────────────────────────────────────────────────────

def alias_and_merge_sender(email: str, target_slug: str, policy=None) -> Dict[str, Any]:
    """Alias ``email`` -> ``target_slug`` and merge any pre-existing folder into ``target_slug``."""
    norm = normalize_email(email)
    if not norm:
        raise ValueError("email must be a valid email address")
    target = sanitize_slug(target_slug)
    old_slug = resolve_sender_slug(norm, policy)

    with _IO_LOCK:
        # Persist alias mapping
        apath = _aliases_file(policy)
        persisted: Dict[str, str] = {}
        if apath.exists():
            try:
                raw = json.loads(apath.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    persisted = {normalize_email(k): sanitize_slug(str(v)) for k, v in raw.items() if normalize_email(k)}
            except Exception:
                persisted = {}
        persisted[norm] = target
        _atomic_write_json(apath, persisted)

        merged_from: Optional[str] = None
        old_dir = sender_dir(old_slug, policy)
        new_dir = sender_dir(target, policy)

        if old_slug != target and old_dir.exists():
            merged_from = old_slug
            new_dir.mkdir(parents=True, exist_ok=True)

            # Merge PROFILE.md
            old_prof = read_sender_profile(old_slug, policy)
            new_prof = read_sender_profile(target, policy)
            if old_prof and not new_prof:
                ometa, obody = old_prof
                ometa["slug"] = target
                ometa["updated_at"] = _now_iso()
                _atomic_write_text(_profile_path(target, policy), _render_profile_md(ometa, obody))
            elif old_prof and new_prof:
                ometa, obody = old_prof
                nmeta, nbody = new_prof
                nmeta["emails"] = list(dict.fromkeys([*(nmeta.get("emails") or []), *(ometa.get("emails") or []), norm]))
                nmeta["linked_paths"] = list(dict.fromkeys([*(nmeta.get("linked_paths") or []), *(ometa.get("linked_paths") or [])]))
                nmeta["updated_at"] = _now_iso()
                merged_body = f"{nbody.rstrip()}\n\n### Merged from {old_slug}\n{obody.strip()}" if obody.strip() else nbody
                _atomic_write_text(_profile_path(target, policy), _render_profile_md(nmeta, merged_body))

            # Merge THREADS.jsonl
            old_recs = load_thread_records(old_slug, policy)
            new_recs = load_thread_records(target, policy)
            by_tid = {r["thread_id"]: r for r in new_recs}
            for r in old_recs:
                by_tid.setdefault(r["thread_id"], r)
            if by_tid:
                _save_thread_records(target, list(by_tid.values()), policy)

            # Move subdirectories (threads, attachments, workspace)
            for sub in ("threads", "attachments", "workspace"):
                src_sub = old_dir / sub
                if src_sub.exists():
                    dst_sub = new_dir / sub
                    dst_sub.mkdir(parents=True, exist_ok=True)
                    for child in src_sub.iterdir():
                        target_child = dst_sub / child.name
                        if not target_child.exists():
                            shutil.move(str(child), str(target_child))

            shutil.rmtree(old_dir, ignore_errors=True)
        else:
            ensure_sender_folder(norm, display_name=target, policy=policy)

    return {
        "ok": True,
        "email": norm,
        "target_slug": target,
        "merged_from": merged_from,
        "sender_dir": str(sender_dir(target, policy)),
    }


def list_senders(policy=None) -> List[Dict[str, Any]]:
    root = senders_root_dir(policy)
    if not root.exists():
        return []
    out: List[Dict[str, Any]] = []
    for child in sorted(root.iterdir()):
        if not child.is_dir():
            continue
        slug = child.name
        parsed = read_sender_profile(slug, policy)
        meta = parsed[0] if parsed else {}
        records = load_thread_records(slug, policy)
        out.append({
            "slug": slug,
            "display_name": meta.get("display_name", slug),
            "emails": meta.get("emails", []),
            "linked_paths": meta.get("linked_paths", []),
            "thread_count": len(records),
            "has_workspace": (child / "workspace").exists(),
            "path": str(child),
        })
    return out
