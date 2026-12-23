"""AgentMail (agentmail.to) REST + WebSocket helper client.

Uses Python standard library ``urllib.request`` (with redirects disabled so Bearer
credentials never leak across origins) and ``websockets`` (already bundled in Hermes's
Python runtime). Zero extra dependencies.
"""

from __future__ import annotations

import base64
import html as html_lib
import json
import logging
import mimetypes
import re
import string
import time
import urllib.error
import urllib.parse
import urllib.request
from email.utils import parseaddr
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

DEFAULT_US_API_BASE = "https://api.agentmail.to/v0"
DEFAULT_EU_API_BASE = "https://api.agentmail.eu/v0"
DEFAULT_US_WS_URL = "wss://ws.agentmail.to/v0"
DEFAULT_EU_WS_URL = "wss://ws.agentmail.eu/v0"

REQUEST_TIMEOUT_SECONDS = 25
MAX_ATTACHMENT_DOWNLOAD_BYTES = 25 * 1024 * 1024  # 25 MB
MAX_ERROR_DETAIL = 400
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_SINGLE_ADDR_RE = re.compile(r"^[^@\s,;:]+@[^@\s,;:]+\.[^@\s,;:]+$")
_HTML_TAG_RE = re.compile(r"<[^>]+>")


class AgentMailAPIError(RuntimeError):
    """Raised on AgentMail HTTP/network errors."""

    def __init__(self, message: str, *, status_code: Optional[int] = None, retry_after: Optional[float] = None):
        super().__init__(message)
        self.status_code = status_code
        self.retry_after = retry_after


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise AgentMailAPIError(
            f"AgentMail API returned unexpected HTTP {code} redirect; redirects are disabled.",
            status_code=code,
        )


_API_OPENER = urllib.request.build_opener(_NoRedirect)


def default_api_base(api_key: str) -> str:
    return DEFAULT_EU_API_BASE if api_key.startswith("am_eu_") else DEFAULT_US_API_BASE


def default_ws_url(api_key: str) -> str:
    return DEFAULT_EU_WS_URL if api_key.startswith("am_eu_") else DEFAULT_US_WS_URL


def normalize_email(raw: Optional[str]) -> str:
    """Extract and ASCII-lowercase a single email address from a From/To header value."""
    if not raw or not isinstance(raw, str):
        return ""
    _, addr = parseaddr(raw.strip())
    addr = (addr or raw).strip().strip("<>").translate(_ASCII_LOWER)
    if _SINGLE_ADDR_RE.match(addr):
        return addr
    return ""


def extract_display_name(raw: Optional[str]) -> str:
    """Extract a human display name from a From header, falling back to the email address."""
    if not raw or not isinstance(raw, str):
        return ""
    name, addr = parseaddr(raw.strip())
    name = name.strip().strip('"').strip("'")
    if name:
        return name
    return normalize_email(addr or raw)


def strip_html(raw_html: str) -> str:
    """Best-effort plain-text fallback when a message has HTML but no text body."""
    if not raw_html:
        return ""
    text = re.sub(r"(?i)<br\s*/?>", "\n", raw_html)
    text = re.sub(r"(?i)</p\s*>", "\n\n", text)
    text = re.sub(r"(?i)</div\s*>", "\n", text)
    text = _HTML_TAG_RE.sub("", text)
    text = html_lib.unescape(text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def extract_message_body(message: Dict[str, Any]) -> str:
    """Prefer AgentMail's cleaned ``extracted_text`` / ``extracted_html``, then raw text/html."""
    for key in ("extracted_text", "text"):
        val = message.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for key in ("extracted_html", "html"):
        val = message.get(key)
        if isinstance(val, str) and val.strip():
            cleaned = strip_html(val)
            if cleaned:
                return cleaned
    preview = message.get("preview")
    return preview.strip() if isinstance(preview, str) else ""


def text_to_clean_html(text: str) -> str:
    """Convert plain/markdown-ish reply text into clean, readable email HTML."""
    escaped = html_lib.escape(text or "")
    # Light inline formatting: **bold**, `code`, links
    escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", escaped) if p.strip()]
    if not paragraphs:
        return "<p></p>"
    html_parts = [f"<p>{p.replace(chr(10), '<br>')}</p>" for p in paragraphs]
    return "\n".join(html_parts)


def check_sender_authentication(message: Dict[str, Any]) -> Tuple[bool, str]:
    """Check whether AgentMail verified the sender's email authentication (SPF/DKIM/DMARC).

    AgentMail routes unauthenticated messages under ``message.received.unauthenticated``
    and/or labels them ``unauthenticated`` / ``spam`` / ``blocked``. When raw headers are
    present, we also inspect ``Authentication-Results`` for explicit fail/pass signals.
    """
    labels_raw = message.get("labels") or []
    labels = {str(lbl).strip().lower() for lbl in labels_raw if isinstance(lbl, str)}
    for bad_label in ("unauthenticated", "spam", "blocked", "phishing"):
        if bad_label in labels:
            return False, f"flagged with label '{bad_label}'"

    # Optional Agent Armor verdict when present
    armor = message.get("agent_armor")
    if isinstance(armor, dict):
        verdict = str(armor.get("verdict") or armor.get("status") or "").strip().lower()
        if verdict in ("block", "blocked", "malicious", "spoofed"):
            return False, f"agent_armor verdict '{verdict}'"

    # Inspect headers if present (dict or list of {name, value})
    headers_map: Dict[str, List[str]] = {}
    raw_headers = message.get("headers")
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            key = str(k).strip().lower()
            if isinstance(v, list):
                headers_map.setdefault(key, []).extend(str(x) for x in v)
            elif v is not None:
                headers_map.setdefault(key, []).append(str(v))
    elif isinstance(raw_headers, list):
        for item in raw_headers:
            if isinstance(item, dict) and item.get("name"):
                key = str(item["name"]).strip().lower()
                headers_map.setdefault(key, []).append(str(item.get("value", "")))

    auth_results = " ; ".join(headers_map.get("authentication-results", []))
    if auth_results:
        lower_ar = auth_results.lower()
        if "dmarc=fail" in lower_ar or "dkim=fail" in lower_ar:
            return False, "Authentication-Results reported dmarc/dkim fail"
        if "dmarc=pass" in lower_ar or "dkim=pass" in lower_ar or "spf=pass" in lower_ar:
            return True, "Authentication-Results pass"

    # If the event arrived on message.received (not message.received.unauthenticated) and has
    # no negative auth labels or failing headers, AgentMail's inbound pipeline already passed it.
    return True, "accepted by AgentMail message.received pipeline"


def extract_headers_dict(message: Dict[str, Any]) -> Dict[str, str]:
    """Return a lowercase-keyed header dictionary from an AgentMail message payload."""
    result: Dict[str, str] = {}
    raw_headers = message.get("headers")
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            if isinstance(v, list):
                result[str(k).strip().lower()] = ", ".join(str(x) for x in v)
            elif v is not None:
                result[str(k).strip().lower()] = str(v)
    elif isinstance(raw_headers, list):
        for item in raw_headers:
            if isinstance(item, dict) and item.get("name"):
                result[str(item["name"]).strip().lower()] = str(item.get("value", ""))
    return result


class AgentMailClient:
    """Synchronous REST client for ``agentmail.to`` (run in executor threads from async code)."""

    def __init__(self, api_key: str, *, api_base_url: Optional[str] = None, ws_url: Optional[str] = None):
        self.api_key = (api_key or "").strip()
        self.api_base_url = (api_base_url or "").strip().rstrip("/") or default_api_base(self.api_key)
        self.ws_url = (ws_url or "").strip().rstrip("/") or default_ws_url(self.api_key)

    def build_ws_uri(self) -> str:
        sep = "&" if "?" in self.ws_url else "?"
        return f"{self.ws_url}{sep}api_key={urllib.parse.quote(self.api_key, safe='')}"

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        *,
        max_retries: int = 2,
    ) -> Any:
        if not self.api_key:
            raise AgentMailAPIError("AGENTMAIL_API_KEY is not configured.")
        url = f"{self.api_base_url}{path}"
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self.api_key}",
            "User-Agent": "hermes-agentmail-platform/1.0.0",
        }
        data: Optional[bytes] = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"

        attempt = 0
        while True:
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with _API_OPENER.open(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                if not raw.strip():
                    return {}
                return json.loads(raw)
            except urllib.error.HTTPError as exc:
                retry_after_raw = exc.headers.get("Retry-After") if exc.headers else None
                retry_after: Optional[float] = None
                if retry_after_raw:
                    try:
                        retry_after = max(0.5, min(float(retry_after_raw), 30.0))
                    except ValueError:
                        retry_after = None
                if exc.code == 429 and attempt < max_retries:
                    attempt += 1
                    time.sleep(retry_after or (1.5 * attempt))
                    continue
                detail = ""
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")
                    parsed = json.loads(err_body)
                    if isinstance(parsed, dict):
                        detail = str(parsed.get("message") or parsed.get("error") or err_body)
                    else:
                        detail = err_body
                except Exception:
                    detail = str(exc.reason or "")
                raise AgentMailAPIError(
                    f"HTTP {exc.code}: {detail[:MAX_ERROR_DETAIL]}".strip(),
                    status_code=exc.code,
                    retry_after=retry_after,
                ) from None
            except urllib.error.URLError as exc:
                raise AgentMailAPIError(f"Network error contacting AgentMail API: {exc.reason}") from None
            except TimeoutError:
                raise AgentMailAPIError("AgentMail API request timed out.") from None

    @staticmethod
    def _q(segment: str) -> str:
        return urllib.parse.quote(segment.strip(), safe="")

    def list_inboxes(self) -> List[Dict[str, Any]]:
        data = self._request("GET", "/inboxes")
        if isinstance(data, dict):
            return list(data.get("inboxes") or data.get("data") or [])
        return list(data) if isinstance(data, list) else []

    def get_inbox(self, inbox_id: str) -> Dict[str, Any]:
        data = self._request("GET", f"/inboxes/{self._q(inbox_id)}")
        return data if isinstance(data, dict) else {}

    def get_message(self, inbox_id: str, message_id: str) -> Dict[str, Any]:
        data = self._request("GET", f"/inboxes/{self._q(inbox_id)}/messages/{self._q(message_id)}")
        return data if isinstance(data, dict) else {}

    def get_thread(self, inbox_id: str, thread_id: str) -> Dict[str, Any]:
        data = self._request("GET", f"/inboxes/{self._q(inbox_id)}/threads/{self._q(thread_id)}")
        return data if isinstance(data, dict) else {}

    def update_message_labels(
        self,
        inbox_id: str,
        message_id: str,
        *,
        add_labels: Optional[List[str]] = None,
        remove_labels: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        if add_labels:
            payload["add_labels"] = list(add_labels)
        if remove_labels:
            payload["remove_labels"] = list(remove_labels)
        if not payload:
            return {}
        data = self._request("PATCH", f"/inboxes/{self._q(inbox_id)}/messages/{self._q(message_id)}", payload)
        return data if isinstance(data, dict) else {}

    @staticmethod
    def encode_file_attachment(file_path: str, file_name: Optional[str] = None) -> Dict[str, Any]:
        p = Path(file_path)
        raw = p.read_bytes()
        filename = file_name or p.name
        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        return {
            "filename": filename,
            "content_type": content_type,
            "content": base64.b64encode(raw).decode("ascii"),
        }

    def reply_message(
        self,
        inbox_id: str,
        message_id: str,
        *,
        text: str,
        html: Optional[str] = None,
        reply_all: bool = False,
        attachments: Optional[List[Dict[str, Any]]] = None,
        labels: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "text": text,
            "html": html if html is not None else text_to_clean_html(text),
        }
        if attachments:
            payload["attachments"] = attachments
        if labels:
            payload["labels"] = labels
        endpoint = "reply-all" if reply_all else "reply"
        data = self._request(
            "POST",
            f"/inboxes/{self._q(inbox_id)}/messages/{self._q(message_id)}/{endpoint}",
            payload,
        )
        return data if isinstance(data, dict) else {}

    def send_message(
        self,
        inbox_id: str,
        *,
        to: List[str],
        subject: str,
        text: str,
        html: Optional[str] = None,
        cc: Optional[List[str]] = None,
        bcc: Optional[List[str]] = None,
        attachments: Optional[List[Dict[str, Any]]] = None,
        labels: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "to": to,
            "subject": subject or "Message from Hermes",
            "text": text,
            "html": html if html is not None else text_to_clean_html(text),
        }
        if cc:
            payload["cc"] = cc
        if bcc:
            payload["bcc"] = bcc
        if attachments:
            payload["attachments"] = attachments
        if labels:
            payload["labels"] = labels
        data = self._request("POST", f"/inboxes/{self._q(inbox_id)}/messages/send", payload)
        return data if isinstance(data, dict) else {}

    def download_attachment_bytes(
        self,
        inbox_id: str,
        message_id: str,
        attachment_id: str,
        *,
        max_bytes: int = MAX_ATTACHMENT_DOWNLOAD_BYTES,
    ) -> Tuple[bytes, str, str]:
        """Fetch attachment metadata/download URL, then download bytes up to ``max_bytes``."""
        meta = self._request(
            "GET",
            f"/inboxes/{self._q(inbox_id)}/messages/{self._q(message_id)}/attachments/{self._q(attachment_id)}",
        )
        if not isinstance(meta, dict):
            raise AgentMailAPIError("Unexpected attachment metadata payload.")
        filename = str(meta.get("filename") or f"attachment-{attachment_id}")
        content_type = str(meta.get("content_type") or mimetypes.guess_type(filename)[0] or "application/octet-stream")
        download_url = meta.get("download_url") or meta.get("url")
        if not isinstance(download_url, str) or not download_url.startswith("https://"):
            raise AgentMailAPIError("Attachment response did not include a valid HTTPS download_url.")
        req = urllib.request.Request(download_url, headers={"User-Agent": "hermes-agentmail-platform/1.0.0"})
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            chunk = resp.read(max_bytes + 1)
            if len(chunk) > max_bytes:
                raise AgentMailAPIError(f"Attachment '{filename}' exceeds {max_bytes} byte cap.")
            return chunk, filename, content_type
