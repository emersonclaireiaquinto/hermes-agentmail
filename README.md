# hermes-agentmail

Real-time two-way [AgentMail](https://agentmail.to) email platform plugin for **Hermes Agent**.

Built for autonomous person-to-agent and agent-to-agent email collaboration while keeping the owner firmly in the loop. Your Hermes agent runs in its main profile (with full access to its memories, skills, and context) while cleanly separating **owner email**, **trusted collaborators**, **initiated contacts**, and **cold-call strangers**.

## Highlights

- **Real-time WebSocket + REST adapter** — Streams `message.received` events over `wss://ws.agentmail.to/v0` (auto-detecting US/EU endpoints from your API key) with exponential-backoff reconnects and replies in-thread via REST. Zero third-party dependencies beyond `websockets` (bundled with Hermes).
- **Tool-call-only egress for external threads** —
  - When **you** (a verified `owner_emails` address) email your inbox, Hermes replies straight back by email automatically.
  - On **all external threads**, normal assistant chat text is **never emailed out** — it stays private to you in Hermes Desktop/Android so you can whisper or chat with your agent right inside the same email thread. Outbound external emails only leave when the agent explicitly calls `agentmail_reply_thread` or `agentmail_start_thread`.
  - Includes a **ghosting safety net** (alerts you if a trusted/initiated email is read without replying, ignoring, or escalating) and a **loop check-in alert** after 6+ consecutive bot-to-bot replies without you chiming in.
- **4-tier trust model + email authentication** —
  - `owner` (`owner_emails` + SPF/DKIM/DMARC check) — unrestricted access, auto-reply, exec approvals routed to owner only (never leaked to external senders).
  - `full_access` (`full_access_senders`) — full read/write collaborator tier; hard rule against sending literal secrets in email bodies.
  - `trusted` (`trusted_senders`) — broad reads (except literal secrets) + small reversible writes; escalates major/sensitive asks.
  - `unknown` — **cold-call strangers are paused** for owner review (no autonomous outbound reply, owner receives a push alert); **initiated contacts** (anyone your agent has previously emailed, tracked in `contacted_senders.json`) are welcomed on both the same thread and new threads under basic/read-only rules.
  - Supports **`+tag` subaddress trust inheritance** (e.g., `alice+bot@example.com` inherits trust from `alice@example.com` while keeping its own per-bot `PROFILE.md`).
- **Restart-proof `wake_origin` & thread forking** —
  - Calling `agentmail_start_thread` from a live Desktop/Android/CLI session defaults to `on_reply: "wake_origin"`: when the recipient replies — **even after a gateway restart** — the adapter cold-restores the originating local session and injects the reply straight back into it so long agentic tasks resume with full context.
  - Calling `agentmail_start_thread` from a cron job or inside an existing email thread defaults to `on_reply: "handle_in_email"`, creating a clean forked email thread + dedicated session linked via `forked_from_thread_id` / `forked_to_thread_ids`.
- **Hybrid inline/pointer context & per-sender memory banks** —
  - Maintains `~/.hermes/plugin-data/agentmail/senders/<slug>/` with `PROFILE.md`, `THREADS.jsonl`, rich LLM-generated 1–3 paragraph `threads/<thread_id>.md` wrap-ups (triggered after a configurable idle window), `attachments/`, and `workspace/`.
  - Keeps normal email bodies inline (`<= 4,000` chars) and archives oversized bodies + attachments on disk with automatic **PDF/text extraction** (`pdftotext` with `pdfplumber` fallback to sibling `.extracted.txt` sidecars).
  - Follow-up turns in the same thread use a **compact 3-line header** instead of repeating the full rules block, automatically reinjecting full rules whenever a SHA-256 fingerprint of the active rules or trust tier changes.
- **Owner visibility & Kanban escalation** —
  - Mobile push (via Hermes's `push` adapter) and/or Discord alerts on thread start, quiet-window wrap-up, cold-call pauses, attachment ingestion, and escalations.
  - `agentmail_escalate_to_kanban` files a `triage` card into Hermes's `kanban.db` with autonomous post-approval execution instructions (while instructing the agent never to leak internal Kanban/card IDs to external senders).
- **Live-reloaded external guardrail framework** —
  - Ships in observation-friendly mode (`enabled: false`) with additive **memory provenance stamping** (`[From external email — <sender>]: ...`) and trust-aware prompt framing on by default.
  - Flip `trusted_guardrails.enabled: true` and/or `external_guardrails.enabled: true` in `config.yaml` at any time (hot-reloaded on file mtime) to enforce toolset/tool/MCP server blocks, path allow/block lists (with `{sender_workspace}` expansion), per-thread/hourly reply caps, pause switches, and an optional auxiliary-LLM `outbound_guardian` reviewer.

## Installation

Install directly with the Hermes CLI:

```bash
hermes plugins install https://github.com/emersonclaireiaquinto/hermes-agentmail
```

Or clone manually into `~/.hermes/plugins/agentmail`:

```bash
git clone https://github.com/emersonclaireiaquinto/hermes-agentmail ~/.hermes/plugins/agentmail
```

### Optional dependencies

- `websockets` — already bundled with Hermes Agent.
- PDF text extraction (optional): install `pdftotext` (`poppler-utils`) or `pdfplumber` in your Hermes Python environment for automatic `.extracted.txt` sidecars on incoming PDF attachments.

## Quick Start

### 1. Add your AgentMail API key to `~/.hermes/.env`

```dotenv
AGENTMAIL_API_KEY=am_us_...
```

> US keys (`am_us_...`) automatically use `api.agentmail.to` / `ws.agentmail.to`; EU keys (`am_eu_...`) automatically use `api.agentmail.eu` / `ws.agentmail.eu`.

### 2. Enable the plugin and configure `platforms.agentmail` in `~/.hermes/config.yaml`

```yaml
plugins:
  enabled:
    - agentmail
  entries:
    agentmail:
      # Required so wake_origin can inject email replies into originating sessions
      allow_gateway_injection: true

display:
  platforms:
    agentmail:
      show_reasoning: false
      tool_progress: "off"
      interim_assistant_messages: false
      long_running_notifications: false
      busy_ack_detail: false
      busy_steer_ack_enabled: false
      suppress_warning_notifications: true

platform_toolsets:
  agentmail:
    - agentmail
    - agentmail_bridge
    - browser
    - clarify
    - code_execution
    - context_engine
    - file
    - memory
    - session_search
    - skills
    - terminal
    - todo
    - vision
    - web

platforms:
  agentmail:
    enabled: true
    inbox_id: agent@agentmail.to          # Optional: auto-discovers first inbox if blank
    owner_name: Alex                      # Optional: your name in internal prompts/cards (default: "the owner")
    assistant_name: Hermes                # Optional: persona name for email sign-offs (default: "Hermes")
    owner_emails:
      - owner@example.com
    allow_admin_from:
      - owner@example.com
    full_access_senders: []
    trusted_senders:
      - alice@example.com                 # Also matches alice+bot@example.com via +tag inheritance
    require_authenticated_owner: true     # Enforce SPF/DKIM/DMARC check for owner_emails
    require_authenticated_trusted: true   # Downgrade unauthenticated trusted/full_access emails to unknown
    wake_origin_min_trust: unknown        # "unknown" | "trusted" | "full_access" | "disabled"
    allowed_senders: []                   # Empty = accept all non-blocked senders
    blocked_senders: []
    skip_automated_senders: true
    session_scope: thread                 # "thread" (recommended) or "sender"
    reply_all: false
    mark_handled_label: ""                # Optional AgentMail label added to handled messages

    # Guardrails for `trusted` senders (live-reloaded when config.yaml changes)
    trusted_guardrails:
      enabled: false
      blocked_toolsets: []
      allowed_toolsets: []
      blocked_tools: []
      blocked_mcp_servers: []
      blocked_paths: []
      allowed_paths: []
      max_replies_per_thread: 0
      max_replies_per_sender_per_hour: 0
      outbound_guardian: false
      external_prompt_framing: true
      stamp_memory_provenance: true

    # Guardrails for `unknown` senders (live-reloaded when config.yaml changes)
    external_guardrails:
      enabled: false
      blocked_toolsets: []
      allowed_toolsets: []
      blocked_tools: []
      blocked_mcp_servers: []
      blocked_paths: []
      allowed_paths: []
      max_replies_per_thread: 0
      max_replies_per_sender_per_hour: 0
      outbound_guardian: false
      paused_senders: []
      paused_threads: []
      pause_all_external: false
      external_prompt_framing: true
      stamp_memory_provenance: true

    # Passive owner notifications ("push", "discord", or both)
    visibility:
      targets:
        - push
      discord_channel_id: ""
      notify_on_thread_start: true
      notify_on_thread_stop: true
      thread_stop_idle_seconds: 900       # 15-minute quiet window before summarizing & wrapping up
      notify_owner_threads: false

    kanban_escalation:
      enabled: true
      notify_owner: true

    senders:
      enabled: true
      root_dir: ""                        # Defaults to ~/.hermes/plugin-data/agentmail/senders
      inject_max_threads: 5
      summarize_with_llm: true
      aliases: {}
```

### 3. Restart the Hermes gateway

```bash
hermes gateway restart
```

Look for `[AgentMail] Connected` and `[AgentMail] WebSocket subscribed to message.received` in `hermes logs`.

## Provided Tools

| Tool | Toolset | Purpose |
| --- | --- | --- |
| `agentmail_start_thread` | `agentmail` | Initiate a new outbound email thread (or fork an existing thread into a fresh topic/session), recording handoff context and `on_reply` routing (`auto`, `wake_origin`, `handle_in_email`). |
| `agentmail_reply_thread` | `agentmail` | Send an email reply into an existing AgentMail thread (supports attachments and optional `outbound_guardian` checks). Required for all external email replies. |
| `agentmail_read_thread` | `agentmail` | Fetch raw messages from any AgentMail thread on demand without bloating every turn's context. |
| `agentmail_sender_profile` | `agentmail` | Inspect, update, alias/merge per-sender `PROFILE.md` folders & workspaces, or list/unblock ignored senders. Trust upgrades are owner-only. |
| `agentmail_escalate_to_kanban` | `agentmail` | Queue an external request on Hermes's Kanban board in `triage` with autonomous execution instructions once approved. |
| `agentmail_ignore_email` | `agentmail_bridge` | Email-session-only tool to silence replies to spam, newsletters, or closing messages (with optional `block_sender: true`). |

## Guardrail Hardening Example

When you're ready to turn on hard enforcement for `unknown` senders while keeping `trusted` senders broader, edit `config.yaml` (no restart required):

```yaml
platforms:
  agentmail:
    wake_origin_min_trust: trusted
    external_guardrails:
      enabled: true
      blocked_toolsets: [terminal, code_execution, cronjob, delegation]
      blocked_tools: ["write_file", "patch", "execute_code"]
      blocked_mcp_servers: ["personal-email"]
      blocked_paths:
        - "~/.hermes/.env"
        - "~/.ssh"
        - "~/.aws"
      allowed_paths:
        - "{sender_workspace}"
      max_replies_per_thread: 10
      max_replies_per_sender_per_hour: 15
      outbound_guardian: true
```

`{sender_workspace}` automatically expands to that sender's own folder under `senders/<slug>/` plus any `linked_paths` recorded in their `PROFILE.md`.

## Data Layout

Runtime state lives under `~/.hermes/plugin-data/agentmail/` (outside the plugin code directory):

```text
~/.hermes/plugin-data/agentmail/
├── aliases.json                 # Email -> canonical sender slug overrides
├── contacted_senders.json       # Addresses the assistant has initiated contact with
├── ignored_senders.json         # Senders blocked via agentmail_ignore_email
├── outbound_threads.json        # Outbound/forked thread handoff & wake_origin metadata
├── thread_state.json            # Restart-proof prompt fingerprint + session_id state
└── senders/
    └── <slug>/
        ├── PROFILE.md           # Frontmatter (trust, emails, linked_paths) + durable notes
        ├── THREADS.jsonl        # Upserted per-thread summary index
        ├── threads/<tid>.md     # 1–3 paragraph wrap-up + related file pointers
        ├── attachments/<tid>/   # Archived inbound files + .extracted.txt PDF sidecars
        └── workspace/           # Optional per-sender project workspace
```

## License

MIT — see [LICENSE](LICENSE).
