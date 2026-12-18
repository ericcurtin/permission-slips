# Architecture

Permission Slips runs each errand in a fresh NVIDIA OpenShell sandbox. The permissions for that sandbox are written from
the user's request alone, before the worker reads any mail or web page. OpenShell, not the model, enforces them.

## Parts

| Part | Where it runs | Language | What it does |
|---|---|---|---|
| Chat agent `main` | OpenClaw gateway on the host | OpenClaw config | Talks to the user. Its only tools are `pslips_errand`, `pslips_status`, `pslips_extend`. |
| Plugin `pslips` | OpenClaw gateway process | JavaScript (plugin glue, about 150 lines) | Calls the `pslips` binary. Raises the slip approval card. Builds the approval text from the stored record. |
| Dispatcher agent | `openclaw agent exec`, started by the Rust binary | OpenClaw config | Sees only the user's message and a fixed form. No tools. Replies with one JSON object. |
| `pslips` binary | Host | Rust | Validation, policy templates, slip, sandbox lifecycle, receipt, mock services, stack and demo commands. |
| OpenShell gateway | Host, docker driver, name `pslips` | (OpenShell 0.1.10) | Creates sandboxes, enforces filesystem and network policy, records every allow and deny. |
| Sandbox | Docker container made by OpenShell from `pslips-worker` | | Holds the worker. |
| Worker agent | Inside the sandbox, `openclaw agent exec` | OpenClaw config | Reads the mail folder, calls the shop, writes `result.md`. |
| llmman | Host, bound to the docker bridge address only | (llmman 0.1.714) | Serves the local model. Its request log is the second record of inference. |
| Mock shop, carrier, collector | Host, docker bridge address only | Rust (`pslips mock`) | Fake services for the demo. The collector stands in for an attacker. |

## Flow

```mermaid
sequenceDiagram
    participant U as User (OpenClaw chat)
    participant C as Chat agent
    participant P as Plugin + pslips (Rust)
    participant D as Dispatcher agent
    participant G as OpenShell gateway
    participant S as Sandbox (worker agent)
    participant L as llmman (local model)
    U->>C: "start a return for the sweater I ordered last week"
    C->>P: pslips_errand(message)
    P->>D: form + message only
    D-->>P: {"errand","host","mail_folder","out_folder"}
    P->>P: validate every value, render slip from the policy
    P-->>U: approval card with the slip (Allow once / Deny)
    U->>P: Allow once
    P->>G: create sandbox from the policy, mounts: mail ro, output rw
    G->>S: start worker
    S->>L: model calls, allowed by the policy's one model rule
    S->>G: every other connection is checked (allow or deny, logged)
    G-->>P: deny record for a host that is not on the slip
    P-->>U: approval card "may I also reach this host?" (host from OpenShell's record, label from the operator's list)
    U->>P: Allow once
    P->>G: policy update (network only), sandbox keeps running
    S-->>P: result.md in the output folder
    P->>G: read logs, delete sandbox, check it is gone
    P-->>U: result and receipt
```

The host question is raised by the errand supervisor (`pslips errand ask`) as a Gateway plugin approval in the chat session, not by the chat model; the chat agent only polls `pslips_status`.

Declining the slip stops at the approval card: no sandbox is created. Declining the host question leaves the host blocked.

## What is decided where

- **Permissions come from the user's words.** The only inputs to the dispatcher are the user's message and the fixed form
  (known shops and carriers, mail and output roots). It has no tool, so it cannot read mail, files or the web.
- **A model may fill only hostnames and paths.** `src/validate.rs` and `src/policy.rs` reject wildcards, IP literals, ports,
  paths outside the configured roots, symlink escapes, overlapping folders and unknown fields. A host must be named by the
  user or be in the configured list. Rejected values are never repaired.
- **The slip is not written by a model.** `src/slip.rs` renders it from the validated policy.
- **OpenShell enforces.** The policy file (`Policy::to_openshell_yaml`) lists Landlock paths and network rules. The docker
  driver adds bind mounts (mail read-only, output read-write). Network rules can change while the sandbox runs; filesystem rules cannot.
- **Model: local only is a network rule.** The sandbox holds no cloud key. The only model host in its policy is llmman at
  `host.openshell.internal:17436`, which is the docker bridge address. OpenShell 0.1.10 has no inference routing command,
  so this is the nearest mechanism OpenShell itself enforces (see DECISIONS.md).
- **The host in a mid-run question comes from OpenShell.** `src/receipt.rs` parses the deny line and resolves OpenShell's
  placeholder address back to the name from OpenShell's own `Policy DNS mapped` line.
- **Hosts are labelled from the operator's list.** The question card, the receipt and the chat summary say "known to this setup as <name>, a retailer or carrier" for an exact host and port in the configured lists, and "not known to this setup" for anything else. `Config::host_label` is the only source of that phrase.
- **The receipt comes from logs.** OpenShell's sandbox log and llmman's request log, plus the stored slip and approvals. Denied connections are counted apart: the worker's own to a host not known to this setup, the worker's own to a known host before the user allowed it, and the scripted assume-breach tests. The summary posted in chat is fixed text with one line per connection group (count, who, setup label), built by `receipt::render_short`.

## State on disk (the state dir from the configuration, outside the repo)

```
state/pslips.toml            configuration
state/gateway/               OpenShell gateway config, TLS material, database
state/xdg-config, xdg-state  the openshell CLI's config and state (so existing registrations are never touched)
state/errands/<id>/          errand.json, policy.yaml, job/ (worker config and task), worker logs
state/out/<id>/              output folder: result.md, receipt.md, receipt.json, slip.txt, raw logs
state/mailroot/inbox/        the demo mailbox (copied from demo/mailbox)
state/run/                   pid files
state/logs/                  service logs
```

## Ports (all on the docker bridge address 172.17.0.1 unless noted)

| Port | Service |
|---|---|
| 17690 | OpenShell gateway (mTLS) |
| 17436 | llmman (API key required) |
| 8101, 8102, 8199 | mock shop, carrier, collector |
| 127.0.0.1:18790 | OpenClaw gateway and Control UI |
