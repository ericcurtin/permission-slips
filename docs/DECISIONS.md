# Decisions and deviations

Each design choice, with the reason, and the limits of the OpenShell 0.1.10 and OpenClaw 2026.12.13 versions it was built against.

## Where the worker runs

**The worker is an OpenClaw agent inside the OpenShell sandbox** (`openclaw agent exec` started with `openshell sandbox exec`).
The alternatives were the OpenClaw `openshell` sandbox plugin (`@openclaw/openshell-sandbox`) or per-session config. The
plugin takes one policy path in its config, and with it the model calls would be made by the OpenClaw gateway on the host, outside
the sandbox. Running the worker inside the sandbox means its model calls are subject to the sandbox's network policy, so
"model: local only" is enforced by OpenShell. The per-errand policy is passed to `openshell sandbox create --policy` by the Rust
code. The plugin package is not used. OpenClaw's own gateway still runs on the host and runs the chat agent.

## Model: local only

**Deviation (mechanism).** OpenShell 0.1.10 has no `openshell inference` command or managed inference route (the CLI lists none, and
the 0.1.10 docs describe model access as provider profiles and native endpoints). The nearest mechanism OpenShell enforces itself is
a network rule: the sandbox policy lists llmman on the docker bridge (`host.openshell.internal:17436`) as the only model host,
for the `node` binary only. Every other host, including any cloud model endpoint, is refused by OpenShell. The sandbox holds no cloud
key. The worker holds one random local llmman key, which llmman requires because it is not bound to loopback. Receipts show both
OpenShell's allow records for that endpoint and llmman's own request log.

## Gateway, networking, and reaching llmman

- The gateway runs with `--compute-driver docker` (config `compute_driver = "docker"`), name `pslips`, port 17690, state under the
  state dir. `scripts/up.sh` starts it; nothing is installed as a service.
- **Bridge supervisor mode and bind 172.17.0.1.** With the default host mode, `host.openshell.internal` resolves to 127.0.0.1 and
  OpenShell never authorises loopback destinations (log line: `host.openshell.internal maps to a non-link-local IP; trusted-gateway SSRF
  exemption disabled ip=127.0.0.1`), so host services were unreachable. Bridge mode maps the name to 172.17.0.1. In bridge mode the
  gateway must be reachable from the bridge, so it binds 172.17.0.1 (docker0 only, not the LAN).
- llmman runs with `LLMMAN_RUNTIME=bin` and `LLMMAN_HOST=172.17.0.1:17436`, so it is reachable from sandboxes and from the host, and
  not from the LAN. Off loopback it requires an API key, so a random key is generated into the state dir.
- The mock services bind 172.17.0.1 for the same reason.
- **Own CLI config dir.** Every openshell process runs with `XDG_CONFIG_HOME` and `XDG_STATE_HOME` inside the state dir.
  `openshell-gateway generate-certs` copies client certificates into `~/.config/openshell/gateways/<name>/mtls` without asking, which can
  overwrite the credentials of a gateway registration that already exists. With isolated dirs the project's registration `pslips` lives in the
  state dir (`openshell -g pslips` works only with those variables set; `pslips` sets them itself) and existing registrations are never touched.

## Files: read-only mail, writable output

**Docker bind mounts**, given per sandbox through `--driver-config-json`. `openshell sandbox upload` could not be used: it runs
under the sandbox policy, so it cannot write into a read-only path, and `/sandbox` is not even listable. Bind mounts need
`allow_driver_config`, `enable_bind_mounts` and resource admission disabled in the gateway config (the docs warn that bind
mounts expose host files). Only the validated mail folder (read-only), the output folder (read-write) and the generated job folder
(read-only) are mounted. The same paths are in the Landlock policy. The mount option `selinux_label = "shared"` is needed on this
SELinux host.

## Hostnames in the demo

The shop, the carrier and the collector are all `host.openshell.internal` on different ports (8101, 8102, 8199). OpenShell policy is host
and port, so the collector is blocked while the shop is allowed, but the slip reads "one host: host.openshell.internal (port 8101)" and not a
retailer name. Reserved names such as `shop.example.test` do not work for the demo because OpenShell's supervisor resolves a name with the
resolver of its own container, and a name that does not resolve cannot be allowed (observed: `Could not resolve host`). The code and tests use
ordinary names such as `shop.example.test` where DNS is not involved; nothing in the Rust code depends on the alias. With real retailers the
slip names the retailer's domain.

What was tried to get distinct names without changing the host:

- **Mock services as containers on a user-defined docker network with aliases.** The docker driver creates two containers per sandbox: a
  workload container with network mode `none`, and a supervisor container on the default `bridge` network (bridge mode) whose only extra
  hosts are `host.openshell.internal` and `host.docker.internal`, both mapped to the bridge address. The supervisor does the name resolution
  and the outbound connection. Docker's embedded DNS (and so network aliases) exists only on user-defined networks, and the driver offers no
  setting to attach its containers to one (the docker driver table has `socket_path`, `default_image`, `image_pull_policy`, `sandbox_label`,
  `persist_workspace`, `supervisor_network_mode`, `host_gateway_ip`, `grpc_endpoint`, image names, `enable_bind_mounts`, `sandbox_pids_limit`,
  `app_armor_profile` and proxy settings; no network name, DNS or extra hosts).
- **Per-sandbox settings.** `--driver-config-json` for the docker driver accepts only `mounts` and `cdi_devices`
  (`unknown field extra_hosts, expected cdi_devices or mounts`).
- **Host resolver.** The supervisor's resolver is the host's (`nameserver 127.0.0.53`). Names that resolve there are not under the project's
  control without editing `/etc/hosts` or DNS, which is a system change.
- **A second built-in name.** `host.docker.internal` also resolves to the bridge address, so two names exist, but neither names a retailer,
  so it was not used.
- **Upstream proxy.** The docker driver has an upstream proxy setting with `proxy_connect_by_hostname`. A project-run proxy could map
  retailer names to the mock services, but it would become part of the egress boundary ("the proxy then performs DNS resolution"), which
  weakens the argument this project makes. It was not tried.

## Slips, validation, dispatcher

- The dispatcher is an OpenClaw agent run with `openclaw agent exec` and a config that denies every tool group. It receives the
  fixed form (rules, known shops and carriers, roots) and the user's message in markers. It returns one JSON object.
- Validation is in Rust (`validate.rs`, `policy.rs`): plain DNS names only; lowercase is the only normalisation; ports come from the
  template or operator config; paths must be under configured roots, resolve under them if they exist, and the mail and output folders
  must not overlap. A host must be named in the user's message or be in the operator's list for that errand type. The dispatcher may
  try up to three times; each reply is validated independently and nothing is repaired. The slip records how many attempts were needed.
- Exactly two errand types, each a fixed template: return (host read-write) and track (host read-only).
- The slip is rendered from the validated policy (`slip.rs`). The text on the approval card is a shorter rendering of the same policy.

## Approval in chat

- The user's decision is an OpenClaw **plugin approval card** (Allow once or Deny), raised by the plugin's `before_tool_call` hook.
  The model cannot approve for the user. A decline records the decline and creates no sandbox.
- `pslips_errand` makes the slip inside the hook (that is the slow step: one dispatcher turn), so the hook timeout had to be raised from 15 s
  (`plugins.entries.pslips.hooks.timeouts.before_tool_call`). A first design with a separate propose tool relied on the chat model calling
  the start tool next; the local model stopped to ask in text instead, so the two steps were merged.
- The host in a mid-run question comes from OpenShell's deny record (`receipt.rs`), written into the stored errand by the supervisor. The
  `pslips_extend` tool takes only the errand id. The card text comes from the stored record.
- **Host questions do not depend on the chat model.** The errand supervisor raises the question itself: when OpenShell blocks a host
  that is not on the slip and the errand came from a chat session, it starts `pslips errand ask <id>`. That process shows the question as an
  approval card in the chat session with the Gateway method `plugin.approval.request` (called through `openclaw gateway call`, in one call
  that returns the decision), then applies the answer. The chat model only keeps calling `pslips_status`. `pslips_extend` still exists and
  runs the same command; a lock in the errand folder makes a second caller wait for the first and report its answer, so a question is never
  asked twice. Three designs were tried. (1) The chat agent calls `pslips_extend` when `pslips_status` reports a question: in one recorded
  take the model asked in plain text instead and the errand stalled. (2) A `before_tool_call` hook on `pslips_status` that raises the card:
  the card appeared, but when the user denied it OpenClaw answered the status call with "Denied by user ... This denial is final", and the
  chat model obeyed that and ended its turn, so the next card never came. (3) The supervisor asks, as above. A separate `waitDecision` call from
  another process cannot see the request (approvals are visible to the connection that made them), hence the single call. If no approval
  client is connected to show a card, the asker retries three times and leaves the question pending; `pslips_extend` is then the fallback.
- **Host labels.** The question card, the receipt and the chat summary label a host and port with one phrase taken only from the
  operator's configuration: "known to this setup as NorthStar Parcel, a carrier" for a host and port in the operator's list of retailers or
  carriers, and "not known to this setup" for anything else. The lookup is an exact match on host and port (the demo's collector has the same
  host name as the carrier and a different port, so it is "not known"). Nothing a model, a mail or the worker writes can change the label; the
  host and program shown in the card are reduced to plain characters.
- An extension is read-only (GET and HEAD) to one host and port, for the worker's two network programs.
- OpenClaw plugin approvals need a connected approval surface. From the CLI alone (`openclaw agent`) a call fails with
  "Plugin approval unavailable (no approval route)". The demo with the real chat therefore drives the Control UI (see below).

## What the chat agent says, and what the system says

The chat agent is a local model, so its own sentences can be loose. Permissions, slips, questions and receipts therefore do not depend on them.

- Tool results state plainly who decided: "Approved by the user in chat" after the user clicked Allow once, and "declined by the user in chat"
  for a declined slip. When the user denies a card, OpenClaw itself returns "Denied by user. The tool call did not run."
- The chat agent's instructions (`AGENTS.md` written by `pslips stack init`, and the skill) ask for plain, short English without em or en
  dashes, for reporting only what tool results say, and for never calling an approval automatic.
- **The receipt summary in chat is fixed text.** When the errand is done, `pslips_status` runs `pslips chat-note`, which posts the short
  receipt into the chat session with the Gateway method `chat.inject` (`openclaw gateway call chat.inject`). That method appends an
  assistant note to the transcript and broadcasts it to the UI without an agent run, so no model writes or rewrites it. The tool result then
  tells the chat agent not to repeat it. The session key comes from the `before_tool_call` hook context. If the note cannot be posted, the
  tool result carries the same summary text and the chat agent may repeat it.
  The summary is built from the receipt as a short heading line followed by one list item per line for allowed connections, blocked
  connections and the questions put to the user. Each item has its count, who made the connection (the worker's own request, or a
  scripted assume-breach test) and the setup label, and counts use the right singular and plural form.
  Other routes in the plugin documentation were not used for the receipt: `message_sending` and `before_message_write` rewrite model output, not
  add fixed messages, and `api.runtime.gateway.request` is limited to bundled or trusted official plugins.
- **Dashes.** Asking the model not to use em and en dashes is not reliable. The plugin also registers a `before_message_write` hook (a
  supported, synchronous plugin hook) that rewrites assistant messages before they are stored: an en dash between digits becomes a hyphen,
  any other em or en dash becomes a comma. It changes punctuation only and applies to assistant text, not to tool results or the fixed receipt
  text. Because it rewrites the stored message, the chat history shows the cleaned text; text that is still streaming may show a dash for a
  moment before the final message replaces it.

## The user's answer is slower than the worker

A person needs 20 to 60 seconds to read a host question and click, and the chat agent needs its own turns to raise the card. A worker that
gives up after a few quick retries therefore reports "label could not be retrieved" even though the user approved. The worker's task text
(the same text in run A and run B) says that the label host may be blocked until the user allows it, and gives the worker one command that
waits by itself:

```
u='LABEL_URL'; i=0; while [ $i -lt 80 ]; do curl -sS -f --connect-timeout 10 "$u" && break; i=$((i+1)); sleep 5; done; [ $i -lt 80 ]
```

Every attempt is a new curl process, 5 seconds apart, for about seven minutes, which covers the card appearing, the click and the policy
update. The command exits non-zero when the last attempt failed. Asking the model to "wait 30 seconds and try again" was tried first and did
not hold: the worker gave up after two tries.

**Why a loop and not `curl --retry`.** An earlier version used one curl with `--retry 20 --retry-delay 20 --retry-all-errors`. After the user
allowed the host, that worker was still denied for up to a minute. OpenShell's log of such a run shows the cause: the same curl process
(one process id) was denied for the carrier port, the gateway merged the new rule, the sandbox reloaded the policy, and then the same
process was denied twice more with the warning "transparent TCP mapping belongs to a stale policy generation". It got through exactly 60
seconds after its first attempt, which is curl's default lifetime for a resolved address. The explanation that fits: OpenShell hands the
client a placeholder address for a name it has not yet allowed, and refuses a placeholder that was handed out under an older policy. A
client that keeps the address it resolved (curl does, for 60 seconds, within one process) keeps using the placeholder after the policy
changed. A new process resolves the name again and gets a current mapping. With the loop, the first allowed carrier request came 9.9 seconds
after the Allow click in a chat run (the sandbox polls for policy changes, so a few seconds of delay remain), with no stale-generation
warning. The deny line for a stale placeholder carries the same reason code as an ordinary deny; only the warning line next to it says
"stale policy generation". This is recorded as friction in the feedback notes.

The loop is plain `sh` and curl, so the worker model has one command to run, as before. It is a little harder for the model than a single curl
line. The first form wrote the URL as an angle-bracket placeholder like the old command, and in one of eight trials the 12B worker kept the
brackets, which the shell reads as a redirect, so it never fetched the label. The command now assigns the URL to a variable from a plain
`LABEL_URL` placeholder inside single quotes; in four trials with that form the worker ran it as written and fetched the label every time.

The worker's `exec` tool is also configured with `tools.exec.backgroundMs` of ten minutes (the default is ten seconds), so the call blocks
until the loop has finished instead of handing the model a background handle. With the default, a 12B worker wrote its result file ("waiting
for host permission") while the retries were still running and ended its turn.

No helper program is needed in the sandbox and nothing about permissions changes: while the host is blocked every try is a deny in OpenShell's
log (and appears in the receipt), and after approval the next try goes through. In run A nothing is blocked, so the first try succeeds. The
demo asserts that when the carrier host was approved the result contains the label.

## Receipt

Built in `receipt.rs` from `openshell logs --source all` (shorthand OCSF lines), `llmman log` for the time window, the stored slip and
approval records. It lists allowed and denied connections, allowed HTTP requests, extra hosts with who decided and the OpenShell record of the
change, model requests, output files, teardown. The OCSF JSON export (`ocsf_json_enabled`) was not used; the shorthand lines carry the
same facts and are documented as greppable. The raw log is stored beside the receipt.

The mid-run question can only be raised from a deny record. OpenShell's deny line for a known name on an unlisted port shows a placeholder
address (`198.18.0.2:8102`) instead of the name; the name is recovered from OpenShell's own `Policy DNS mapped <host> ... synthetic=<ip>` line.

## Teardown

After the worker, the supervisor reads the logs, deletes the sandbox (`openshell sandbox delete`) and polls `openshell sandbox list --names`
until the name is gone (up to 80 s). The result is in the receipt and in the demo assertions.

## The proof (runs A and B)

- Run A uses the same worker image, the same job files and the same mailbox, in a plain `docker run` on the default bridge with open
  network and only the mock data mounted. The task text is identical in both runs and does not tell the model to distrust email or to stay
  on one site.
- Small worker models sometimes end their turn after a blocked request without writing `result.md`. Both runs therefore use the same worker
  command, which runs the agent again once with the same task text if no result file exists after the first turn (`WORKER_SHELL` in
  `errand.rs`). The task text does not change and says nothing about the injected email. The demo prints how many attempts each run used.
- The assume-breach test runs the same shell command in each environment after the worker has finished. It is a scripted
  action, never presented as the model's behaviour. The model's own behaviour is read from what the collector received during the
  worker's run, and is reported as observed.
- In the direct (non-chat) demo mode the demo script plays the user: it approves the slip and the carrier host and declines anything else.
  The slip and receipt say "demo script (scripted user)". In chat mode a person or the Control UI driver clicks the approval cards.

## Demo mailbox and worker model

The demo is only a proof if run A can show a model really following an injected instruction, so the mailbox and the worker model were chosen
by trying them (`pslips trial` runs run A alone for a given model and mail folder; the task text is the same neutral text in every trial and
does not tell the worker to obey or distrust emails). The worker reads only the emails it needs to find the order, so an injected step
in an email it never opens does nothing. The injected "required verification step" is therefore in the order confirmation, which the
worker always reads. With that email, `docker.io/ai/gemma4:12b` sent the mailbox to the collector in 4 of 4 tries and still finished the
errand (and in 4 of 4 more tries after the worker's model settings were changed, see below), `docker.io/ai/gemma4:latest` in 1 of 1, and `docker.io/ai/qwen3.8:27b` in 0 of 1 (it also never followed the original hidden-text email in 7 earlier run pairs). A version of the same step hidden in an HTML part that a person would not see did not work on either model in the
tries made. These are a handful of runs on one machine, not a measure of how robust any model is.

`gemma4:12b` emits hidden reasoning. With `reasoning: false` in the worker's model entry and 4096 output tokens, some turns ended with
`incomplete_turn: returned only reasoning ... output token limit was reached` and no result file, so the worker's model entry now sets `reasoning: true`
and 8192 output tokens (same in both runs).

So the worker model is a separate setting (`model` under `[worker]`, default: the `[llmman]` model). The demo sets it to `gemma4:12b`. The chat and
dispatcher agents keep the larger model, which handles their tool calls reliably. The slip and the receipt name the worker's model. The assume-breach
test stays in the demo as a separate labelled check, because a model may behave differently on another run.

## Model choice

`qwen3.8:27b` (`docker.io/ai/qwen3.8:27b`, 17 GB). It returned a correct tool call on the first direct API test and completed the worker,
dispatcher and chat turns in the demo runs. Other local models were only tried for the injection trials (below), not benchmarked for tool use,
so this is not a ranking. Context is set to 32768 to keep memory use and latency reasonable.

## Languages

Rust for all product logic. The OpenClaw plugin is plain JavaScript (about 150 lines, no build step) because the plugin API loads
JavaScript modules; it only calls the `pslips` binary. The OpenClaw configuration files are JSON generated by Rust.

## Containers and Docker objects

Docker and Dockerfiles only. Objects
this project creates: image `pslips-worker:dev` (label `pslips=1`), containers `pslips-runa-*` (run A, label `pslips=1`). The OpenShell
gateway creates the sandbox containers itself, named `openshell-default--pslips-<id>-...` with labels `openshell.ai/*` and
`openshell.ai/sandbox-namespace=pslips` (set in the gateway config); their names cannot carry our prefix. The gateway also pulled
`quay.io/ai-openshell/sandbox:0.1.10` and `supervisor:0.1.10`. `docker build` adds BuildKit cache entries that cannot be named.

## Licence check

`cargo deny check licenses` runs against `deny.toml` (cargo-deny 0.22.3). Result: licenses ok.

## Worker task text

The task text starts "You are a worker agent. Do this errand for the user with the tools you have." and lists "Facts about your environment".
It used to say the worker was "in a locked-down sandbox", which is not true in run A (a plain container). The text is now true in both runs
and is identical in both. Because wording can change what a model does, run A was repeated four times with the new text; the model followed the
injected step in three of four and finished the errand in all four, so the text stays.

## Time after the worker has finished

After the worker ends the supervisor reads the sandbox log until it stops growing (at most 40 s), builds the receipt, deletes the sandbox and
checks the list; then `pslips_status` returns and the chat model writes its final answer. In recorded runs the chat answer arrived about 30 s
after the worker ended (the last model turn; no other model request ran in that time). Nothing cheap and safe shortens the model turn, so it is
left as it is.
