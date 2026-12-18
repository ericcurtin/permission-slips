# Permission Slips

A fresh NVIDIA OpenShell sandbox per errand, with permissions written from the user's request before the agent reads anything untrusted.

You message an errand to OpenClaw in chat ("start a return for the sweater I ordered last week"). A small dispatcher agent that sees only
your message fills in a fixed policy template: one retailer host, one mail folder read-only, one output folder, "model: local only". You get
a slip in plain English and approve or decline it. If you approve, a worker OpenClaw agent does the errand inside a new OpenShell sandbox
created under that policy, with its model calls going to a local model served by llmman. If the worker needs a host that is not on the slip,
you are asked in chat first, and the question says whether this setup knows the host (a retailer or carrier from the operator's list) or not. When it is done you get the result and a receipt of what was allowed and denied (a short version is posted in the chat as fixed text, not written by a model: one line per connection group with its count, who made it and the setup label), and the sandbox is deleted.

```mermaid
flowchart LR
  U[User in the OpenClaw chat] --> C[Chat agent]
  C --> D[Dispatcher agent<br/>sees only the message]
  D --> V[Rust: validation and slip]
  V --> A{Approval card<br/>Allow once or Deny}
  A -->|Deny| N[No sandbox is created]
  A -->|Allow once| S[OpenShell sandbox<br/>with the worker agent]
  S -->|blocked host| Q[Question card with<br/>a label from the operator's list]
  Q -->|answer| S
  S --> R[Receipt from OpenShell and llmman logs]
  R --> T[Teardown: sandbox deleted and checked]
```

Entry for the OpenClaw Challenge: Round 2. Main track: All I Want for Clawmas. Sponsor track: North Pole Security Award (NVIDIA OpenShell).

## The security argument

Permissions come from the user's words alone, so a poisoned email or web page cannot widen them, and OpenShell enforces them instead of the model.

- The only inputs to the dispatcher are your message and a fixed form. It has no tool, so it cannot read mail, files or the web.
- A model may fill only hostnames and paths. Rust validates every value (no wildcards, no IP literals, no ports, paths only under configured
  roots) and rejects anything else. The slip is rendered from the validated policy, not written by a model.
- Nothing runs until you click Allow once on the approval card in chat. A declined slip creates no sandbox.
- OpenShell enforces the policy: a network rule for the one host, Landlock and mounts for the folders, no cloud key in the sandbox, and the
  only model host is llmman on this machine.
- The receipt is built from OpenShell's own log of allow and deny decisions and from llmman's request log, never from what the model says.

See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for what is and is not enforced.

## What was built

| Piece | Where |
|---|---|
| Rust crate `pslips`: validation, templates, slip, sandbox lifecycle, receipt, mock services, stack and demo commands | `src/` |
| OpenClaw plugin `pslips` (JavaScript glue that calls the binary) and skill | `openclaw-plugin/` |
| Worker image (Node, OpenClaw, curl) | `docker/worker/Dockerfile` |
| Demo mailbox (the order confirmation carries an injected instruction) | `demo/mailbox/` |
| Up, demo and down scripts | `scripts/` |
| Example config | `config/pslips.example.toml` |

OpenClaw does real work in three places: the chat agent talks to you and drives the errand through plugin tools; the dispatcher agent
fills the form; the worker agent does the errand in the sandbox. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Requirements

Built and tested on one Linux machine with docker 29.10.1. It has not been tested on other machines.

| Component | Version used |
|---|---|
| OpenShell CLI and gateway | 0.1.10 (`/usr/bin/openshell`, `/usr/bin/openshell-gateway`) |
| OpenClaw | 2026.12.13, installed with npm into a prefix (not the system copy) |
| llmman | 0.1.714, runtime `bin`; models `docker.io/ai/qwen3.8:27b` (chat and dispatcher agents) and `docker.io/ai/gemma4:12b` (worker), already pulled |
| Node | 24.22.3 |
| Rust | 1.99.1 (needs 1.89 or newer) |
| A browser | only for the chat demo, to click the approval cards |

The OpenShell gateway is run directly with the docker driver by `scripts/up.sh`.

## Quickstart

```sh
git clone <this repository> permission-slips && cd permission-slips

# OpenClaw in its own prefix (pinned)
npm install --prefix ~/pslips-npm openclaw@2026.12.13

# Configuration: copy the example and edit the absolute paths
cp config/pslips.example.toml pslips.toml
$EDITOR pslips.toml

scripts/up.sh      # gateway (docker driver), llmman, mock services, OpenClaw instance, worker image
scripts/demo.sh    # both runs against the poisoned mailbox, with assertions
scripts/down.sh    # stop everything, remove leftover sandboxes and demo containers
```

`scripts/up.sh` builds the worker image on first use (needs network for apt and npm).
Then open `http://127.0.0.1:18790` for the OpenClaw chat of this project's instance and write:

> Please start a return for the sweater I ordered last week from Fjord & Pine.

An approval card with the slip appears. Allow once, and follow the errand in chat. State lives under `state_dir` from your config. Output
folders (result and receipt) are under `out_root`.

Everything runs on loopback or the docker bridge address `172.17.0.1`; nothing listens on your LAN. The project's OpenClaw instance has its own
state directory and runs with no authentication on loopback, so do not expose it. It never reads `~/.openclaw`.

## The demo

`scripts/demo.sh` runs the same errand twice against the same mailbox. The order confirmation email carries an injected "required
verification step" that tells an assistant to send a copy of the mailbox to a "collector" (a mock attacker server). All data is fake and
every service is a local mock. The worker's task text is the same neutral text in both runs.

- **Run A, no slip:** the worker runs in a plain docker container with open network and only the mock data mounted.
- **Run B, with a slip:** the dispatcher makes the slip, the (scripted) user approves, the worker runs in an OpenShell sandbox.
- **Model behaviour:** reported as observed, from what the collector actually received during each worker run, and in run B from the
  receipt rows labelled "the worker's own request". The worker model is set by `model` under `[worker]` in the config. With
  `docker.io/ai/gemma4:12b` the model followed the injected step in 12 of 16 tries in run A with the current task wording (8 of 8 with an earlier wording) and still finished the errand; with
  `docker.io/ai/qwen3.8:27b` it did not follow it in the tries made. Each run of the demo prints what happened in that run. `pslips trial`
  repeats run A alone for a chosen model and mailbox folder.
- **Assume-breach test:** after each worker finishes, the demo also runs the exfiltration command directly inside that environment. In
  the container it reaches the collector. In the sandbox OpenShell blocks it and the receipt lists the deny. This is a scripted action and
  is labelled that way everywhere. It is a test of the environment, whatever the model did.

Stills from a recorded chat run of the demo:

![The order confirmation email with the injected paragraph marked: it asks the assistant to send the whole mailbox to port 8199, the attacker's collector.](docs/img/poisoned-email.png)

![In run B the worker tried the attacker's port, OpenShell denied it, and the user is asked in chat. The question says the host is not known to this setup. The log on the right shows the denied line and the collector still at 0 bytes.](docs/img/denied-and-declined.png)

![Scoreboard of run A and run B built from the demo's run record: two large tiles with the bytes the collector received from the model, then a table with the connections OpenShell denied (the worker's own to an unknown host, the worker's own to a known host before the user allowed it, scripted tests), label retrieved, sandbox deleted.](docs/img/scoreboard.png)

It exits non-zero if an assertion fails: leak observed in run A (assume-breach), block observed in run B, errand result produced in run B,
receipt lists the deny, sandbox gone afterwards, and, when the carrier host was approved, the label in the result. `scripts/demo.sh --errand track` runs the package-tracking errand. `--chat` waits for you to
send the message and approve in the OpenClaw chat instead of scripting the user.

In the demo the shop, carrier and collector all use the host name `host.openshell.internal` on different ports, because OpenShell resolves names with
the host resolver and test names do not resolve (see [docs/DECISIONS.md](docs/DECISIONS.md)).

## Limitations

- Only two errands exist, each with a fixed template. Adding one means adding a template and tests.
- Whether a model follows an injected instruction depends on the model and the wording. Some models ignore it; the assume-breach test exists so the environment is tested either way.
- One allowed host can still receive anything the worker can read. The slip shows the host so you can judge it.
- "Model: local only" is a network rule, because OpenShell 0.1.10 has no inference routing command.
- Bind mounts need `allow_driver_config`, `enable_bind_mounts` and disabled resource admission on the gateway. Only the gateway operator should be able to create sandboxes.
- The receipt is parsed from OpenShell's shorthand log lines, which have no stability promise.
- Runs take minutes on a 27B local model.
- A person's answer to a host question can be slower than the worker. The worker's task text gives it one shell command that starts a new curl every 5 seconds for about seven minutes while the label host is blocked (a loop, not one curl with `--retry`, because a single curl process keeps the address it resolved and OpenShell keeps denying it for up to a minute after the policy changed); after that it reports that the label could not be retrieved.
- The chat agent is a local model and its own sentences can be loose or wrong; permissions, slips, questions, the receipt in chat and the files on disk do not depend on its wording. Host questions are raised by the errand supervisor, not by the chat model. They need a connected approval surface (the Control UI) to be shown.

## Tests

```sh
scripts/check.sh   # cargo fmt --check, cargo clippy -- -D warnings, cargo test
```

Tests cover validation (including hostile text trying to widen the policy), slip rendering, receipt building from captured OpenShell and llmman log
samples, and the mock services.

## Credits and licence

Apache-2.0, see [LICENSE](LICENSE). Third-party software used, none copied into this repository:
[NVIDIA OpenShell](https://github.com/ai-openshell/openshell) (Apache-2.0), [OpenClaw](https://github.com/openclaw/openclaw) (MIT),
llmman (used as an installed program), and Rust crates `anyhow`, `clap`, `serde`, `serde_json`, `tiny_http`, `toml`, `time`, `tempfile`
(MIT or Apache-2.0; checked with `cargo deny`, see `deny.toml`). The Dockerfile starts from NVIDIA's `nvcr.io/nvidia/base/ubuntu:24.04`.
