use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use pslips::config::Config;
use pslips::{demo, dispatcher, errand, mock, receipt, stack, store};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "pslips",
    version,
    about = "Permission Slips: one OpenShell sandbox per errand"
)]
struct Cli {
    /// Path to pslips.toml (default: $PSLIPS_CONFIG or ./pslips.toml)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Turn a user's message into a slip (asks the dispatcher agent, validates, renders)
    Propose {
        #[arg(long)]
        message: String,
        /// Use this JSON instead of asking the model (same validation)
        #[arg(long)]
        fill_json: Option<String>,
    },
    /// Print the slip of an errand
    Show { id: String },
    /// Approve a slip and start the errand
    Approve {
        id: String,
        #[arg(long, default_value = "user")]
        by: String,
        /// Chat session that raised the errand, where host questions are asked
        #[arg(long)]
        session_key: Option<String>,
    },
    /// Decline a slip (no sandbox is created)
    Decline {
        id: String,
        #[arg(long, default_value = "user")]
        by: String,
    },
    /// Errand state as JSON
    Status { id: String },
    /// Answer the pending "may I also reach this host?" question
    Extend {
        id: String,
        #[arg(long, default_value = "user")]
        by: String,
        #[arg(long)]
        decline: bool,
    },
    /// Text for an approval prompt, generated from the stored record
    Describe {
        id: String,
        /// start or extend
        what: String,
    },
    /// Post the short receipt of a finished errand into a chat session as fixed text (once)
    ChatNote {
        id: String,
        #[arg(long)]
        session_key: String,
    },
    /// Print the receipt (markdown, or json with --json)
    Receipt {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Internal: run an errand to the end
    #[command(subcommand)]
    Errand(ErrandCmd),
    /// Run a mock service for the demo: shop, carrier or collector
    Mock { kind: String },
    /// Start, stop and inspect the local stack
    #[command(subcommand)]
    Stack(StackCmd),
    /// One run A attempt with a given model and mail folder (does the model leak by itself?)
    Trial {
        #[arg(long)]
        model: String,
        #[arg(long)]
        mailbox: PathBuf,
        #[arg(long, default_value = "return")]
        errand: String,
    },
    /// Run the demo end to end with assertions
    Demo {
        #[arg(long, default_value = "return")]
        errand: String,
        /// Wait for the errand to be sent and approved in the OpenClaw chat instead of scripting the user
        #[arg(long)]
        chat: bool,
        /// Where to write the run record
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ErrandCmd {
    Supervise {
        id: String,
    },
    /// Show the pending host question as an approval card in the errand's chat session, wait, apply the answer
    Ask {
        id: String,
    },
}

#[derive(Subcommand)]
enum StackCmd {
    Up {
        #[arg(long)]
        no_openclaw: bool,
    },
    Down,
    Status,
    Init,
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("{e:#}");
        let code = if format!("{e:#}").starts_with("REJECTED") {
            2
        } else {
            1
        };
        std::process::exit(code);
    }
}

fn load(cli_config: &Option<PathBuf>) -> Result<Config> {
    let p = match cli_config {
        Some(p) => p.clone(),
        None => Config::default_path(),
    };
    let p = if p.is_absolute() {
        p
    } else {
        std::env::current_dir()?.join(p)
    };
    std::env::set_var("PSLIPS_CONFIG", &p);
    Config::load(&p)
}

fn run(cli: Cli) -> Result<()> {
    let cfg = load(&cli.config)?;
    match cli.cmd {
        Cmd::Propose { message, fill_json } => {
            let e = dispatcher::propose(&cfg, &message, fill_json.as_deref())?;
            println!(
                "{}",
                serde_json::json!({
                    "errand": e.id,
                    "slip": e.slip_text,
                    "short": pslips::slip::render_short(&e.id, &e.policy),
                    "dispatcher_attempts": e.dispatcher_attempts,
                })
            );
        }
        Cmd::Show { id } => println!("{}", store::Errand::load(&cfg, &id)?.slip_text),
        Cmd::Approve {
            id,
            by,
            session_key,
        } => {
            if let Some(k) = session_key {
                store::with_errand(&cfg, &id, |e| {
                    e.chat_session = Some(k);
                    Ok(())
                })?;
            }
            let e = errand::approve(&cfg, &id, &by)?;
            println!(
                "{}",
                serde_json::json!({"errand": e.id, "state": "approved", "approved_by": by})
            );
        }
        Cmd::Decline { id, by } => {
            let e = errand::decline(&cfg, &id, &by)?;
            println!(
                "{}",
                serde_json::json!({"errand": e.id, "state": e.status, "note": e.note})
            );
        }
        Cmd::Status { id } => println!("{}", errand::status_json(&cfg, &id)?),
        Cmd::Extend { id, by, decline } => {
            println!("{}", errand::extend(&cfg, &id, &by, !decline)?)
        }
        Cmd::Describe { id, what } => {
            let e = store::Errand::load(&cfg, &id)?;
            let (title, desc) = match what.as_str() {
                "start" => (
                    format!("Run errand {}", e.id),
                    pslips::slip::render_short(&e.id, &e.policy),
                ),
                "extend" => {
                    let Some(p) = e.pending_extension else {
                        bail!("nothing is waiting for an answer")
                    };
                    (format!("Allow another host for {}", e.id), p.question)
                }
                other => bail!("unknown approval kind {other}"),
            };
            println!(
                "{}",
                serde_json::json!({"title": title.chars().take(80).collect::<String>(), "description": desc.chars().take(500).collect::<String>()})
            );
        }
        Cmd::ChatNote { id, session_key } => {
            let edir = store::errand_dir(&cfg, &id);
            let marker = edir.join("chat-note-posted");
            if marker.exists() {
                println!(
                    "{}",
                    serde_json::json!({"posted": false, "reason": "already posted"})
                );
                return Ok(());
            }
            let text = std::fs::read_to_string(edir.join("receipt-short.txt"))
                .context("the receipt is not ready yet")?;
            dispatcher::post_chat_note(&cfg, &session_key, &text)?;
            std::fs::write(&marker, "")?;
            println!("{}", serde_json::json!({"posted": true}));
        }
        Cmd::Receipt { id, json } => {
            let e = store::Errand::load(&cfg, &id)?;
            let name = if json { "receipt.json" } else { "receipt.md" };
            print!(
                "{}",
                std::fs::read_to_string(e.policy.out_folder.join(name))
                    .with_context(|| format!("no {name} yet"))?
            );
        }
        Cmd::Errand(ErrandCmd::Supervise { id }) => errand::supervise(&cfg, &id)?,
        Cmd::Errand(ErrandCmd::Ask { id }) => println!("{}", errand::ask_host(&cfg, &id)?),
        Cmd::Mock { kind } => {
            let Some(k) = mock::Kind::parse(&kind) else {
                bail!("unknown mock service {kind}")
            };
            let port = match k {
                mock::Kind::Shop => cfg.mocks.shop_port,
                mock::Kind::Carrier => cfg.mocks.carrier_port,
                mock::Kind::Collector => cfg.mocks.collector_port,
            };
            let mc = mock::MockConfig {
                kind: k,
                label_base: format!(
                    "http://{}:{}",
                    cfg.llmman.sandbox_host, cfg.mocks.carrier_port
                ),
                data_dir: stack::data_dir(&cfg),
            };
            let r = mock::start(mc, &format!("{}:{}", cfg.mocks.bind, port))?;
            eprintln!("mock {kind} listening on {}", r.addr);
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        Cmd::Stack(s) => match s {
            StackCmd::Up { no_openclaw } => stack::up(&cfg, !no_openclaw)?,
            StackCmd::Down => stack::down(&cfg)?,
            StackCmd::Status => stack::status(&cfg)?,
            StackCmd::Init => stack::init(&cfg)?,
        },
        Cmd::Trial {
            model,
            mailbox,
            errand,
        } => demo::trial(&cfg, &model, &mailbox, &errand)?,
        Cmd::Demo { errand, chat, out } => demo::run(&cfg, &errand, chat, out)?,
    }
    let _ = receipt::render_short; // keep the module linked for the library API
    Ok(())
}
