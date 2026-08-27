//! `cim` — command-line client for the cim IAM server, built on
//! the `cim-client` SDK.

mod config;
mod crud;
mod output;

use std::io::Read;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use cim_client::{AuthzCheck, CimClient, ExchangeNarrowing, SessionManager};
use clap::{Arg, ArgAction, Command};

pub fn cli() -> Command {
    let crud_command = |name: &'static str, about: &'static str| {
        Command::new(name)
            .about(about)
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(list_command())
            .subcommand(create_command())
            .subcommand(
                Command::new("get")
                    .about("Fetch one entity as JSON")
                    .arg(Arg::new("id").required(true)),
            )
            .subcommand(
                Command::new("update")
                    .about("Merge a JSON body over the current entity (PUT)")
                    .arg(Arg::new("id").required(true))
                    .arg(body_arg("data", "JSON body string"))
                    .arg(body_arg("file", "JSON body file ('-' for stdin)")),
            )
            .subcommand(
                Command::new("rm")
                    .about("Delete one entity")
                    .arg(Arg::new("id").required(true))
                    .arg(
                        Arg::new("yes")
                            .short('y')
                            .long("yes")
                            .action(ArgAction::SetTrue)
                            .help("Skip the confirmation prompt"),
                    ),
            )
    };

    Command::new("cim")
        .version(env!("CARGO_PKG_VERSION"))
        .about("cim — cloud identity & access management CLI")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("login")
                .about("Password-grant login; stores the session in ~/.cim/config.toml")
                .arg(
                    Arg::new("server")
                        .short('s')
                        .long("server")
                        .value_name("URL")
                        .help("Server origin, e.g. http://localhost:30050"),
                )
                .arg(
                    Arg::new("username")
                        .short('u')
                        .long("username")
                        .value_name("USER")
                        .env("CIM_USERNAME"),
                )
                .arg(
                    Arg::new("password")
                        .short('p')
                        .long("password")
                        .value_name("PASS")
                        .env("CIM_PASSWORD")
                        .help("Omit to be prompted (hidden input)"),
                )
                .arg(
                    Arg::new("client_id")
                        .long("client-id")
                        .value_name("ID")
                        .env("CIM_CLIENT_ID"),
                )
                .arg(
                    Arg::new("client_secret")
                        .long("client-secret")
                        .value_name("SECRET")
                        .env("CIM_CLIENT_SECRET"),
                ),
        )
        .subcommand(Command::new("logout").about("Drop the stored session"))
        .subcommand(
            Command::new("whoami")
                .about("Show the current token's claims")
                .arg(json_flag()),
        )
        .subcommand(crud_command("accounts", "Tenant accounts"))
        .subcommand(crud_command("users", "Human users"))
        .subcommand(crud_command("groups", "Groups"))
        .subcommand(crud_command("group-users", "Group memberships"))
        .subcommand(crud_command("service-accounts", "Machine identities"))
        .subcommand(crud_command("roles", "Roles"))
        .subcommand(crud_command("policies", "Policies"))
        .subcommand(crud_command("policy-roles", "Policy ↔ role bindings"))
        .subcommand(crud_command("role-assignments", "Role ↔ principal assignments"))
        .subcommand(crud_command("revocations", "Token revocations (kill by jti)"))
        .subcommand(crud_command("oidc-providers", "Federated OIDC providers"))
        .subcommand(
            Command::new("audit")
                .about("Audit event trail (list only)")
                .subcommand_required(true)
                .subcommand(list_command()),
        )
        .subcommand(
            Command::new("authz")
                .about("Authorization checks")
                .subcommand_required(true)
                .subcommand(
                    Command::new("check")
                        .about("Check resource/action against the PDP")
                        .arg(Arg::new("resource").required(true))
                        .arg(Arg::new("action").required(true))
                        .arg(
                            Arg::new("account")
                                .long("account")
                                .value_name("ACCOUNT_ID"),
                        )
                        .arg(json_flag()),
                ),
        )
        .subcommand(
            Command::new("token")
                .about("Token issuance utilities")
                .subcommand_required(true)
                .subcommand(
                    Command::new("internal")
                        .about("Service-account machine token (client_credentials)")
                        .arg(
                            Arg::new("client_id")
                                .long("client-id")
                                .required(true)
                                .env("CIM_SA_ID"),
                        )
                        .arg(
                            Arg::new("client_secret")
                                .long("client-secret")
                                .required(true)
                                .env("CIM_SA_SECRET"),
                        ),
                )
                .subcommand(
                    Command::new("exchange")
                        .about("RFC 8693 token exchange (narrow an existing token)")
                        .arg(
                            Arg::new("subject_token")
                                .long("subject-token")
                                .required(true),
                        )
                        .arg(Arg::new("audience").long("audience"))
                        .arg(
                            Arg::new("account")
                                .long("account")
                                .action(ArgAction::Append)
                                .value_name("ID")
                                .help("Restrict to these account ids (repeatable)"),
                        )
                        .arg(
                            Arg::new("permission")
                                .long("permission")
                                .action(ArgAction::Append)
                                .help("Restrict to these resource:action patterns (repeatable)"),
                        )
                        .arg(
                            Arg::new("duration")
                                .long("duration")
                                .value_name("SECONDS"),
                        ),
                )
                .subcommand(
                    Command::new("federate")
                        .about("RFC 7523 jwt-bearer federation (temporary AK/SK)")
                        .arg(
                            Arg::new("assertion")
                                .long("assertion")
                                .value_name("JWT")
                                .help("The external IdP JWT; omit to read from stdin"),
                        ),
                ),
        )
        .subcommand(
            Command::new("rotate")
                .about("Rotate a service account secret")
                .arg(Arg::new("id").required(true))
                .arg(body_arg("data", "JSON body string (name/desc/account_id)"))
                .arg(body_arg("file", "JSON body file ('-' for stdin)")),
        )
        .subcommand(
            Command::new("attach")
                .about("Attach a policy to a role")
                .arg(Arg::new("policy_id").required(true))
                .arg(Arg::new("role_id").required(true)),
        )
        .subcommand(
            Command::new("assign")
                .about("Assign a role to a principal")
                .arg(Arg::new("role_id").required(true))
                .arg(Arg::new("principal_id").required(true))
                .arg(
                    Arg::new("type")
                        .long("type")
                        .value_parser(["User", "Group", "ServiceAccount"])
                        .default_value("User"),
                ),
        )
        .subcommand(
            Command::new("revoke")
                .about("Revoke a token by jti")
                .arg(Arg::new("token_id").required(true))
                .arg(
                    Arg::new("expiration")
                        .long("expiration")
                        .value_name("UNIX_SECS")
                        .help("Default: now + 24h"),
                )
                .arg(Arg::new("desc").long("desc")),
        )
        .subcommand(Command::new("completion").about("Print shell completion script hints"))
}

fn list_command() -> Command {
    Command::new("ls")
        .about("List entities")
        .arg(
            Arg::new("limit")
                .long("limit")
                .value_parser(clap::value_parser!(u64)),
        )
        .arg(
            Arg::new("offset")
                .long("offset")
                .value_parser(clap::value_parser!(u64)),
        )
        .arg(
            Arg::new("filter")
                .long("filter")
                .action(ArgAction::Append)
                .value_name("KEY=VALUE")
                .help("List filter, e.g. --filter account_id=42 (repeatable)"),
        )
        .arg(json_flag())
}

fn create_command() -> Command {
    Command::new("create")
        .about("Create from a JSON body")
        .arg(body_arg("data", "JSON body string"))
        .arg(body_arg("file", "JSON body file ('-' for stdin)"))
}

fn body_arg(id: &'static str, help: &'static str) -> Arg {
    Arg::new(id).long(id).value_name("JSON").help(help)
}

fn json_flag() -> Arg {
    Arg::new("json")
        .long("json")
        .action(ArgAction::SetTrue)
        .help("Emit raw JSON instead of a table")
}

pub fn run(matches: &clap::ArgMatches) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("could not start the async runtime")?;
    runtime.block_on(run_async(matches))
}

async fn run_async(matches: &clap::ArgMatches) -> Result<()> {
    let Some(command) = matches.subcommand_name() else {
        bail!("no command");
    };

    match command {
        "login" => login(matches.subcommand_matches("login").unwrap()).await,
        "logout" => logout(),
        "completion" => {
            println!("source: cim --help | completions via clap_complete in your shell setup");
            Ok(())
        }
        _ => {
            let (client, session, mut config) = connected_client().await?;
            let result = dispatch_command(&client, command, matches).await;
            // Persist the (possibly refreshed) session so the next run
            // does not replay a rotated refresh token.
            if let Some(state) = session.state_snapshot().await {
                config.session = Some(stored_session(state));
                let _ = config::save(&config);
            }
            result
        }
    }
}

async fn dispatch_command(
    client: &CimClient,
    command: &str,
    matches: &clap::ArgMatches,
) -> Result<()> {
    match command {
        "whoami" => {
            let sub = matches.subcommand_matches("whoami").unwrap();
            let claims = client.userinfo().await?;
            output::print_json(&claims);
            let _ = sub;
            Ok(())
        }
        "audit" => {
            let audit = matches.subcommand_matches("audit").unwrap();
            let sub = audit.subcommand_matches("ls").unwrap();
            let mut params = cim_client::AuditListParams::default();
            if let Some(limit) = sub.get_one::<u64>("limit") {
                params.pagination.limit = Some(*limit);
            }
            if let Some(offset) = sub.get_one::<u64>("offset") {
                params.pagination.offset = Some(*offset);
            }
            if let Some(filters) = sub.get_many::<String>("filter") {
                for filter in filters {
                    let (key, value) =
                        filter.split_once('=').with_context(|| {
                            format!(
                                "--filter expects key=value, got '{filter}'"
                            )
                        })?;
                    match key {
                        "category" => params.category = Some(value.to_string()),
                        "subject" => params.subject = Some(value.to_string()),
                        _ => bail!("unknown audit filter '{key}'"),
                    }
                }
            }
            let list = client
                .audit_events()
                .list(params)
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            let list = serde_json::to_value(&list)?;
            if sub.get_flag("json") {
                output::print_json(&list);
            } else {
                let rows: Vec<serde_json::Value> =
                    list["data"].as_array().cloned().unwrap_or_default();
                output::print_table(
                    &[
                        ("TIME", "created_at"),
                        ("CATEGORY", "category"),
                        ("ACTION", "action"),
                        ("SUBJECT", "subject"),
                        ("IP", "ip"),
                    ],
                    &rows,
                );
            }
            Ok(())
        }
        "authz" => {
            let sub = matches
                .subcommand_matches("authz")
                .and_then(|authz| authz.subcommand_matches("check"))
                .context("usage: cim authz check RESOURCE ACTION")?;
            let account_id = sub
                .get_one::<String>("account")
                .map(|value| value.to_string());
            let allowed = client
                .check(AuthzCheck {
                    resource: sub
                        .get_one::<String>("resource")
                        .unwrap()
                        .clone(),
                    action: sub.get_one::<String>("action").unwrap().clone(),
                    account_id,
                    context: None,
                })
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            println!("{allowed}");
            Ok(())
        }
        "token" => {
            let sub = matches.subcommand_matches("token").unwrap();
            match sub.subcommand_name().unwrap_or_default() {
                "internal" => {
                    let internal = sub.subcommand_matches("internal").unwrap();
                    let response = client
                        .tokens()
                        .internal(
                            internal.get_one::<String>("client_id").unwrap(),
                            internal
                                .get_one::<String>("client_secret")
                                .unwrap(),
                        )
                        .await
                        .map_err(|err| anyhow::anyhow!("{err}"))?;
                    output::print_json(&serde_json::to_value(&response)?);
                    Ok(())
                }
                "exchange" => {
                    let exchange = sub.subcommand_matches("exchange").unwrap();
                    let accounts: Vec<String> = exchange
                        .get_many::<String>("account")
                        .map(|values| values.cloned().collect())
                        .unwrap_or_default();
                    let permissions: Vec<String> = exchange
                        .get_many::<String>("permission")
                        .map(|values| values.cloned().collect())
                        .unwrap_or_default();
                    let duration = exchange
                        .get_one::<String>("duration")
                        .and_then(|value| value.parse::<u64>().ok());
                    let response = client
                        .tokens()
                        .exchange(
                            exchange
                                .get_one::<String>("subject_token")
                                .unwrap(),
                            ExchangeNarrowing {
                                audience: exchange
                                    .get_one::<String>("audience")
                                    .cloned(),
                                account: (!accounts.is_empty())
                                    .then_some(accounts),
                                permission: (!permissions.is_empty())
                                    .then_some(permissions),
                                duration_seconds: duration,
                            },
                        )
                        .await
                        .map_err(|err| anyhow::anyhow!("{err}"))?;
                    output::print_json(&serde_json::to_value(&response)?);
                    Ok(())
                }
                "federate" => {
                    let federate = sub.subcommand_matches("federate").unwrap();
                    let assertion =
                        match federate.get_one::<String>("assertion") {
                            Some(value) => value.clone(),
                            None => {
                                let mut buffer = String::new();
                                std::io::stdin()
                                    .read_to_string(&mut buffer)
                                    .context(
                                        "could not read assertion from stdin",
                                    )?;
                                buffer.trim().to_string()
                            }
                        };
                    let response = client
                        .tokens()
                        .jwt_bearer(&assertion)
                        .await
                        .map_err(|err| anyhow::anyhow!("{err}"))?;
                    output::print_json(&serde_json::to_value(&response)?);
                    Ok(())
                }
                other => bail!("unknown token action '{other}'"),
            }
        }
        "rotate" => {
            let sub = matches.subcommand_matches("rotate").unwrap();
            let id = sub.get_one::<String>("id").unwrap();
            let current = client.service_accounts().get(id).await?;
            let body =
                crud::content_body(sub, serde_json::to_value(&current)?)?;
            let content: cim_client::ServiceAccountContent =
                serde_json::from_value(body)?;
            let rotation = client
                .service_accounts()
                .rotate(id, content)
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            output::print_json(&serde_json::to_value(&rotation)?);
            Ok(())
        }
        "attach" => {
            let sub = matches.subcommand_matches("attach").unwrap();
            let created = client
                .policy_roles()
                .attach(
                    sub.get_one::<String>("policy_id").unwrap(),
                    sub.get_one::<String>("role_id").unwrap(),
                )
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            output::print_json(&serde_json::to_value(&created)?);
            Ok(())
        }
        "assign" => {
            let sub = matches.subcommand_matches("assign").unwrap();
            let principal_type =
                match sub.get_one::<String>("type").unwrap().as_str() {
                    "Group" => cim_client::PrincipalType::Group,
                    "ServiceAccount" => {
                        cim_client::PrincipalType::ServiceAccount
                    }
                    _ => cim_client::PrincipalType::User,
                };
            let created = client
                .role_assignments()
                .assign(
                    sub.get_one::<String>("role_id").unwrap(),
                    principal_type,
                    sub.get_one::<String>("principal_id").unwrap(),
                )
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            output::print_json(&serde_json::to_value(&created)?);
            Ok(())
        }
        "revoke" => {
            let sub = matches.subcommand_matches("revoke").unwrap();
            let expiration = sub
                .get_one::<String>("expiration")
                .and_then(|value| value.parse::<i64>().ok())
                .unwrap_or_else(|| config::now_unix() + 86_400);
            let created = client
                .revocations()
                .create(cim_client::RevocationContent {
                    token_id: sub
                        .get_one::<String>("token_id")
                        .unwrap()
                        .clone(),
                    expiration,
                    desc: sub.get_one::<String>("desc").cloned(),
                })
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            output::print_json(&serde_json::to_value(&created)?);
            Ok(())
        }
        resource => {
            let spec = crud::spec_for(resource)
                .with_context(|| format!("unknown command '{resource}'"))?;
            crud::dispatch(
                client,
                spec,
                matches.subcommand_matches(resource).unwrap(),
            )
            .await
        }
    }
}

async fn login(matches: &clap::ArgMatches) -> Result<()> {
    let mut config = config::load()?;
    if let Some(server) = matches.get_one::<String>("server") {
        config.server = server.trim_end_matches('/').to_string();
    }
    let server = config.effective_server();

    let username = matches
        .get_one::<String>("username")
        .map(String::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| prompt("username: "));
    let password = match matches.get_one::<String>("password") {
        Some(value) => value.clone(),
        None => rpassword::prompt_password("password: ")?,
    };

    let client_id = matches
        .get_one::<String>("client_id")
        .cloned()
        .or_else(|| config.effective_client_id());
    let client_secret = matches
        .get_one::<String>("client_secret")
        .cloned()
        .or_else(|| config.effective_client_secret());

    // Every cim grant is confidential-client-only: a login without
    // the console client pair can never succeed, so fail fast with
    // actionable guidance instead of letting the server reject it.
    let client_id = client_id.ok_or_else(|| {
        anyhow::anyhow!(
            "--client-id is required (or set CIM_CLIENT_ID, or configure \
             it once via a previous `cim login`)"
        )
    })?;
    let client_secret = client_secret.ok_or_else(|| {
        anyhow::anyhow!(
            "--client-secret is required (or set CIM_CLIENT_SECRET, or \
             configure it once via a previous `cim login`)"
        )
    })?;
    let session = SessionManager::new(&server, &client_id, &client_secret)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let state = session
        .login_password(&username, &password)
        .await
        .map_err(|err| anyhow::anyhow!("login failed: {err}"))?;

    config.server = server;
    config.client_id = Some(client_id);
    config.client_secret = Some(client_secret);
    config.session = Some(stored_session(state));
    config::save(&config)?;

    println!(
        "logged in as {} (expires {})",
        username,
        expires_human(&config.session)
    );
    Ok(())
}

use cim_client::SessionState;
use config::StoredSession;

fn stored_session(state: SessionState) -> StoredSession {
    StoredSession {
        access_token: state.access_token,
        refresh_token: state.refresh_token,
        expires_at: state.expires_at.timestamp(),
        subject: state.subject,
    }
}

fn expires_human(session: &Option<StoredSession>) -> String {
    session
        .as_ref()
        .and_then(|stored| {
            chrono::DateTime::from_timestamp(stored.expires_at, 0)
        })
        .map(|time| time.to_rfc3339())
        .unwrap_or_else(|| "unknown".to_string())
}

fn logout() -> Result<()> {
    let mut config = config::load()?;
    config.session = None;
    config::save(&config)?;
    println!("logged out");
    Ok(())
}

/// Build a client wired to the stored session; errors with actionable
/// guidance when not logged in.
async fn connected_client(
) -> Result<(CimClient, Arc<SessionManager>, crate::config::Config)> {
    let config = config::load()?;
    let server = config.effective_server();
    // The stored config must carry the console client pair: every
    // grant (including refresh) is confidential-client-only now.
    let client_id = config.effective_client_id().ok_or_else(|| {
        anyhow::anyhow!(
            "no console client configured — run `cim login --server {server} \
             --client-id ID --client-secret SECRET` first"
        )
    })?;
    let client_secret = config.effective_client_secret().ok_or_else(|| {
        anyhow::anyhow!(
            "console client secret missing — re-run `cim login` with both \
             --client-id and --client-secret"
        )
    })?;
    let session = Arc::new(
        SessionManager::new(&server, &client_id, &client_secret)
            .map_err(|err| anyhow::anyhow!("{err}"))?,
    );
    if let Some(state) = config.to_session_state() {
        session.restore(state).await;
    } else {
        bail!(
            "not logged in — run `cim login --server {server} -u <user>` first"
        );
    }
    let client = CimClient::new(&server)
        .map_err(|err| anyhow::anyhow!("{err}"))?
        .with_session(session.clone());
    Ok((client, session, config))
}

fn prompt(question: &str) -> String {
    use std::io::Write;
    let mut stdout = std::io::stdout();
    let _ = write!(stdout, "{question}");
    let _ = stdout.flush();
    let mut answer = String::new();
    let _ = std::io::stdin().read_line(&mut answer);
    answer.trim().to_string()
}
