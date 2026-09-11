//! JSON-driven CRUD dispatch shared by every resource subcommand.
//!
//! `create`/`update` take a full content document (kubectl-style):
//! `--data '{…}'`, `--file body.json`, or `--file -` for stdin. `update`
//! merges over the current entity so callers send only what changes.
//! `ls` prints a table (or `--json`), `get` prints the entity as JSON.

use std::io::Read;

use anyhow::{bail, Context, Result};
use clap::ArgMatches;
use serde::de::DeserializeOwned;
use std::future::Future;
use std::pin::Pin;

use serde::Serialize;
use serde_json::{json, Value};

use cim_client::CimClient;

use crate::output::{print_json, print_table};

/// Extract the JSON body from --data / --file / stdin, merged over `base`.
pub fn content_body(matches: &ArgMatches, base: Value) -> Result<Value> {
    let data = matches.get_one::<String>("data");
    let file = matches.get_one::<String>("file");
    if data.is_some() == file.is_some() {
        bail!("pass exactly one of --data '<json>' or --file <path|->");
    }
    let raw = if let Some(data) = data {
        data.clone()
    } else {
        let path = file.context("file path")?;
        if path == "-" {
            let mut buffer = String::new();
            std::io::stdin()
                .read_to_string(&mut buffer)
                .context("could not read stdin")?;
            buffer
        } else {
            std::fs::read_to_string(path)
                .with_context(|| format!("could not read {path}"))?
        }
    };
    let parsed: Value =
        serde_json::from_str(&raw).context("body is not valid JSON")?;
    merge_objects(base, parsed)
}

fn merge_objects(mut base: Value, overlay: Value) -> Result<Value> {
    match (&mut base, overlay) {
        (Value::Object(target), Value::Object(source)) => {
            for (key, value) in source {
                target.insert(key, value);
            }
            Ok(base)
        }
        _ => bail!("request body must be a JSON object"),
    }
}

/// Apply `--filter key=value` pairs onto a list-params struct via its
/// JSON representation. Unknown keys are dropped by serde; the common
/// filters (id/name/account_id/…) map straight onto param fields.
fn apply_filters<P: Serialize + DeserializeOwned>(
    matches: &ArgMatches,
    params: &mut P,
) -> Result<()> {
    let Some(filters) = matches.get_many::<String>("filter") else {
        return Ok(());
    };
    let mut value = serde_json::to_value(&*params)?;
    for filter in filters {
        let (key, val) = filter.split_once('=').with_context(|| {
            format!("--filter expects key=value, got '{filter}'")
        })?;
        value[key] = Value::String(val.to_string());
    }
    *params = serde_json::from_value(value)?;
    Ok(())
}

/// Async fn-pointer aliases for the dispatch table (HRTB over the
/// borrowed client keeps every row the same shape).
type ListFn = for<'c> fn(
    &'c CimClient,
    &'c ArgMatches,
) -> Pin<Box<dyn Future<Output = Result<Value>> + 'c>>;
type GetFn = for<'c> fn(
    &'c CimClient,
    &'c str,
) -> Pin<Box<dyn Future<Output = Result<Value>> + 'c>>;
type CreateFn = for<'c> fn(
    &'c CimClient,
    Value,
)
    -> Pin<Box<dyn Future<Output = Result<Value>> + 'c>>;
type UpdateFn = for<'c> fn(
    &'c CimClient,
    &'c str,
    Value,
) -> Pin<Box<dyn Future<Output = Result<()>> + 'c>>;
type RemoveFn = for<'c> fn(
    &'c CimClient,
    &'c str,
) -> Pin<Box<dyn Future<Output = Result<()>> + 'c>>;

/// The per-resource dispatch row; built by [`crud!`]. `update` is
/// `None` for resources whose PUT deviates from plain replace —
/// service accounts (PUT rotates the secret; use `cim rotate`).
pub struct CrudSpec {
    pub resource: &'static str,
    /// Table columns: (header, JSON key).
    pub columns: &'static [(&'static str, &'static str)],
    pub list: ListFn,
    pub get: GetFn,
    pub create: CreateFn,
    pub update: Option<UpdateFn>,
    pub remove: RemoveFn,
}

macro_rules! crud {
    // Standard resource: PUT-replace update available.
    ($spec:ident, $resource:literal, $handle:ident, $content:ty, $params:ty, $columns:expr) => {
        crud!(@row $spec, $resource, $handle, $content, $params, $columns,
              Some(|client, id, body| {
                  Box::pin(async move {
                      let content: $content = serde_json::from_value(body)?;
                      client.$handle().update(id, content).await?;
                      Ok(())
                  })
              }));
    };
    // Service accounts: no non-rotating update exists server-side.
    ($spec:ident, $resource:literal, $handle:ident, $content:ty, $params:ty, $columns:expr, no_update) => {
        crud!(@row $spec, $resource, $handle, $content, $params, $columns,
              None);
    };
    (@row $spec:ident, $resource:literal, $handle:ident, $content:ty, $params:ty, $columns:expr, $update:expr) => {
        pub const $spec: CrudSpec = CrudSpec {
            resource: $resource,
            columns: $columns,
            update: $update,
            list: |client, matches| {
                Box::pin(async move {
                    let mut params: $params = Default::default();
                    if let Some(limit) = matches.get_one::<u64>("limit") {
                        params.pagination.limit = Some(*limit);
                    }
                    if let Some(cursor) = matches.get_one::<String>("cursor") {
                        params.pagination.cursor = Some(cursor.clone());
                    }
                    if let Some(order) = matches.get_one::<String>("order") {
                        params.pagination.order = Some(order.clone());
                    }
                    apply_filters(matches, &mut params)?;
                    let list = client
                        .$handle()
                        .list(params)
                        .await
                        .map_err(|err| anyhow::anyhow!("{err}"))?;
                    Ok(serde_json::to_value(&list)?)
                })
            },
            get: |client, id| {
                Box::pin(async move {
                    let entity = client.$handle().get(id).await?;
                    Ok(serde_json::to_value(&entity)?)
                })
            },
            create: |client, body| {
                Box::pin(async move {
                    let content: $content = serde_json::from_value(body)?;
                    let created = client.$handle().create(content).await?;
                    Ok(serde_json::to_value(&created)?)
                })
            },
            remove: |client, id| {
                Box::pin(async move {
                    client.$handle().remove(id).await?;
                    Ok(())
                })
            },
        };
    };
}
use cim_client::{
    AccountContent, AccountListParams, GroupContent, GroupListParams,
    GroupUserContent, GroupUserListParams, OidcProviderContent,
    OidcProviderListParams, PolicyContent, PolicyListParams,
    RoleAssignmentContent, RoleAssignmentListParams, RoleContent,
    RoleListParams, RolePolicyBindingContent, RolePolicyBindingListParams,
    ServiceAccountContent, ServiceAccountListParams, UserContent,
    UserListParams,
};

crud!(
    ACCOUNTS,
    "account",
    accounts,
    AccountContent,
    AccountListParams,
    &[("ID", "id"), ("NAME", "name"), ("DESC", "desc")]
);
crud!(
    USERS,
    "user",
    users,
    UserContent,
    UserListParams,
    &[
        ("ID", "id"),
        ("ACCOUNT", "account_id"),
        ("EMAIL", "email"),
        ("DESC", "desc")
    ]
);
crud!(
    GROUPS,
    "group",
    groups,
    GroupContent,
    GroupListParams,
    &[("ID", "id"), ("NAME", "name"), ("DESC", "desc")]
);
crud!(
    GROUP_USERS,
    "group_user",
    group_users,
    GroupUserContent,
    GroupUserListParams,
    &[("ID", "id"), ("GROUP", "group_id"), ("USER", "user_id")]
);
crud!(
    SERVICE_ACCOUNTS,
    "service_account",
    service_accounts,
    ServiceAccountContent,
    ServiceAccountListParams,
    &[
        ("ID", "id"),
        ("NAME", "name"),
        ("ACCOUNT", "account_id"),
        ("VERSION", "credential_version")
    ],
    no_update
);
crud!(
    ROLES,
    "role",
    roles,
    RoleContent,
    RoleListParams,
    &[("ID", "id"), ("NAME", "name"), ("DESC", "desc")]
);
crud!(
    POLICIES,
    "policy",
    policies,
    PolicyContent,
    PolicyListParams,
    &[
        ("ID", "id"),
        ("ACCOUNT", "account_id"),
        ("VERSION", "version"),
        ("DESC", "desc")
    ]
);
crud!(
    ROLE_POLICY_BINDINGS,
    "role_policy_binding",
    role_policy_bindings,
    RolePolicyBindingContent,
    RolePolicyBindingListParams,
    &[("ID", "id"), ("ROLE", "role_id"), ("POLICY", "policy_id")]
);
crud!(
    ROLE_ASSIGNMENTS,
    "role_assignment",
    role_assignments,
    RoleAssignmentContent,
    RoleAssignmentListParams,
    &[
        ("ID", "id"),
        ("ROLE", "role_id"),
        ("TYPE", "principal_type"),
        ("PRINCIPAL", "principal_id")
    ]
);
crud!(
    OIDC_PROVIDERS,
    "oidc_provider",
    oidc_providers,
    OidcProviderContent,
    OidcProviderListParams,
    &[
        ("ID", "id"),
        ("NAME", "name"),
        ("ISSUER", "issuer"),
        ("ROLE", "role_id")
    ]
);

pub fn spec_for(resource: &str) -> Option<&'static CrudSpec> {
    Some(match resource {
        "accounts" => &ACCOUNTS,
        "users" => &USERS,
        "groups" => &GROUPS,
        "group-users" => &GROUP_USERS,
        "service-accounts" => &SERVICE_ACCOUNTS,
        "roles" => &ROLES,
        "policies" => &POLICIES,
        "role-policy-bindings" => &ROLE_POLICY_BINDINGS,
        "role-assignments" => &ROLE_ASSIGNMENTS,
        "oidc-providers" => &OIDC_PROVIDERS,
        _ => return None,
    })
}

/// Fields pre-filled on create bodies where the server wants a default.
fn base_body(resource: &str) -> Value {
    match resource {
        "role_assignment" => json!({"principal_type": "User"}),
        _ => json!({}),
    }
}

pub async fn dispatch(
    client: &CimClient,
    spec: &CrudSpec,
    matches: &ArgMatches,
) -> Result<()> {
    let action = matches.subcommand_name().context("missing action")?;
    let sub = matches.subcommand_matches(action).context("missing args")?;

    match action {
        "ls" => {
            let list = (spec.list)(client, sub).await?;
            if sub.get_flag("json") {
                print_json(&list);
            } else {
                let rows: Vec<Value> =
                    list["data"].as_array().cloned().unwrap_or_default();
                print_table(spec.columns, &rows);
            }
        }
        "get" => {
            let id = sub.get_one::<String>("id").context("missing id")?;
            let entity = (spec.get)(client, id).await?;
            print_json(&entity);
        }
        "create" => {
            let body = content_body(sub, base_body(spec.resource))?;
            let created = (spec.create)(client, body).await?;
            print_json(&created);
        }
        "update" => {
            let Some(update) = spec.update else {
                bail!(
                    "{} has no non-rotating update: the server's PUT \
                     always rotates the secret and returns it once — \
                     use `cim rotate` with the id",
                    spec.resource
                );
            };
            let id = sub.get_one::<String>("id").context("missing id")?;
            let entity = (spec.get)(client, id).await?;
            let body = content_body(sub, entity)?;
            update(client, id, body).await?;
            println!("updated");
        }
        "rm" => {
            let id = sub.get_one::<String>("id").context("missing id")?;
            if !sub.get_flag("yes")
                && !confirm(&format!("delete {} {}?", spec.resource, id))
            {
                println!("aborted");
                return Ok(());
            }
            (spec.remove)(client, id).await?;
            println!("deleted");
        }
        other => bail!("unknown action '{other}'"),
    }
    Ok(())
}

fn confirm(question: &str) -> bool {
    use std::io::Write;
    let mut stdout = std::io::stdout();
    let _ = write!(stdout, "{question} [y/N] ");
    let _ = stdout.flush();
    let mut answer = String::new();
    let _ = std::io::stdin().read_line(&mut answer);
    let trimmed = answer.trim();
    trimmed == "y" || trimmed == "Y" || trimmed == "yes"
}
