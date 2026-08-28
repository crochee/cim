use std::collections::HashMap;

use cim_pim::{Matcher, Pim, Request};
use cim_slo::{errors, Result};
use cim_storage::{policy::StatementStore, Interface};

use crate::oidc::token::Claims;
use crate::AppState;

/// Single authorization entry point: ABAC policy evaluation (scoped by
/// the target account's chain) intersected with STS token restrictions.
/// Used by the `Info` extractors and the `/authz` check API.
pub async fn check(
    app: &AppState,
    claims: &Claims,
    input: &Request,
) -> Result<()> {
    tracing::debug!(
        subject = input.subject,
        resource = input.resource,
        action = input.action,
        restriction = ?claims.restriction,
        "authorization check"
    );
    if let Some(restriction) = &claims.restriction {
        if !restriction.permissions.is_empty() {
            check_permissions(&app.matcher, &restriction.permissions, input)?;
        }
        if !restriction.accounts.is_empty() {
            check_account_scope(app, &restriction.accounts, input).await?;
        }
    }
    let statements = app.store.statement.get_statement(input).await?;
    match app.matcher.is_allow(&statements, input) {
        Ok(()) => Ok(()),
        Err(err) => {
            let ip = input
                .context
                .get("client_ip")
                .and_then(|v| serde_json::from_str::<String>(v.get()).ok());
            crate::services::audit::record(
                app,
                "authz",
                "authz.deny",
                &input.subject,
                ip.as_deref(),
                None,
                Some(serde_json::json!({
                    "resource": input.resource,
                    "action": input.action,
                })),
            )
            .await;
            Err(errors::forbidden(&err.to_string()))
        }
    }
}

/// STS restriction: `resource:action1,actionN` patterns (a3s style,
/// `*` wildcards). The request must match at least one pattern.
/// Resource patterns match the resource exactly or as a prefix
/// (`crn:iam:user` covers `crn:iam:user:7`); `<regex>` bodies pass
/// through for power users.
fn check_permissions<M: Matcher>(
    matcher: &Pim<M>,
    permissions: &[String],
    input: &Request,
) -> Result<()> {
    for permission in permissions {
        // split from the right: CRN resource patterns contain colons
        // but the action list never does
        let Some((resource_pattern, actions)) = permission.rsplit_once(':')
        else {
            return Err(errors::bad_request(
                "invalid permission restriction, expected 'resource:action1,actionN'",
            ));
        };
        let resource_re = if resource_pattern.contains('<') {
            resource_pattern.to_owned()
        } else {
            // escape everything, revive '*' as a wildcard, and wrap in
            // regex delimiters (the matcher treats delimited entries as
            // regex bodies and everything else as literals); the tail
            // matches the exact resource or any sub-resource of it.
            format!(
                "<{}(:.*)?>",
                resource_pattern
                    .split('*')
                    .map(regex::escape)
                    .collect::<Vec<_>>()
                    .join(".*")
            )
        };
        let resource_ok = matcher
            .matcher()
            .matches('<', '>', vec![resource_re], &input.resource)
            .map_err(errors::any)?;
        if !resource_ok {
            continue;
        }
        for action in actions.split(',') {
            let action_re = if action.trim().contains('<') {
                action.trim().to_owned()
            } else {
                format!(
                    "<{}>",
                    action
                        .trim()
                        .split('*')
                        .map(regex::escape)
                        .collect::<Vec<_>>()
                        .join(".*")
                )
            };
            let ok = matcher
                .matcher()
                .matches('<', '>', vec![action_re], &input.action)
                .map_err(errors::any)?;
            if ok {
                return Ok(());
            }
        }
    }
    Err(errors::forbidden(
        "action is outside the token permission restriction",
    ))
}

/// STS restriction: a restricted token (carrying an `accounts` list)
/// MUST anchor every request to one of those subtrees; an
/// un-scoped `account_id` context for a restricted token is rejected
/// so STS scope can never be silently bypassed.
async fn check_account_scope(
    app: &AppState,
    accounts: &[String],
    input: &Request,
) -> Result<()> {
    let Some(raw) = input.context.get("account_id") else {
        if !accounts.is_empty() {
            return Err(errors::forbidden(
                "request must target an account inside the token's \
                 STS restriction",
            ));
        }
        return Ok(());
    };
    let target: String =
        serde_json::from_str(raw.get()).map_err(errors::any)?;
    let chain = app.store.account_impl.chain(&target).await?;
    if chain.is_empty() {
        return Err(errors::not_found("unknown account"));
    }
    if accounts.iter().any(|a| chain.contains(a)) {
        Ok(())
    } else {
        Err(errors::forbidden(
            "account is outside the token account restriction",
        ))
    }
}

/// Convenience: build an `account_id` context map.
pub fn account_context(account_id: &str) -> HashMap<String, String> {
    HashMap::from([("account_id".to_owned(), account_id.to_owned())])
}

/// The platform account is the bootstrap account — the lowest id in
/// the (flat) account tree, minted once while the platform was
/// empty. A chain containing it identifies platform-level
/// administration: platform administrators may operate across
/// accounts, everyone else is confined to their own chain.
/// Fail-closed: on a store error no chain is considered platform.
pub async fn is_platform_chain(app: &AppState, chain: &[String]) -> bool {
    let mut accounts =
        cim_storage::List::<cim_storage::account::Account>::default();
    let ok = app
        .store
        .account
        .list(
            &cim_storage::account::ListParams {
                id: None,
                name: None,
                pagination: cim_storage::Pagination {
                    limit: 1000,
                    count_disable: true,
                    ..Default::default()
                },
            },
            &mut accounts,
        )
        .await;
    if ok.is_err() {
        return false;
    }
    let Some(platform) = accounts
        .data
        .iter()
        .filter_map(|account| account.id.parse::<u64>().ok())
        .min()
    else {
        return false;
    };
    chain.contains(&platform.to_string())
}

#[cfg(test)]
mod tests {

    use std::collections::HashMap;

    use cim_pim::{Pim, Regexp, Request};

    use super::check_permissions;

    #[test]
    fn test_permission_restriction() {
        let matcher = Pim::new(Regexp::new(64).unwrap());
        let input = Request {
            resource: "crn:iam:user:7".to_owned(),
            action: "get".to_owned(),
            subject: "42".to_owned(),
            context: HashMap::new(),
        };
        // exact resource with sub-resource coverage
        check_permissions(
            &matcher,
            &["crn:iam:user:get,update".to_owned()],
            &input,
        )
        .unwrap();
        // full wildcard
        check_permissions(&matcher, &["*:*".to_owned()], &input).unwrap();
        // regex passthrough (user supplies the full body)
        check_permissions(
            &matcher,
            &["crn:iam:<user.*>:get".to_owned()],
            &input,
        )
        .unwrap();
        // star wildcard on segment
        check_permissions(&matcher, &["crn:iam:*:get".to_owned()], &input)
            .unwrap();
        // right resource, wrong action
        assert!(check_permissions(
            &matcher,
            &["crn:iam:user:delete".to_owned()],
            &input,
        )
        .is_err());
        // wrong resource
        assert!(check_permissions(
            &matcher,
            &["crn:iam:policy:*".to_owned()],
            &input,
        )
        .is_err());
        // unrelated regex
        assert!(check_permissions(
            &matcher,
            &["crn:iam:<group|role>:get".to_owned()],
            &input,
        )
        .is_err());
    }
}
