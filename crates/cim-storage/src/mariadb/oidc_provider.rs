use async_trait::async_trait;
use sqlx::mysql::MySqlRow;
use sqlx::{types::Json, MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{
    oidc_provider::{ListParams, OidcProvider},
    Interface, List,
};

/// Decode a NULL-able column as its empty default: the discovery
/// columns are nullable in storage while the model is non-optional, so
/// a NULL row maps to the empty value instead of erroring.
fn decode_str(row: &MySqlRow, column: &str) -> Result<String> {
    Ok(row
        .try_get::<Option<String>, _>(column)
        .map_err(errors::any)?
        .unwrap_or_default())
}

/// Like [`decode_str`], for the JSON-array discovery columns.
fn decode_str_list(row: &MySqlRow, column: &str) -> Result<Vec<String>> {
    Ok(row
        .try_get::<Option<Json<Vec<String>>>, _>(column)
        .map_err(errors::any)?
        .map(|v| v.0)
        .unwrap_or_default())
}

#[derive(Clone, Debug)]
pub struct OidcProviderImpl {
    pool: MySqlPool,
}

impl OidcProviderImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl Interface for OidcProviderImpl {
    type T = OidcProvider;
    type L = ListParams;

    #[tracing::instrument]
    async fn put(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let account_id = match &input.account_id {
            Some(v) => Some(
                v.parse::<u64>().map_err(|err| errors::bad_request(&err))?,
            ),
            None => None,
        };
        sqlx::query(
            r#"REPLACE INTO `oidc_provider`
            (`id`,`account_id`,`name`,`issuer`,`jwks_uri`,`audience`,`login_callback_uri`,`client_id`,`authorization_endpoint`,`token_endpoint`,`userinfo_endpoint`,`revocation_endpoint`,`id_token_signing_alg_values_supported`,`grant_types_supported`,`subject_types_supported`,`response_types_supported`,`scopes_supported`,`token_endpoint_auth_methods_supported`,`code_challenge_methods_supported`,`claims_supported`,`attrs`)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);"#,
        )
        .bind(id)
        .bind(account_id)
        .bind(&input.name)
        .bind(&input.issuer)
        .bind(&input.jwks_uri)
        .bind(&input.audience)
        .bind(&input.login_callback_uri)
        .bind(&input.client_id)
        .bind(&input.authorization_endpoint)
        .bind(&input.token_endpoint)
        .bind(&input.userinfo_endpoint)
        .bind(&input.revocation_endpoint)
        .bind(Json(&input.id_token_signing_alg_values_supported))
        .bind(Json(&input.grant_types_supported))
        .bind(Json(&input.subject_types_supported))
        .bind(Json(&input.response_types_supported))
        .bind(Json(&input.scopes_supported))
        .bind(Json(&input.token_endpoint_auth_methods_supported))
        .bind(Json(&input.code_challenge_methods_supported))
        .bind(Json(&input.claims_supported))
        .bind(input.attrs.as_ref().map(Json))
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;

        Ok(())
    }

    #[tracing::instrument]
    async fn delete(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"UPDATE `oidc_provider` SET `deleted` = `id`,`deleted_at`= now()
            WHERE id = ? AND `deleted` = 0;"#,
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;

        Ok(())
    }

    #[tracing::instrument]
    async fn get(&self, output: &mut Self::T) -> Result<()> {
        let id = output
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let row = match sqlx::query(
            r#"SELECT `id`,`account_id`,`name`,`issuer`,`jwks_uri`,`audience`,`login_callback_uri`,`client_id`,`authorization_endpoint`,`token_endpoint`,`userinfo_endpoint`,`revocation_endpoint`,`id_token_signing_alg_values_supported`,`grant_types_supported`,`subject_types_supported`,`response_types_supported`,`scopes_supported`,`token_endpoint_auth_methods_supported`,`code_challenge_methods_supported`,`claims_supported`,`attrs`,`created_at`,`updated_at`
                FROM `oidc_provider`
                WHERE id = ? AND `deleted` = 0;"#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        {
            Ok(v) => match v {
                Some(value) => Ok(value),
                None => Err(errors::not_found("no rows")),
            },
            Err(err) => Err(errors::any(err)),
        }?;

        output.id = row
            .try_get::<u64, _>("id")
            .map_err(errors::any)?
            .to_string();
        output.account_id = row
            .try_get::<Option<u64>, _>("account_id")
            .map_err(errors::any)?
            .map(|v| v.to_string());
        output.name = row.try_get("name").map_err(errors::any)?;
        output.issuer = row.try_get("issuer").map_err(errors::any)?;
        output.jwks_uri = decode_str(&row, "jwks_uri")?;
        output.audience = row.try_get("audience").map_err(errors::any)?;
        output.login_callback_uri =
            row.try_get("login_callback_uri").map_err(errors::any)?;
        output.client_id = row.try_get("client_id").map_err(errors::any)?;
        output.authorization_endpoint =
            decode_str(&row, "authorization_endpoint")?;
        output.token_endpoint = decode_str(&row, "token_endpoint")?;
        output.userinfo_endpoint = decode_str(&row, "userinfo_endpoint")?;
        output.revocation_endpoint = decode_str(&row, "revocation_endpoint")?;
        output.id_token_signing_alg_values_supported =
            decode_str_list(&row, "id_token_signing_alg_values_supported")?;
        output.grant_types_supported =
            decode_str_list(&row, "grant_types_supported")?;
        output.subject_types_supported =
            decode_str_list(&row, "subject_types_supported")?;
        output.response_types_supported =
            decode_str_list(&row, "response_types_supported")?;
        output.scopes_supported = decode_str_list(&row, "scopes_supported")?;
        output.token_endpoint_auth_methods_supported =
            decode_str_list(&row, "token_endpoint_auth_methods_supported")?;
        output.code_challenge_methods_supported =
            decode_str_list(&row, "code_challenge_methods_supported")?;
        output.claims_supported = decode_str_list(&row, "claims_supported")?;
        output.attrs = row
            .try_get::<Option<Json<serde_json::Value>>, _>("attrs")
            .map_err(errors::any)?
            .map(|v| v.0);
        output.created_at = row.try_get("created_at").map_err(errors::any)?;
        output.updated_at = row.try_get("updated_at").map_err(errors::any)?;
        Ok(())
    }

    #[tracing::instrument]
    async fn list(
        &self,
        opts: &Self::L,
        output: &mut List<Self::T>,
    ) -> Result<()> {
        let mut wheres = String::new();
        combine_param(&mut wheres, opts)?;

        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(r#"`deleted` = 0"#);
        // 查询total
        if !opts.pagination.count_disable {
            let result = sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"SELECT COUNT(*) as count FROM `oidc_provider`
                    WHERE {};"#,
                wheres,
            )))
            .fetch_one(&self.pool)
            .await
            .map_err(errors::any)?;

            output.total = result.try_get("count").map_err(errors::any)?;
        }

        // 查询列表
        opts.pagination.convert(&mut wheres);

        output.limit = opts.pagination.limit;
        output.offset = opts.pagination.offset;

        let rows = sqlx::query(sqlx::AssertSqlSafe( format!(
                r#"SELECT `id`,`account_id`,`name`,`issuer`,`jwks_uri`,`audience`,`login_callback_uri`,`client_id`,`authorization_endpoint`,`token_endpoint`,`userinfo_endpoint`,`revocation_endpoint`,`id_token_signing_alg_values_supported`,`grant_types_supported`,`subject_types_supported`,`response_types_supported`,`scopes_supported`,`token_endpoint_auth_methods_supported`,`code_challenge_methods_supported`,`claims_supported`,`attrs`,`created_at`,`updated_at`
                FROM `oidc_provider`
                WHERE {};"#,
                wheres,
            )))
        .fetch_all(&self.pool)
        .await
        .map_err(errors::any)?;
        for row in rows.iter() {
            output.data.push(Self::T {
                id: row
                    .try_get::<u64, _>("id")
                    .map_err(errors::any)?
                    .to_string(),
                account_id: row
                    .try_get::<Option<u64>, _>("account_id")
                    .map_err(errors::any)?
                    .map(|v| v.to_string()),
                name: row.try_get("name").map_err(errors::any)?,
                issuer: row.try_get("issuer").map_err(errors::any)?,
                jwks_uri: decode_str(row, "jwks_uri")?,
                audience: row.try_get("audience").map_err(errors::any)?,
                login_callback_uri: row
                    .try_get("login_callback_uri")
                    .map_err(errors::any)?,
                client_id: row.try_get("client_id").map_err(errors::any)?,
                authorization_endpoint: decode_str(
                    row,
                    "authorization_endpoint",
                )?,
                token_endpoint: decode_str(row, "token_endpoint")?,
                userinfo_endpoint: decode_str(row, "userinfo_endpoint")?,
                revocation_endpoint: decode_str(row, "revocation_endpoint")?,
                id_token_signing_alg_values_supported: decode_str_list(
                    row,
                    "id_token_signing_alg_values_supported",
                )?,
                grant_types_supported: decode_str_list(
                    row,
                    "grant_types_supported",
                )?,
                subject_types_supported: decode_str_list(
                    row,
                    "subject_types_supported",
                )?,
                response_types_supported: decode_str_list(
                    row,
                    "response_types_supported",
                )?,
                scopes_supported: decode_str_list(row, "scopes_supported")?,
                token_endpoint_auth_methods_supported: decode_str_list(
                    row,
                    "token_endpoint_auth_methods_supported",
                )?,
                code_challenge_methods_supported: decode_str_list(
                    row,
                    "code_challenge_methods_supported",
                )?,
                claims_supported: decode_str_list(row, "claims_supported")?,
                attrs: row
                    .try_get::<Option<Json<serde_json::Value>>, _>("attrs")
                    .map_err(errors::any)?
                    .map(|v| v.0),
                created_at: row.try_get("created_at").map_err(errors::any)?,
                updated_at: row.try_get("updated_at").map_err(errors::any)?,
            });
        }

        Ok(())
    }
}

fn combine_param(wheres: &mut String, opts: &ListParams) -> Result<()> {
    if let Some(v) = &opts.id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }

        wheres.push_str(
            format!(
                r#"`id` = {}"#,
                v.parse::<u64>().map_err(|err| errors::bad_request(&err))?
            )
            .as_str(),
        );
    }

    if let Some(name) = &opts.name {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(r#"`name` = "#);
        crate::convert::convert_param(wheres, name);
    }

    Ok(())
}
