use async_trait::async_trait;
use sqlx::{types::Json, MySqlPool, Row};

use cim_pim::Statement;
use cim_slo::{errors, Result};

use crate::{
    oidc_provider::{ListParams, OidcProvider},
    Interface, List,
};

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
        let role_id = input
            .role_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"REPLACE INTO `oidc_provider`
            (`id`,`account_id`,`name`,`issuer`,`jwks_uri`,`audience`,`trust_policy`,`role_id`)
            VALUES(?,?,?,?,?,?,?,?);"#,
        )
        .bind(id)
        .bind(account_id)
        .bind(&input.name)
        .bind(&input.issuer)
        .bind(&input.jwks_uri)
        .bind(&input.audience)
        .bind(Json(&input.trust_policy))
        .bind(role_id)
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
            r#"SELECT `id`,`account_id`,`name`,`issuer`,`jwks_uri`,`audience`,`trust_policy`,`role_id`,`created_at`,`updated_at`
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
        output.jwks_uri = row.try_get("jwks_uri").map_err(errors::any)?;
        output.audience = row.try_get("audience").map_err(errors::any)?;
        output.trust_policy = row
            .try_get::<Json<Vec<Statement>>, _>("trust_policy")
            .map_err(errors::any)?
            .0;
        output.role_id = row
            .try_get::<u64, _>("role_id")
            .map_err(errors::any)?
            .to_string();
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
                r#"SELECT `id`,`account_id`,`name`,`issuer`,`jwks_uri`,`audience`,`trust_policy`,`role_id`,`created_at`,`updated_at`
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
                jwks_uri: row.try_get("jwks_uri").map_err(errors::any)?,
                audience: row.try_get("audience").map_err(errors::any)?,
                trust_policy: row
                    .try_get::<Json<Vec<Statement>>, _>("trust_policy")
                    .map_err(errors::any)?
                    .0,
                role_id: row
                    .try_get::<u64, _>("role_id")
                    .map_err(errors::any)?
                    .to_string(),
                created_at: row.try_get("created_at").map_err(errors::any)?,
                updated_at: row.try_get("updated_at").map_err(errors::any)?,
            });
        }

        Ok(())
    }

    #[tracing::instrument]
    async fn count(&self, opts: &Self::L, unscoped: bool) -> Result<i64> {
        let mut wheres = String::new();
        combine_param(&mut wheres, opts)?;
        if !unscoped {
            if !wheres.is_empty() {
                wheres.push_str(" AND ");
            }
            wheres.push_str(r#"`deleted` = 0"#);
        }
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"SELECT COUNT(*) as count FROM `oidc_provider`
            WHERE {} LIMIT 1;"#,
            wheres,
        )))
        .fetch_one(&self.pool)
        .await
        .map_err(errors::any)?;
        result.try_get("count").map_err(errors::any)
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
