use async_trait::async_trait;
use sqlx::{MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{
    revocation::{ListParams, Revocation},
    Interface, List,
};

#[derive(Clone, Debug)]
pub struct RevocationImpl {
    pool: MySqlPool,
}

impl RevocationImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }

    /// True when `token_id` (a token `jti`) has an active revocation,
    /// i.e. one that has not expired and has not been removed.
    #[tracing::instrument]
    pub async fn is_revoked(&self, token_id: &str, now: i64) -> Result<bool> {
        if token_id.is_empty() {
            return Ok(false);
        }
        let row = sqlx::query(
            r#"SELECT COUNT(*) as count FROM `revocation`
            WHERE `token_id` = ? AND `expiration` > ? AND `deleted` = 0 LIMIT 1;"#,
        )
        .bind(token_id)
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(errors::any)?;
        Ok(row.try_get::<i64, _>("count").map_err(errors::any)? != 0)
    }
}

#[async_trait]
impl Interface for RevocationImpl {
    type T = Revocation;
    type L = ListParams;

    #[tracing::instrument]
    async fn put(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"REPLACE INTO `revocation`
            (`id`,`token_id`,`expiration`,`desc`)
            VALUES(?,?,?,?);"#,
        )
        .bind(id)
        .bind(&input.token_id)
        .bind(input.expiration)
        .bind(&input.desc)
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
            r#"UPDATE `revocation` SET `deleted` = `id`,`deleted_at`= now()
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
            r#"SELECT `id`,`token_id`,`expiration`,`desc`,`created_at`,`updated_at`
                FROM `revocation`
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
        output.token_id = row.try_get("token_id").map_err(errors::any)?;
        output.expiration = row.try_get("expiration").map_err(errors::any)?;
        output.desc = row.try_get("desc").map_err(errors::any)?;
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
                r#"SELECT COUNT(*) as count FROM `revocation`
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
                r#"SELECT `id`,`token_id`,`expiration`,`desc`,`created_at`,`updated_at`
                FROM `revocation`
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
                token_id: row.try_get("token_id").map_err(errors::any)?,
                expiration: row.try_get("expiration").map_err(errors::any)?,
                desc: row.try_get("desc").map_err(errors::any)?,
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
            r#"SELECT COUNT(*) as count FROM `revocation`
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

    if let Some(token_id) = &opts.token_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(r#"`token_id` = "#);
        crate::convert::convert_param(wheres, token_id);
    }

    Ok(())
}
