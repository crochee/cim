use async_trait::async_trait;
use sqlx::{MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{
    sts_session::{ListParams, StsSession},
    Interface, List,
};

#[derive(Clone, Debug)]
pub struct StsSessionImpl {
    pool: MySqlPool,
}

impl StsSessionImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl Interface for StsSessionImpl {
    type T = StsSession;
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
        let provider_id = match &input.provider_id {
            Some(v) => Some(
                v.parse::<u64>().map_err(|err| errors::bad_request(&err))?,
            ),
            None => None,
        };
        let role_id = match &input.role_id {
            Some(v) => Some(
                v.parse::<u64>().map_err(|err| errors::bad_request(&err))?,
            ),
            None => None,
        };
        sqlx::query(
            r#"REPLACE INTO `sts_session`
            (`id`,`account_id`,`provider_id`,`role_id`,`subject`,`access_key_id`,`secret_hash`,`expiry`)
            VALUES(?,?,?,?,?,?,?,?);"#,
        )
        .bind(id)
        .bind(account_id)
        .bind(provider_id)
        .bind(role_id)
        .bind(&input.subject)
        .bind(&input.access_key_id)
        .bind(&input.secret_hash)
        .bind(input.expiry)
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
            r#"UPDATE `sts_session` SET `deleted` = `id`,`deleted_at`= now()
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
            r#"SELECT `id`,`account_id`,`provider_id`,`role_id`,`subject`,`access_key_id`,`secret_hash`,`expiry`,`created_at`,`updated_at`
                FROM `sts_session`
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
        output.provider_id = row
            .try_get::<Option<u64>, _>("provider_id")
            .map_err(errors::any)?
            .map(|v| v.to_string());
        output.role_id = row
            .try_get::<Option<u64>, _>("role_id")
            .map_err(errors::any)?
            .map(|v| v.to_string());
        output.subject = row.try_get("subject").map_err(errors::any)?;
        output.access_key_id =
            row.try_get("access_key_id").map_err(errors::any)?;
        output.secret_hash = row.try_get("secret_hash").map_err(errors::any)?;
        output.expiry = row.try_get("expiry").map_err(errors::any)?;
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
                r#"SELECT COUNT(*) as count FROM `sts_session`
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
                r#"SELECT `id`,`account_id`,`provider_id`,`role_id`,`subject`,`access_key_id`,`secret_hash`,`expiry`,`created_at`,`updated_at`
                FROM `sts_session`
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
                provider_id: row
                    .try_get::<Option<u64>, _>("provider_id")
                    .map_err(errors::any)?
                    .map(|v| v.to_string()),
                role_id: row
                    .try_get::<Option<u64>, _>("role_id")
                    .map_err(errors::any)?
                    .map(|v| v.to_string()),
                subject: row.try_get("subject").map_err(errors::any)?,
                access_key_id: row
                    .try_get("access_key_id")
                    .map_err(errors::any)?,
                secret_hash: row.try_get("secret_hash").map_err(errors::any)?,
                expiry: row.try_get("expiry").map_err(errors::any)?,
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
            r#"SELECT COUNT(*) as count FROM `sts_session`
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

    if let Some(v) = &opts.access_key_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(r#"`access_key_id` = "#);
        crate::convert::convert_param(wheres, v);
    }

    Ok(())
}
