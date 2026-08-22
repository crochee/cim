use async_trait::async_trait;
use sqlx::{MySqlPool, Row};

use cim_slo::{crypto::password::encrypt, errors, Result};

use crate::{
    service_account::{ListParams, ServiceAccount},
    Interface, List,
};

#[derive(Clone, Debug)]
pub struct ServiceAccountImpl {
    pool: MySqlPool,
}

impl ServiceAccountImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl Interface for ServiceAccountImpl {
    type T = ServiceAccount;
    type L = ListParams;

    #[tracing::instrument]
    async fn put(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let account_id = input
            .account_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        // rotation counter: existing rows bump the version, new rows start at 1
        let existing = match sqlx::query(
            r#"SELECT `credential_version` FROM `service_account`
            WHERE id = ? AND `deleted` = 0;"#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        {
            Ok(v) => v,
            Err(err) => return Err(errors::any(err)),
        };
        let credential_version = match existing {
            Some(row) => {
                row.try_get::<i32, _>("credential_version")
                    .map_err(errors::any)?
                    + 1
            }
            None => 1,
        };
        // argon2 PHC string carries its own salt; no extra pepper so
        // verification only needs the stored hash.
        let credential = encrypt(&input.credential, "")?;
        sqlx::query(
            r#"REPLACE INTO `service_account`
            (`id`,`account_id`,`name`,`desc`,`credential`,`credential_version`,`status`)
            VALUES(?,?,?,?,?,?,?);"#,
        )
        .bind(id)
        .bind(account_id)
        .bind(&input.name)
        .bind(&input.desc)
        .bind(credential)
        .bind(credential_version)
        .bind(input.status)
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
        if sqlx::query(
            r#"SELECT COUNT(*) as count FROM `role_assignment` WHERE `principal_type` = 3 AND `principal_id` = ? AND `deleted` = 0"#,
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(errors::any)?
        .try_get::<i64, _>("count")
        .map_err(errors::any)?
            != 0
        {
            return Err(errors::forbidden(
                &"can't delete service account, because it is used by role assignment"
                    .to_string(),
            ));
        };
        sqlx::query(
            r#"UPDATE `service_account` SET `deleted` = `id`,`deleted_at`= now()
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
            r#"SELECT `id`,`account_id`,`name`,`desc`,`credential`,`credential_version`,`status`,`created_at`,`updated_at`
                FROM `service_account`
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
            .try_get::<u64, _>("account_id")
            .map_err(errors::any)?
            .to_string();
        output.name = row.try_get("name").map_err(errors::any)?;
        output.desc = row.try_get("desc").map_err(errors::any)?;
        output.credential = row.try_get("credential").map_err(errors::any)?;
        output.credential_version =
            row.try_get("credential_version").map_err(errors::any)?;
        output.status = row.try_get("status").map_err(errors::any)?;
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
                r#"SELECT COUNT(*) as count FROM `service_account`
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
                r#"SELECT `id`,`account_id`,`name`,`desc`,`credential`,`credential_version`,`status`,`created_at`,`updated_at`
                FROM `service_account`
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
                    .try_get::<u64, _>("account_id")
                    .map_err(errors::any)?
                    .to_string(),
                name: row.try_get("name").map_err(errors::any)?,
                desc: row.try_get("desc").map_err(errors::any)?,
                credential: row.try_get("credential").map_err(errors::any)?,
                credential_version: row
                    .try_get("credential_version")
                    .map_err(errors::any)?,
                status: row.try_get("status").map_err(errors::any)?,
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
            r#"SELECT COUNT(*) as count FROM `service_account`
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

    if let Some(v) = &opts.account_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }

        wheres.push_str(
            format!(
                r#"`account_id` = {}"#,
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
