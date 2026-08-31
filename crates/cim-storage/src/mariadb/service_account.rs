use async_trait::async_trait;
use sqlx::{MySqlPool, Row};

use cim_slo::{crypto::password::encrypt, errors, Result};

use crate::{
    encode_cursor,
    service_account::{ListParams, ServiceAccount},
    Interface, List,
};

#[derive(Clone, Debug)]
pub struct ServiceAccountImpl {
    pool: MySqlPool,
    /// Read-replica pool for `list` scans when configured; `None`
    /// keeps every query on the primary.
    ro: Option<MySqlPool>,
}

impl ServiceAccountImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool, ro: None }
    }

    /// Build with an optional read replica; `list` scans use it.
    pub fn with_replica(pool: MySqlPool, ro: Option<MySqlPool>) -> Self {
        Self { pool, ro }
    }

    /// Pool for replica-tolerant scans (`list`).
    fn list_pool(&self) -> &MySqlPool {
        self.ro.as_ref().unwrap_or(&self.pool)
    }
}

#[async_trait]
impl Interface for ServiceAccountImpl {
    type T = ServiceAccount;
    type L = ListParams;

    #[tracing::instrument]
    async fn create(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let account_id = input
            .account_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        // New row: the rotation counter starts at 1.
        let credential_version = 1;
        // argon2 PHC string carries its own salt; no extra pepper so
        // verification only needs the stored hash.
        let credential = encrypt(&input.credential, "")?;
        sqlx::query(
            r#"INSERT INTO `service_account`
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
        .await?;

        Ok(())
    }

    #[tracing::instrument]
    async fn update(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let account_id = input
            .account_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        // rotation counter: existing rows bump the version
        let existing = sqlx::query(
            r#"SELECT `credential_version` FROM `service_account`
            WHERE id = ? AND `deleted` = 0;"#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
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
            r#"UPDATE `service_account`
            SET `account_id` = ?, `name` = ?, `desc` = ?, `credential` = ?,
                `credential_version` = ?, `status` = ?
            WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(account_id)
        .bind(&input.name)
        .bind(&input.desc)
        .bind(credential)
        .bind(credential_version)
        .bind(input.status)
        .bind(id)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    #[tracing::instrument]
    async fn delete(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        // 单一 SQL 执行：NOT EXISTS 守卫把「预查 COUNT + UPDATE」合并为
        // 一条 UPDATE，服务账户仍被角色分配引用时整条语句不命中任何行。
        let result = sqlx::query(
            r#"UPDATE `service_account` s
            SET s.`deleted` = s.`id`, s.`deleted_at` = now()
            WHERE s.`id` = ? AND s.`deleted` = 0
              AND NOT EXISTS (
                  SELECT 1 FROM `role_assignment` ra
                  WHERE ra.`principal_type` = 3 AND ra.`principal_id` = s.`id`
                    AND ra.`deleted` = 0
              );"#,
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;

        if result.rows_affected() != 0 {
            return Ok(());
        }

        // UPDATE 未命中：服务账户已不存在/已删除（幂等成功），或仍被引用。
        // 仅在失败路径上做一次诊断查询，还原原有错误信息。
        let row = sqlx::query(
            r#"SELECT
                EXISTS(SELECT 1 FROM `service_account` WHERE `id` = ? AND `deleted` = 0) AS alive,
                EXISTS(
                    SELECT 1 FROM `role_assignment`
                    WHERE `principal_type` = 3 AND `principal_id` = ? AND `deleted` = 0
                ) AS in_use;"#,
        )
        .bind(id)
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(errors::any)?;

        let alive: bool = row.try_get("alive").map_err(errors::any)?;
        let in_use: bool = row.try_get("in_use").map_err(errors::any)?;

        if !alive {
            return Ok(());
        }
        if in_use {
            return Err(errors::forbidden(
                &"can't delete service account, because it is used by role assignment"
                    .to_string(),
            ));
        }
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
        opts.pagination.convert(&mut wheres)?;

        output.limit = opts.pagination.limit;

        let rows = sqlx::query(sqlx::AssertSqlSafe( format!(
                r#"SELECT `id`,`account_id`,`name`,`desc`,`credential`,`credential_version`,`status`,`created_at`,`updated_at`
                FROM `service_account`
                WHERE {};"#,
                wheres,
            )))
        .fetch_all(self.list_pool())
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

        // Keyset page boundary: the query fetched limit+1 rows; when a
        // surplus row exists another page follows, pinned by the id of
        // the last row actually returned.
        if output.limit > 0 && rows.len() > output.limit as usize {
            output.next_cursor = output
                .data
                .get(output.limit as usize - 1)
                .map(|entity| encode_cursor(&entity.id));
            output.data.truncate(output.limit as usize);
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
