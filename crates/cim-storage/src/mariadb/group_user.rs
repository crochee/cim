use async_trait::async_trait;
use sqlx::{MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{encode_cursor, group_user::*, Interface, List};

#[derive(Clone, Debug)]
pub struct GroupUserImpl {
    pool: MySqlPool,
    /// Read-replica pool for `list` scans when configured; `None`
    /// keeps every query on the primary.
    ro: Option<MySqlPool>,
}

impl GroupUserImpl {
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
impl Interface for GroupUserImpl {
    type T = GroupUser;
    type L = ListParams;

    #[tracing::instrument]
    async fn create(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let group_id = input
            .group_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        // 单一 SQL 执行：account_id 由 `group` 权威派生，不再单独预查。
        // SELECT 未命中任何行时 INSERT 不影响任何行，据此还原
        // "group not found"。
        let result = sqlx::query(
            r#"INSERT INTO `group_user`
            (`id`,`account_id`,`group_id`,`user_id`)
            SELECT ?, g.`account_id`, ?, ?
            FROM `group` g
            WHERE g.`id` = ? AND g.`deleted` = 0;"#,
        )
        .bind(id)
        .bind(group_id)
        .bind(&input.user_id)
        .bind(group_id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(errors::not_found("group not found"));
        }
        Ok(())
    }

    #[tracing::instrument]
    async fn update(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let group_id = input
            .group_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"UPDATE `group_user`
            SET `account_id` = ?, `group_id` = ?, `user_id` = ?
            WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(&input.account_id)
        .bind(group_id)
        .bind(&input.user_id)
        .bind(id)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn delete(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"UPDATE `group_user` SET `deleted` = `id`,`deleted_at`= now()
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
        let row = sqlx::query(
            r#"SELECT `id`,`account_id`,`group_id`,`user_id`,`created_at`,`updated_at`
                  FROM `group_user`
                 WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(errors::any)?
        .ok_or_else(|| errors::not_found("no rows"))?;
        output.id = row
            .try_get::<u64, _>("id")
            .map_err(errors::any)?
            .to_string();
        output.account_id = row
            .try_get::<u64, _>("account_id")
            .map_err(errors::any)?
            .to_string();
        output.group_id = row
            .try_get::<u64, _>("group_id")
            .map_err(errors::any)?
            .to_string();
        output.user_id = row
            .try_get::<u64, _>("user_id")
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
        let mut wheres = String::from("`deleted` = 0");
        combine_param(&mut wheres, opts)?;

        if !opts.pagination.count_disable {
            let result = sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"SELECT COUNT(*) as count FROM `group_user`
                    WHERE {};"#,
                wheres,
            )))
            .fetch_one(self.list_pool())
            .await
            .map_err(errors::any)?;

            output.total = result.try_get("count").map_err(errors::any)?;
        }

        opts.pagination.convert(&mut wheres)?;

        output.limit = opts.pagination.limit;

        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"SELECT `id`,`account_id`,`group_id`,`user_id`,`created_at`,`updated_at`
                  FROM `group_user`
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
                group_id: row
                    .try_get::<u64, _>("group_id")
                    .map_err(errors::any)?
                    .to_string(),
                user_id: row
                    .try_get::<u64, _>("user_id")
                    .map_err(errors::any)?
                    .to_string(),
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
        wheres.push_str(
            format!(
                " AND `id` = {}",
                v.parse::<u64>().map_err(|err| errors::bad_request(&err))?
            )
            .as_str(),
        );
    }

    if let Some(group_id) = &opts.group_id {
        let group_id_u64: u64 =
            group_id.parse().map_err(|err| errors::bad_request(&err))?;
        wheres.push_str(format!(" AND `group_id` = {}", group_id_u64).as_str());
    }

    if let Some(user_id) = &opts.user_id {
        let user_id_u64: u64 =
            user_id.parse().map_err(|err| errors::bad_request(&err))?;
        wheres.push_str(format!(" AND `user_id` = {}", user_id_u64).as_str());
    }

    // Tenant scoping on the now-authoritative `account_id` column.
    if let Some(account_id) = &opts.account_id {
        let account_id_u64: u64 = account_id
            .parse()
            .map_err(|err| errors::bad_request(&err))?;
        wheres.push_str(
            format!(" AND `account_id` = {}", account_id_u64).as_str(),
        );
    }

    Ok(())
}
