use async_trait::async_trait;
use sqlx::{MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{
    encode_cursor,
    group::{Group, ListParams},
    Interface, List,
};

#[derive(Clone, Debug)]
pub struct GroupImpl {
    pool: MySqlPool,
    /// Read-replica pool for `list` scans when configured; `None`
    /// keeps every query on the primary.
    ro: Option<MySqlPool>,
}

impl GroupImpl {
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
impl Interface for GroupImpl {
    type T = Group;
    type L = ListParams;

    #[tracing::instrument]
    async fn create(&self, input: &Self::T) -> Result<()> {
        sqlx::query(
            r#"INSERT INTO `group`
            (`id`,`account_id`,`name`,`desc`)
            VALUES(?,?,?,?);"#,
        )
        .bind(&input.id)
        .bind(&input.account_id)
        .bind(&input.name)
        .bind(&input.desc)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    #[tracing::instrument]
    async fn update(&self, input: &Self::T) -> Result<()> {
        sqlx::query(
            r#"UPDATE `group`
            SET `account_id` = ?, `name` = ?, `desc` = ?
            WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(&input.account_id)
        .bind(&input.name)
        .bind(&input.desc)
        .bind(&input.id)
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
        // 单一 SQL 执行：NOT EXISTS 守卫把「两次预查 COUNT + UPDATE」
        // 合并为一条 UPDATE，存在引用时整条语句不命中任何行。
        let result = sqlx::query(
            r#"UPDATE `group` g
            SET g.`deleted` = g.`id`, g.`deleted_at` = now()
            WHERE g.`id` = ? AND g.`deleted` = 0
              AND NOT EXISTS (
                  SELECT 1 FROM `group_user` gu
                  WHERE gu.`group_id` = g.`id` AND gu.`deleted` = 0
              )
              AND NOT EXISTS (
                  SELECT 1 FROM `role_assignment` ra
                  WHERE ra.`principal_type` = 2 AND ra.`principal_id` = g.`id`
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

        // UPDATE 未命中：组已不存在/已删除（幂等成功），或守卫拦截。
        // 仅在失败路径上做一次诊断查询，还原原有错误信息。
        let row = sqlx::query(
            r#"SELECT
                EXISTS(SELECT 1 FROM `group` WHERE `id` = ? AND `deleted` = 0) AS alive,
                EXISTS(
                    SELECT 1 FROM `group_user` WHERE `group_id` = ? AND `deleted` = 0
                ) AS used_by_user,
                EXISTS(
                    SELECT 1 FROM `role_assignment`
                    WHERE `principal_type` = 2 AND `principal_id` = ? AND `deleted` = 0
                ) AS has_role;"#,
        )
        .bind(id)
        .bind(id)
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(errors::any)?;

        let alive: bool = row.try_get("alive").map_err(errors::any)?;
        let used_by_user: bool =
            row.try_get("used_by_user").map_err(errors::any)?;
        let has_role: bool = row.try_get("has_role").map_err(errors::any)?;

        if !alive {
            return Ok(());
        }
        if used_by_user {
            return Err(errors::forbidden(
                &"can't delete group, because it is used by user".to_string(),
            ));
        }
        if has_role {
            return Err(errors::forbidden(
                &"can't delete group, because it has a role assignment"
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
            r#"SELECT `id`,`account_id`,`name`,`desc`,`created_at`,`updated_at`
                FROM `group`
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
            let policy_result = sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"SELECT COUNT(*) as count FROM `group`
                    WHERE {};"#,
                wheres,
            )))
            .fetch_one(self.list_pool())
            .await
            .map_err(errors::any)?;

            output.total =
                policy_result.try_get("count").map_err(errors::any)?;
        }

        // 查询列表
        opts.pagination.convert(&mut wheres)?;

        output.limit = opts.pagination.limit;

        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"SELECT `id`,`account_id`,`name`,`desc`,`created_at`,`updated_at`
                FROM `group`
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

    if let Some(account_id) = &opts.account_id {
        let account_id_u64: u64 = account_id
            .parse()
            .map_err(|err| errors::bad_request(&err))?;

        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres
            .push_str(format!(r#"`account_id` = {}"#, account_id_u64).as_str());
    }

    Ok(())
}
