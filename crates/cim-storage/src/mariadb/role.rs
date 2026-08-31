use async_trait::async_trait;
use sqlx::{MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{
    encode_cursor,
    role::{ListParams, Role},
    Interface, List,
};

#[derive(Clone, Debug)]
pub struct RoleImpl {
    pool: MySqlPool,
    /// Read-replica pool for `list` scans when configured; `None`
    /// keeps every query on the primary.
    ro: Option<MySqlPool>,
}

impl RoleImpl {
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
impl Interface for RoleImpl {
    type T = Role;
    type L = ListParams;

    #[tracing::instrument]
    async fn create(&self, input: &Self::T) -> Result<()> {
        // Platform-global roles share one namespace: the UNIQUE
        // `(account_id, name, deleted)` index does not cover NULL
        // account_id (MySQL/MariaDB unique indexes skip NULLs), so
        // two global roles could otherwise collide by name. Check
        // explicitly. (A concurrent create can still race the check —
        // creating a global role is a low-frequency platform
        // operation, and the later create fails loudly.)
        if input.account_id.is_none() {
            let duplicate: i64 = sqlx::query_scalar(
                r#"SELECT COUNT(*) FROM `role`
                    WHERE `account_id` IS NULL AND `name` = ? AND `deleted` = 0
                      AND `id` != ?"#,
            )
            .bind(&input.name)
            .bind(&input.id)
            .fetch_one(&self.pool)
            .await
            .map_err(errors::any)?;
            if duplicate > 0 {
                return Err(errors::bad_request(&format!(
                    "a platform-global role named '{}' already exists",
                    input.name
                )));
            }
        }
        let account_id = input
            .account_id
            .as_deref()
            .map(|v| v.parse::<u64>().map_err(|err| errors::bad_request(&err)))
            .transpose()?;
        sqlx::query(
            r#"INSERT INTO `role`
            (`id`,`account_id`,`name`,`desc`)
            VALUES(?,?,?,?);"#,
        )
        .bind(&input.id)
        .bind(account_id)
        .bind(&input.name)
        .bind(&input.desc)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    #[tracing::instrument]
    async fn update(&self, input: &Self::T) -> Result<()> {
        // Same namespace guard as create: renaming a platform-global
        // role onto an existing global name would otherwise bypass the
        // UNIQUE index (it skips NULL account_id). The row being
        // updated is excluded from the collision count.
        if input.account_id.is_none() {
            let duplicate: i64 = sqlx::query_scalar(
                r#"SELECT COUNT(*) FROM `role`
                    WHERE `account_id` IS NULL AND `name` = ? AND `deleted` = 0
                      AND `id` != ?"#,
            )
            .bind(&input.name)
            .bind(&input.id)
            .fetch_one(&self.pool)
            .await
            .map_err(errors::any)?;
            if duplicate > 0 {
                return Err(errors::bad_request(&format!(
                    "a platform-global role named '{}' already exists",
                    input.name
                )));
            }
        }
        let account_id = input
            .account_id
            .as_deref()
            .map(|v| v.parse::<u64>().map_err(|err| errors::bad_request(&err)))
            .transpose()?;
        sqlx::query(
            r#"UPDATE `role`
            SET `account_id` = ?, `name` = ?, `desc` = ?
            WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(account_id)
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
            r#"UPDATE `role` r
            SET r.`deleted` = r.`id`, r.`deleted_at` = now()
            WHERE r.`id` = ? AND r.`deleted` = 0
              AND NOT EXISTS (
                  SELECT 1 FROM `role_assignment` ra
                  WHERE ra.`role_id` = r.`id` AND ra.`deleted` = 0
              )
              AND NOT EXISTS (
                  SELECT 1 FROM `role_policy_binding` rpb
                  WHERE rpb.`role_id` = r.`id` AND rpb.`deleted` = 0
              );"#,
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;

        if result.rows_affected() != 0 {
            return Ok(());
        }

        // UPDATE 未命中：角色已不存在/已删除（幂等成功），或守卫拦截。
        // 仅在失败路径上做一次诊断查询，还原原有错误信息。
        let row = sqlx::query(
            r#"SELECT
                EXISTS(SELECT 1 FROM `role` WHERE `id` = ? AND `deleted` = 0) AS alive,
                EXISTS(SELECT 1 FROM `role_assignment` WHERE `role_id` = ? AND `deleted` = 0) AS attached,
                EXISTS(SELECT 1 FROM `role_policy_binding` WHERE `role_id` = ? AND `deleted` = 0) AS has_policy;"#,
        )
        .bind(id)
        .bind(id)
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(errors::any)?;

        let alive: bool = row.try_get("alive").map_err(errors::any)?;
        let attached: bool = row.try_get("attached").map_err(errors::any)?;
        let has_policy: bool =
            row.try_get("has_policy").map_err(errors::any)?;

        if !alive {
            return Ok(());
        }
        if attached {
            return Err(errors::forbidden(
                &"can't delete role, because it is attached to user"
                    .to_string(),
            ));
        }
        if has_policy {
            return Err(errors::forbidden(
                &"can't delete role, because a policy is attached to it"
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
                FROM `role`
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
                r#"SELECT COUNT(*) as count FROM `role`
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
                FROM `role`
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
                    .try_get::<Option<u64>, _>("account_id")
                    .map_err(errors::any)?
                    .map(|v| v.to_string()),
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

    // Tenant visibility: an account-scoped caller sees its own rows
    // plus platform-global (NULL) rows — never another account's
    // roles. Platform callers leave this unset and see all.
    if let Some(account_id) = &opts.visible_account_id {
        let account_id_u64: u64 = account_id
            .parse()
            .map_err(|err| errors::bad_request(&err))?;
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(
            format!(
                r#"(`account_id` IS NULL OR `account_id` = {})"#,
                account_id_u64
            )
            .as_str(),
        );
    }

    if let Some(user_id) = &opts.user_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        let user_id_u64: u64 =
            user_id.parse().map_err(|err| errors::bad_request(&err))?;
        wheres.push_str(format!(r#"`id` IN (SELECT `role_id` FROM `role_assignment` WHERE `principal_type` = 1 AND `principal_id` = {} AND `deleted` = 0)"#,
            user_id_u64).as_str());
    };
    Ok(())
}
