//! m:n binding table between roles and policies. The
//! `role_assignment` table owns the principal <-> role edge; the
//! role <-> policy edge lives here so the two relations can evolve
//! independently (different columns, different write paths, different
//! cardinality expectations).

use async_trait::async_trait;
use sqlx::{MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{encode_cursor, role_policy_binding::*, Interface, List};

#[derive(Clone, Debug)]
pub struct RolePolicyBindingImpl {
    pool: MySqlPool,
    /// Read-replica pool for `list` scans when configured; `None`
    /// keeps every query on the primary.
    ro: Option<MySqlPool>,
}

impl RolePolicyBindingImpl {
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
impl Interface for RolePolicyBindingImpl {
    type T = RolePolicyBinding;
    type L = ListParams;

    #[tracing::instrument]
    async fn create(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let role_id = input
            .role_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let policy_id = input
            .policy_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        // 单一 SQL 执行：account_id 由 `role` 权威派生（list 查询无需
        // join `role` 即可租户隔离），不再单独预查。平台级 role 的
        // account_id 为 NULL，COALESCE 为 0 = 平台级绑定归属（与
        // `oidc_provider::rebind` 同一约定），避免 NOT NULL 约束击穿。
        // SELECT 未命中任何行时 INSERT 不影响任何行，据此还原
        // "role not found"。
        let result = sqlx::query(
            r#"INSERT INTO `role_policy_binding`
                (`id`,`account_id`,`role_id`,`policy_id`,`condition`)
                SELECT ?, COALESCE(r.`account_id`, 0), ?, ?, ?
                FROM `role` r
                WHERE r.`id` = ? AND r.`deleted` = 0;"#,
        )
        .bind(id)
        .bind(role_id)
        .bind(policy_id)
        .bind(input.condition.as_ref().map(|v| v.get()))
        .bind(role_id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(errors::not_found("role not found"));
        }
        Ok(())
    }

    #[tracing::instrument]
    async fn update(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let role_id = input
            .role_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let policy_id = input
            .policy_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"UPDATE `role_policy_binding`
            SET `account_id` = ?, `role_id` = ?, `policy_id` = ?, `condition` = ?
            WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(&input.account_id)
        .bind(role_id)
        .bind(policy_id)
        .bind(input.condition.as_ref().map(|v| v.get()))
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
        sqlx::query(
            r#"UPDATE `role_policy_binding`
                   SET `deleted` = `id`, `deleted_at` = now()
                 WHERE `id` = ? AND `deleted` = 0;"#,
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
            r#"SELECT `id`,`account_id`,`role_id`,`policy_id`,`condition`,`created_at`,`updated_at`
                  FROM `role_policy_binding`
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
        output.role_id = row
            .try_get::<u64, _>("role_id")
            .map_err(errors::any)?
            .to_string();
        output.policy_id = row
            .try_get::<u64, _>("policy_id")
            .map_err(errors::any)?
            .to_string();
        output.condition = row
            .try_get::<Option<String>, _>("condition")
            .map_err(errors::any)?
            .and_then(|v| serde_json::value::RawValue::from_string(v).ok());
        output.created_at = row.try_get("created_at").map_err(errors::any)?;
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
                r#"SELECT COUNT(*) as count FROM `role_policy_binding`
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
            r#"SELECT `id`,`account_id`,`role_id`,`policy_id`,`condition`,`created_at`,`updated_at`
                  FROM `role_policy_binding`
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
                role_id: row
                    .try_get::<u64, _>("role_id")
                    .map_err(errors::any)?
                    .to_string(),
                policy_id: row
                    .try_get::<u64, _>("policy_id")
                    .map_err(errors::any)?
                    .to_string(),
                condition: row
                    .try_get::<Option<String>, _>("condition")
                    .map_err(errors::any)?
                    .and_then(|v| {
                        serde_json::value::RawValue::from_string(v).ok()
                    }),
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
    if let Some(v) = &opts.role_id {
        wheres.push_str(
            format!(
                " AND `role_id` = {}",
                v.parse::<u64>().map_err(|err| errors::bad_request(&err))?
            )
            .as_str(),
        );
    }
    if let Some(v) = &opts.policy_id {
        wheres.push_str(
            format!(
                " AND `policy_id` = {}",
                v.parse::<u64>().map_err(|err| errors::bad_request(&err))?
            )
            .as_str(),
        );
    }

    Ok(())
}
