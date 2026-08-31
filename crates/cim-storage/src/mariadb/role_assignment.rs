use async_trait::async_trait;
use serde_json::value::RawValue;
use sqlx::{MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{
    encode_cursor,
    role_assignment::{ListParams, PrincipalType, RoleAssignment},
    Interface, List,
};

#[derive(Clone, Debug)]
pub struct RoleAssignmentImpl {
    pool: MySqlPool,
    /// Read-replica pool for `list` scans when configured; `None`
    /// keeps every query on the primary.
    ro: Option<MySqlPool>,
}

impl RoleAssignmentImpl {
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
impl Interface for RoleAssignmentImpl {
    type T = RoleAssignment;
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
        // 单一 SQL 执行：account_id 由 `role` 权威派生（存储层重推导，
        // 调用方无法造成脱同步），不再单独预查。平台级 role 的
        // account_id 为 NULL，COALESCE 为 0 = 平台级绑定归属，避免
        // NOT NULL 约束击穿。SELECT 未命中任何行时 INSERT 不影响
        // 任何行，据此还原 "role not found"。
        let result = sqlx::query(
            r#"INSERT INTO `role_assignment`
            (`id`,`account_id`,`role_id`,`principal_type`,`principal_id`,`condition`)
            SELECT ?, COALESCE(r.`account_id`, 0), ?, ?, ?, ?
            FROM `role` r
            WHERE r.`id` = ? AND r.`deleted` = 0;"#,
        )
        .bind(id)
        .bind(role_id)
        .bind(u8::from(&input.principal_type))
        .bind(&input.principal_id)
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
        sqlx::query(
            r#"UPDATE `role_assignment`
            SET `account_id` = ?, `role_id` = ?, `principal_type` = ?,
                `principal_id` = ?, `condition` = ?
            WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(&input.account_id)
        .bind(role_id)
        .bind(u8::from(&input.principal_type))
        .bind(&input.principal_id)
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
            r#"UPDATE `role_assignment` SET `deleted` = `id`,`deleted_at`= now()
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
            r#"SELECT `id`,`account_id`,`role_id`,`principal_type`,`principal_id`,`condition`,`created_at`,`updated_at`
                FROM `role_assignment`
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
        output.role_id = row
            .try_get::<u64, _>("role_id")
            .map_err(errors::any)?
            .to_string();
        output.principal_type = PrincipalType::try_from(
            row.try_get::<u8, _>("principal_type")
                .map_err(errors::any)?,
        )
        .map_err(|_| errors::bad_request("unknown principal_type"))?;
        output.principal_id =
            row.try_get("principal_id").map_err(errors::any)?;
        output.condition = row
            .try_get::<Option<String>, _>("condition")
            .map_err(errors::any)?
            .map(|v| RawValue::from_string(v).unwrap());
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
                r#"SELECT COUNT(*) as count FROM `role_assignment`
                    WHERE {};"#,
                wheres,
            )))
            .fetch_one(self.list_pool())
            .await
            .map_err(errors::any)?;

            output.total = result.try_get("count").map_err(errors::any)?;
        }

        // 查询列表
        opts.pagination.convert(&mut wheres)?;

        output.limit = opts.pagination.limit;

        let rows = sqlx::query(sqlx::AssertSqlSafe( format!(
                r#"SELECT `id`,`account_id`,`role_id`,`principal_type`,`principal_id`,`condition`,`created_at`,`updated_at`
                FROM `role_assignment`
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
                principal_type: PrincipalType::try_from(
                    row.try_get::<u8, _>("principal_type")
                        .map_err(errors::any)?,
                )
                .map_err(|_| errors::bad_request("unknown principal_type"))?,
                principal_id: row
                    .try_get("principal_id")
                    .map_err(errors::any)?,
                condition: row
                    .try_get::<Option<String>, _>("condition")
                    .map_err(errors::any)?
                    .map(|v| RawValue::from_string(v).unwrap()),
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

    if let Some(v) = &opts.role_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }

        wheres.push_str(
            format!(
                r#"`role_id` = {}"#,
                v.parse::<u64>().map_err(|err| errors::bad_request(&err))?
            )
            .as_str(),
        );
    }

    if let Some(v) = &opts.principal_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(r#"`principal_id` = "#);
        crate::convert::convert_param(wheres, v);
    }

    // Tenant scoping on the authoritative `account_id` column.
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

    Ok(())
}
