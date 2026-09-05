use async_trait::async_trait;
use sqlx::{MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{
    account::{Account, ListParams},
    encode_cursor, Interface, List,
};

#[derive(Clone, Debug)]
pub struct AccountImpl {
    pool: MySqlPool,
}

impl AccountImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }

    /// Returns the account itself. Accounts are flat (no parent tree),
    /// so a chain is at most the account's own id; unknown ids yield
    /// an empty chain. Kept as a method so restricted-token and
    /// authorization call sites stay shape-stable.
    #[tracing::instrument]
    pub async fn chain(&self, account_id: &str) -> Result<Vec<String>> {
        let id = account_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let row = sqlx::query(
            r#"SELECT `id` FROM `account` WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(errors::any)?;
        let mut chain = Vec::new();
        if let Some(row) = row {
            chain.push(
                row.try_get::<u64, _>("id")
                    .map_err(errors::any)?
                    .to_string(),
            );
        }
        Ok(chain)
    }

    /// Platform boundary: true when any account in the chain carries
    /// the explicit `platform` marker (stamped once at bootstrap).
    /// The marker replaces the old min-id heuristic, which
    /// misclassified tenants as platform once the account list
    /// outgrew the paged scan and silently promoted the next-oldest
    /// account when the bootstrap account was soft-deleted.
    #[tracing::instrument]
    pub async fn is_platform(&self, chain: &[String]) -> Result<bool> {
        if chain.is_empty() {
            return Ok(false);
        }
        // One static-shaped query: the chain is at most a handful of
        // ids (flat accounts -> the target itself). The SQL is a
        // fixed template plus one '?' per chain entry — never
        // caller-controlled text.
        let mut sql = String::from(
            "SELECT COUNT(*) AS n FROM `account` \
             WHERE `deleted` = 0 AND `platform` = 1 AND `id` IN (",
        );
        let mut first = true;
        for _ in chain.iter() {
            if !first {
                sql.push(',');
            }
            sql.push('?');
            first = false;
        }
        sql.push(')');
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
        for id in chain.iter() {
            let parsed =
                id.parse::<u64>().map_err(|err| errors::bad_request(&err))?;
            query = query.bind(parsed);
        }
        let row = query.fetch_one(&self.pool).await.map_err(errors::any)?;
        // COUNT(*) is a signed BIGINT on MySQL/MariaDB; decoding into
        // u64 fails at runtime and fail-closes every platform check.
        let n: i64 = row.try_get("n").map_err(errors::any)?;
        Ok(n > 0)
    }

    /// Stamp the explicit platform marker. Bootstrap only — the
    /// bootstrap account is minted while the platform is empty, and
    /// its `platform` flag is what the authorization layer trusts
    /// from then on.
    #[tracing::instrument]
    pub async fn mark_platform(&self, account_id: &str) -> Result<()> {
        let id = account_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"UPDATE `account`
            SET `platform` = 1
            WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[async_trait]
impl Interface for AccountImpl {
    type T = Account;
    type L = ListParams;

    #[tracing::instrument]
    async fn create(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"INSERT INTO `account`
            (`id`,`name`,`desc`)
            VALUES(?,?,?);"#,
        )
        .bind(id)
        .bind(&input.name)
        .bind(&input.desc)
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
        sqlx::query(
            r#"UPDATE `account`
            SET `name` = ?, `desc` = ?
            WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(&input.name)
        .bind(&input.desc)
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
        // 单一 SQL 执行：NOT EXISTS 守卫把「6 次预查 COUNT + UPDATE」
        // 合并为一条 UPDATE。任一 account 域内资源仍存活时整条语句
        // 不命中任何行，避免软删容器后孤儿数据（无 DB 级级联）。
        let result = sqlx::query(
            r#"UPDATE `account` a
            SET a.`deleted` = a.`id`, a.`deleted_at` = now()
            WHERE a.`id` = ? AND a.`deleted` = 0
              AND NOT EXISTS (SELECT 1 FROM `user` WHERE `account_id` = a.`id` AND `deleted` = 0)
              AND NOT EXISTS (SELECT 1 FROM `group` WHERE `account_id` = a.`id` AND `deleted` = 0)
              AND NOT EXISTS (SELECT 1 FROM `role` WHERE `account_id` = a.`id` AND `deleted` = 0)
              AND NOT EXISTS (SELECT 1 FROM `policy` WHERE `account_id` = a.`id` AND `deleted` = 0)
              AND NOT EXISTS (SELECT 1 FROM `service_account` WHERE `account_id` = a.`id` AND `deleted` = 0)
              AND NOT EXISTS (SELECT 1 FROM `role_policy_binding` WHERE `account_id` = a.`id` AND `deleted` = 0);"#,
        )
        .bind(id)
        .execute(&self.pool).await?;

        if result.rows_affected() != 0 {
            return Ok(());
        }

        // UPDATE 未命中：账户已不存在/已删除（幂等成功），或守卫拦截。
        // 仅在失败路径上做一次诊断查询，定位第一个仍有存量数据的表，
        // 还原原有错误信息。
        let row = sqlx::query(
            r#"SELECT
                EXISTS(SELECT 1 FROM `account` WHERE `id` = ? AND `deleted` = 0) AS alive,
                CASE
                    WHEN EXISTS(SELECT 1 FROM `user` WHERE `account_id` = ? AND `deleted` = 0) THEN 'user'
                    WHEN EXISTS(SELECT 1 FROM `group` WHERE `account_id` = ? AND `deleted` = 0) THEN 'group'
                    WHEN EXISTS(SELECT 1 FROM `role` WHERE `account_id` = ? AND `deleted` = 0) THEN 'role'
                    WHEN EXISTS(SELECT 1 FROM `policy` WHERE `account_id` = ? AND `deleted` = 0) THEN 'policy'
                    WHEN EXISTS(SELECT 1 FROM `service_account` WHERE `account_id` = ? AND `deleted` = 0) THEN 'service_account'
                    WHEN EXISTS(SELECT 1 FROM `role_policy_binding` WHERE `account_id` = ? AND `deleted` = 0) THEN 'role_policy_binding'
                    ELSE NULL
                END AS blocker;"#,
        )
        .bind(id)
        .bind(id)
        .bind(id)
        .bind(id)
        .bind(id)
        .bind(id)
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(errors::any)?;

        let alive: bool = row.try_get("alive").map_err(errors::any)?;
        let blocker: Option<String> =
            row.try_get("blocker").map_err(errors::any)?;

        if !alive {
            return Ok(());
        }
        if let Some(label) = blocker {
            return Err(errors::forbidden(&format!(
                "can't delete account, because it still contains {label} rows"
            )));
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
            r#"SELECT `id`,`name`,`desc`,`created_at`,`updated_at`
                FROM `account`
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
            let result = sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"SELECT COUNT(*) as count FROM `account`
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

        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"SELECT `id`,`name`,`desc`,`created_at`,`updated_at`
                FROM `account`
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

    if let Some(name) = &opts.name {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(r#"`name` = "#);
        crate::convert::convert_param(wheres, name);
    }

    Ok(())
}
