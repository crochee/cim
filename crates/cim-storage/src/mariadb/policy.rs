use async_trait::async_trait;
use sqlx::{types::Json, MySqlPool, Row};

use cim_pim::{Request, Statement};
use cim_slo::{errors, Result};

use crate::{
    convert::convert_param,
    encode_cursor,
    policy::{ListParams, Policy, StatementStore},
    Interface, List,
};

#[derive(Clone, Debug)]
pub struct PolicyImpl {
    pool: MySqlPool,
    /// Read-replica pool for `list` scans when configured; `None`
    /// keeps every query on the primary.
    ro: Option<MySqlPool>,
}

impl PolicyImpl {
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

    /// Every statement of the policies bound to `role_id` via
    /// `role_policy_binding` — the statement set the federation gate
    /// evaluates over an assertion's claims. The PDP resolves the
    /// same tables by subject; this is the role-scoped variant the
    /// federation path needs.
    pub async fn statements_for_role(
        &self,
        role_id: &str,
    ) -> Result<Vec<Statement>> {
        let role_id_u = role_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let rows = sqlx::query(
            r#"SELECT p.`statement`, rpb.`condition`
                 FROM `policy` p
                 INNER JOIN `role_policy_binding` rpb
                     ON rpb.`policy_id` = p.id
                    AND rpb.`role_id` = ?
                    AND rpb.`deleted` = 0
                WHERE p.`deleted` = 0"#,
        )
        .bind(role_id_u)
        .fetch_all(&self.pool)
        .await
        .map_err(errors::any)?;
        let mut statements: Vec<Statement> = Vec::new();
        for row in rows {
            let stmt: sqlx::types::Json<Vec<Statement>> =
                row.try_get("statement").map_err(errors::any)?;
            let mut per_policy = stmt.0;
            // The binding condition on the role->policy edge applies
            // to every statement of the policy it attached (same
            // conjunctive semantics as `get_statement`).
            if let Some(cond) = row
                .try_get::<Option<String>, _>("condition")
                .map_err(errors::any)?
            {
                let extra: std::collections::HashMap<
                    String,
                    cim_pim::JsonCondition,
                > = serde_json::from_str(&cond).map_err(errors::any)?;
                for statement in per_policy.iter_mut() {
                    merge_conditions(statement, &extra)?;
                }
            }
            statements.extend(per_policy);
        }
        Ok(statements)
    }
}

#[async_trait]
impl Interface for PolicyImpl {
    type T = Policy;
    type L = ListParams;

    #[tracing::instrument]
    async fn create(&self, input: &Self::T) -> Result<()> {
        sqlx::query(
            r#"INSERT INTO `policy`
            (`id`,`account_id`,`desc`,`version`,`statement`)
            VALUES(?,?,?,?,?);"#,
        )
        .bind(&input.id)
        .bind(&input.account_id)
        .bind(&input.desc)
        .bind(&input.version)
        .bind(Json(&input.statement))
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    #[tracing::instrument]
    async fn update(&self, input: &Self::T) -> Result<()> {
        sqlx::query(
            r#"UPDATE `policy`
            SET `account_id` = ?, `desc` = ?, `version` = ?, `statement` = ?
            WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(&input.account_id)
        .bind(&input.desc)
        .bind(&input.version)
        .bind(Json(&input.statement))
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
        // 单一 SQL 执行：NOT EXISTS 守卫把「预查 COUNT + UPDATE」合并为
        // 一条 UPDATE。策略仍被角色引用（role_policy_binding）时整条
        // 语句不命中任何行，PDP 不会静默丢失 statement。
        let result = sqlx::query(
            r#"UPDATE `policy` p
            SET p.`deleted` = p.`id`, p.`deleted_at` = now()
            WHERE p.`id` = ? AND p.`deleted` = 0
              AND NOT EXISTS (
                  SELECT 1 FROM `role_policy_binding` rpb
                  WHERE rpb.`policy_id` = p.`id` AND rpb.`deleted` = 0
              );"#,
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;

        if result.rows_affected() != 0 {
            return Ok(());
        }

        // UPDATE 未命中：策略已不存在/已删除（幂等成功），或仍被引用。
        // 仅在失败路径上做一次诊断查询，还原原有错误信息。
        let row = sqlx::query(
            r#"SELECT
                EXISTS(SELECT 1 FROM `policy` WHERE `id` = ? AND `deleted` = 0) AS alive,
                EXISTS(
                    SELECT 1 FROM `role_policy_binding`
                    WHERE `policy_id` = ? AND `deleted` = 0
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
                &"can't delete policy, because it is used".to_string(),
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
            r#"SELECT `id`,`account_id`,`desc`,`version`,`statement`,`created_at`,`updated_at`
                FROM `policy`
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
        output.desc = row.try_get("desc").map_err(errors::any)?;
        output.version = row.try_get("version").map_err(errors::any)?;
        output.statement = row
            .try_get::<Json<Vec<Statement>>, _>("statement")
            .map_err(errors::any)?
            .0;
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
                r#"SELECT COUNT(*) as count FROM `policy`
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

        let rows = sqlx::query(sqlx::AssertSqlSafe( format!(
                r#"SELECT `id`,`account_id`,`desc`,`version`,`statement`,`created_at`,`updated_at`
                FROM `policy`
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
                desc: row.try_get("desc").map_err(errors::any)?,
                version: row.try_get("version").map_err(errors::any)?,
                statement: row
                    .try_get::<Json<Vec<Statement>>, _>("statement")
                    .map_err(errors::any)?
                    .0,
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
    if let Some(version) = &opts.version {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(r#"`version` = "#);
        convert_param(wheres, version);
    }
    if let Some(account_id) = &opts.account_id {
        let account_id_u64: u64 = account_id
            .parse()
            .map_err(|err| errors::bad_request(&err))?;
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        // List all policies that affect the caller's account context:
        // those owned by the account itself, plus the global (NULL)
        // policies that apply to every account per PDP semantics.
        wheres.push_str(
            format!(
                r#"(`account_id` IS NULL OR `account_id` = {})"#,
                account_id_u64
            )
            .as_str(),
        );
    }
    if let Some(group_id) = &opts.group_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        let group_id_u64: u64 =
            group_id.parse().map_err(|err| errors::bad_request(&err))?;
        wheres.push_str(format!(r#"`id` IN (SELECT `policy_id` FROM `role_policy_binding` rpb WHERE rpb.`role_id` IN (SELECT `role_id` FROM `role_assignment` WHERE `principal_type` = 2 AND `principal_id` = {} AND `deleted` = 0) AND rpb.`deleted` = 0)"#,
            group_id_u64).as_str());
    }
    if let Some(user_id) = &opts.user_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        let user_id_u64: u64 =
            user_id.parse().map_err(|err| errors::bad_request(&err))?;
        wheres.push_str(format!(r#"`id` IN (SELECT `policy_id` FROM `role_policy_binding` rpb WHERE rpb.`role_id` IN (SELECT `role_id` FROM `role_assignment` WHERE `principal_type` = 1 AND `principal_id` = {} AND `deleted` = 0) AND rpb.`deleted` = 0)"#,
            user_id_u64).as_str());
    }
    if let Some(role_id) = &opts.role_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        let role_id_u64: u64 =
            role_id.parse().map_err(|err| errors::bad_request(&err))?;
        wheres.push_str(format!(r#"`id` IN (SELECT `policy_id` FROM `role_policy_binding` WHERE `role_id` = {} AND `deleted` = 0)"#,
            role_id_u64).as_str());
    }
    Ok(())
}

/// Resolves the statements that apply to a request:
///
/// 1. roles assigned to the subject (user or service account),
/// 2. roles assigned to any group the subject belongs to,
/// 3. roles carried directly by the token (federation / STS),
///
/// then every policy attached to those roles, filtered by the
/// target account's chain (a3s downward propagation). Assignment
/// conditions are ANDed into each statement they unlocked.

#[async_trait]
impl StatementStore for PolicyImpl {
    async fn get_statement(&self, req: &Request) -> Result<Vec<Statement>> {
        // Accounts are flat: when the request targets an account
        // (context `account_id`), only policies attached to that
        // account or globally (account_id IS NULL) apply. Sibling
        // accounts are never affected.
        let mut chain: Vec<u64> = Vec::new();
        if let Some(v) = req
            .context
            .get("account_id")
            .filter(|v| !v.get().trim_matches('"').is_empty())
        {
            // An empty account id carries no scoping information (e.g.
            // a federated principal without a home account): treat it
            // as absent so only global policies apply instead of
            // failing the whole evaluation. Accounts are flat: the
            // scoping set is the account itself whether or not the row
            // exists (an unknown account still matches policies
            // attached to that id, plus global ones).
            let account_id: String =
                serde_json::from_str(v.get()).map_err(errors::any)?;
            let id = account_id
                .parse::<u64>()
                .map_err(|err| errors::bad_request(&err))?;
            chain.push(id);
        }

        // Roles granted by the token itself (federation / STS).
        let mut token_roles: Vec<u64> = Vec::new();
        if let Some(v) = req.context.get("token_roles") {
            let roles: Vec<String> =
                serde_json::from_str(v.get()).map_err(errors::any)?;
            for role in roles {
                token_roles.push(
                    role.parse::<u64>()
                        .map_err(|err| errors::bad_request(&err))?,
                );
            }
        }

        let mut sql = String::from(
            r#"SELECT t3.`statement`, t1.`condition`, t2.`condition` AS binding_condition
            FROM (
                (
                SELECT `role_id`, `condition` FROM `role_assignment`
                WHERE `principal_type` IN (1, 3) AND `principal_id` = ? AND `deleted` = 0
                )
                UNION
                (
                SELECT ra.`role_id`, ra.`condition`
                FROM `group_user` gu
                INNER JOIN `role_assignment` ra
                    ON ra.`principal_type` = 2 AND ra.`principal_id` = gu.`group_id` AND ra.`deleted` = 0
                WHERE gu.`user_id` = ? AND gu.`deleted` = 0
                )"#,
        );
        if !token_roles.is_empty() {
            sql.push_str(
                "\n                UNION\n                (SELECT `id`, NULL FROM `role` WHERE `id` IN (",
            );
            let mut first = true;
            for _ in token_roles.iter() {
                if !first {
                    sql.push(',');
                }
                sql.push('?');
                first = false;
            }
            sql.push_str(") AND `deleted` = 0)");
        }
        sql.push_str(
            r#"
            )
            t1
            INNER JOIN `role_policy_binding` t2
                ON t2.`role_id` = t1.`role_id`
               AND t2.`deleted` = 0
            INNER JOIN `policy` t3 ON t2.`policy_id` = t3.`id`
            WHERE t3.`deleted` = 0"#,
        );
        if !chain.is_empty() {
            sql.push_str(
                " AND (t3.`account_id` IS NULL OR t3.`account_id` IN (",
            );
            let mut first = true;
            for _ in chain.iter() {
                if !first {
                    sql.push(',');
                }
                sql.push('?');
                first = false;
            }
            sql.push_str("))");
        }
        sql.push(';');

        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(req.subject.clone())
            .bind(req.subject.clone());
        for id in token_roles.iter() {
            query = query.bind(*id);
        }
        for id in chain.iter() {
            query = query.bind(*id);
        }
        let rows = query.fetch_all(&self.pool).await.map_err(errors::any)?;

        let mut result = Vec::with_capacity(rows.len());
        for row in rows.iter() {
            let v =
                row.try_get::<String, _>("statement").map_err(errors::any)?;
            let mut statements: Vec<Statement> =
                serde_json::from_str(&v).map_err(errors::any)?;
            // AND the role-assignment condition into each statement
            // it unlocked, then the role-policy-binding condition on
            // the edge that attached the policy. All conditions that
            // constrain the same key must hold — colliding keys are
            // composed via the And condition, never dropped.
            let assignment_condition = row
                .try_get::<Option<String>, _>("condition")
                .map_err(errors::any)?;
            if let Some(cond) = assignment_condition {
                let extra: std::collections::HashMap<
                    String,
                    cim_pim::JsonCondition,
                > = serde_json::from_str(&cond).map_err(errors::any)?;
                for statement in statements.iter_mut() {
                    merge_conditions(statement, &extra)?;
                }
            }
            let binding_condition = row
                .try_get::<Option<String>, _>("binding_condition")
                .map_err(errors::any)?;
            if let Some(cond) = binding_condition {
                let extra: std::collections::HashMap<
                    String,
                    cim_pim::JsonCondition,
                > = serde_json::from_str(&cond).map_err(errors::any)?;
                for statement in statements.iter_mut() {
                    merge_conditions(statement, &extra)?;
                }
            }
            result.append(&mut statements);
        }
        Ok(result)
    }
}

/// Merge an extra condition map into a statement's condition set.
///
/// Conditions are conjunctive (AWS IAM / OPA / Cedar semantics): when
/// the incoming map constrains a key the statement already
/// constrains, BOTH must hold. The single-condition-per-key model is
/// preserved by composing the pair under the `And` condition type
/// (`{"type": "And", "options": [existing, incoming]}`) instead of
/// dropping one — the old `or_insert` merge silently widened every
/// bind-time scoping condition.
fn merge_conditions(
    statement: &mut Statement,
    extra: &std::collections::HashMap<String, cim_pim::JsonCondition>,
) -> Result<()> {
    if extra.is_empty() {
        return Ok(());
    }
    let conditions = statement.conditions.get_or_insert_with(Default::default);
    for (key, incoming) in extra.iter() {
        match conditions.get(key) {
            None => {
                conditions.insert(key.clone(), incoming.clone());
            }
            Some(existing) => {
                let combined = cim_pim::JsonCondition {
                    jtype: "And".to_owned(),
                    options: serde_json::value::to_raw_value(
                        &serde_json::json!([existing, incoming]),
                    )
                    .map_err(errors::any)?,
                };
                conditions.insert(key.clone(), combined);
            }
        }
    }
    Ok(())
}

#[async_trait]
impl<T: StatementStore + Sync> StatementStore for Vec<T> {
    async fn get_statement(&self, req: &Request) -> Result<Vec<Statement>> {
        let mut result = Vec::with_capacity(self.len());
        for store in self.iter() {
            result.append(&mut store.get_statement(req).await?);
        }
        Ok(result)
    }
}
