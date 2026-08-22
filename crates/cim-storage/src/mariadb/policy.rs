use async_trait::async_trait;
use sqlx::{types::Json, MySqlPool, Row};

use cim_pim::{Request, Statement};
use cim_slo::{errors, Result};

use crate::{
    convert::convert_param,
    policy::{ListParams, Policy, StatementStore},
    Interface, List,
};

#[derive(Clone, Debug)]
pub struct PolicyImpl {
    pool: MySqlPool,
}

impl PolicyImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl Interface for PolicyImpl {
    type T = Policy;
    type L = ListParams;

    #[tracing::instrument]
    async fn put(&self, input: &Self::T) -> Result<()> {
        sqlx::query(
            r#"REPLACE INTO `policy`
            (`id`,`account_id`,`desc`,`version`,`statement`)
            VALUES(?,?,?,?,?);"#,
        )
        .bind(&input.id)
        .bind(&input.account_id)
        .bind(&input.desc)
        .bind(&input.version)
        .bind(Json(&input.statement))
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
            r#"SELECT COUNT(*) as count FROM `policy_role` WHERE `policy_id` = ? AND `deleted` = 0"#,
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(errors::any)?.try_get::<i64,_>("count").map_err(errors::any)?!=0{
            return Err(errors::forbidden(&"can't delete policy, because it is used".to_string()));
        };
        sqlx::query(
            r#"UPDATE `policy` SET `deleted` = `id`,`deleted_at`= now()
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
            .fetch_one(&self.pool)
            .await
            .map_err(errors::any)?;

            output.total =
                policy_result.try_get("count").map_err(errors::any)?;
        }

        // 查询列表
        opts.pagination.convert(&mut wheres);

        output.limit = opts.pagination.limit;
        output.offset = opts.pagination.offset;

        let rows = sqlx::query(sqlx::AssertSqlSafe( format!(
                r#"SELECT `id`,`account_id`,`desc`,`version`,`statement`,`created_at`,`updated_at`
                FROM `policy`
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

        Ok(())
    }

    #[tracing::instrument]
    async fn count(&self, opts: &Self::L, unscoped: bool) -> Result<i64> {
        let mut wheres = String::new();
        combine_param(&mut wheres, opts)?;
        if !unscoped {
            wheres.push_str(" AND ");
            wheres.push_str(r#"`deleted` = 0"#);
        }
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"SELECT COUNT(*) as count FROM `policy`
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
        wheres
            .push_str(format!(r#"`account_id` = {}"#, account_id_u64).as_str());
    }
    if let Some(group_id) = &opts.group_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        let group_id_u64: u64 =
            group_id.parse().map_err(|err| errors::bad_request(&err))?;
        wheres.push_str(format!(r#"`id` IN (SELECT `policy_id` FROM `policy_role` pr JOIN `role_assignment` ra ON ra.`role_id` = pr.`role_id` WHERE ra.`principal_type` = 2 AND ra.`principal_id` = {} AND ra.`deleted` = 0 AND pr.`deleted` = 0)"#,
            group_id_u64).as_str());
    };
    if let Some(user_id) = &opts.user_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        let user_id_u64: u64 =
            user_id.parse().map_err(|err| errors::bad_request(&err))?;
        wheres.push_str(format!(r#"`id` IN (SELECT `policy_id` FROM `policy_role` pr JOIN `role_assignment` ra ON ra.`role_id` = pr.`role_id` WHERE ra.`principal_type` = 1 AND ra.`principal_id` = {} AND ra.`deleted` = 0 AND pr.`deleted` = 0)"#,
            user_id_u64).as_str());
    };
    if let Some(role_id) = &opts.role_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        let role_id_u64: u64 =
            role_id.parse().map_err(|err| errors::bad_request(&err))?;
        wheres.push_str(format!(r#"`id` IN (SELECT `policy_id` FROM `policy_role` WHERE `role_id` = {} AND `deleted` = 0)"#,
            role_id_u64).as_str());
    }
    Ok(())
}

#[async_trait]
impl StatementStore for PolicyImpl {
    /// Resolves the statements that apply to a request:
    ///
    /// 1. roles assigned to the subject (user or service account),
    /// 2. roles assigned to any group the subject belongs to,
    /// 3. roles carried directly by the token (federation / STS),
    ///
    /// then every policy attached to those roles, filtered by the
    /// target account's chain (a3s downward propagation). Assignment
    /// conditions are ANDed into each statement they unlocked.
    async fn get_statement(&self, req: &Request) -> Result<Vec<Statement>> {
        // a3s-style downward propagation: when the request targets an
        // account (context `account_id`), only policies attached to that
        // account, one of its ancestors, or globally (account_id IS NULL)
        // apply. Policies can never affect sibling or parent accounts.
        let mut chain: Vec<u64> = Vec::new();
        if let Some(v) = req.context.get("account_id") {
            let account_id: String =
                serde_json::from_str(v.get()).map_err(errors::any)?;
            let id = account_id
                .parse::<u64>()
                .map_err(|err| errors::bad_request(&err))?;
            let rows = sqlx::query(
                r#"WITH RECURSIVE `chain` AS (
                    SELECT `id`, `parent_id` FROM `account` WHERE `id` = ? AND `deleted` = 0
                    UNION ALL
                    SELECT a.`id`, a.`parent_id` FROM `account` a
                    INNER JOIN `chain` c ON a.`id` = c.`parent_id`
                    WHERE a.`deleted` = 0
                )
                SELECT `id` FROM `chain`;"#,
            )
            .bind(id)
            .fetch_all(&self.pool)
            .await
            .map_err(errors::any)?;
            chain = rows
                .iter()
                .map(|row| row.try_get::<u64, _>("id").map_err(errors::any))
                .collect::<std::result::Result<Vec<u64>, _>>()?;
            if chain.is_empty() {
                // Unknown account: only policies attached to the id
                // itself (if any) plus global ones apply.
                chain.push(id);
            }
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
            r#"SELECT t3.`statement`, t1.`condition`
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
            INNER JOIN `policy_role` t2 ON t1.`role_id` = t2.`role_id` AND t2.`deleted` = 0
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
            // AND the assignment condition into each statement it
            // unlocked; on key conflicts the statement's own condition
            // stays (it is already a constraint on that key).
            let assignment_condition = row
                .try_get::<Option<String>, _>("condition")
                .map_err(errors::any)?;
            if let Some(cond) = assignment_condition {
                let extra: std::collections::HashMap<
                    String,
                    cim_pim::JsonCondition,
                > = serde_json::from_str(&cond).map_err(errors::any)?;
                for statement in statements.iter_mut() {
                    let conditions = statement
                        .conditions
                        .get_or_insert_with(Default::default);
                    for (k, v) in extra.iter() {
                        conditions
                            .entry(k.clone())
                            .or_insert_with(|| v.clone());
                    }
                }
            }
            result.append(&mut statements);
        }
        Ok(result)
    }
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
