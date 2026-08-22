use async_trait::async_trait;
use sqlx::{MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{
    account::{Account, ListParams},
    Interface, List,
};

#[derive(Clone, Debug)]
pub struct AccountImpl {
    pool: MySqlPool,
}

impl AccountImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }

    /// Returns the account itself plus every ancestor, root first.
    /// Used for a3s-style downward policy propagation and restricted-token
    /// subtree checks. Unknown ids yield an empty chain.
    #[tracing::instrument]
    pub async fn chain(&self, account_id: &str) -> Result<Vec<String>> {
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
        rows.iter()
            .map(|row| {
                Ok(row
                    .try_get::<u64, _>("id")
                    .map_err(errors::any)?
                    .to_string())
            })
            .collect()
    }
}

#[async_trait]
impl Interface for AccountImpl {
    type T = Account;
    type L = ListParams;

    #[tracing::instrument]
    async fn put(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let parent_id = match &input.parent_id {
            Some(v) => Some(
                v.parse::<u64>().map_err(|err| errors::bad_request(&err))?,
            ),
            None => None,
        };
        sqlx::query(
            r#"REPLACE INTO `account`
            (`id`,`parent_id`,`name`,`desc`)
            VALUES(?,?,?,?);"#,
        )
        .bind(id)
        .bind(parent_id)
        .bind(&input.name)
        .bind(&input.desc)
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
            r#"SELECT COUNT(*) as count FROM `account` WHERE `parent_id` = ? AND `deleted` = 0"#,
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
                &"can't delete account, because it has child accounts".to_string(),
            ));
        };
        if sqlx::query(
            r#"SELECT COUNT(*) as count FROM `user` WHERE `account_id` = ? AND `deleted` = 0"#,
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
                &"can't delete account, because it is used by user".to_string(),
            ));
        };
        sqlx::query(
            r#"UPDATE `account` SET `deleted` = `id`,`deleted_at`= now()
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
            r#"SELECT `id`,`parent_id`,`name`,`desc`,`created_at`,`updated_at`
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
        output.parent_id = row
            .try_get::<Option<u64>, _>("parent_id")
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
        opts.pagination.convert(&mut wheres);

        output.limit = opts.pagination.limit;
        output.offset = opts.pagination.offset;

        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"SELECT `id`,`parent_id`,`name`,`desc`,`created_at`,`updated_at`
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
                parent_id: row
                    .try_get::<Option<u64>, _>("parent_id")
                    .map_err(errors::any)?
                    .map(|v| v.to_string()),
                name: row.try_get("name").map_err(errors::any)?,
                desc: row.try_get("desc").map_err(errors::any)?,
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
            r#"SELECT COUNT(*) as count FROM `account`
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

    if let Some(v) = &opts.parent_id {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(
            format!(
                r#"`parent_id` = {}"#,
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
