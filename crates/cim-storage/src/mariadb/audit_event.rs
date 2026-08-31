use async_trait::async_trait;
use serde_json::value::RawValue;
use sqlx::{MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{
    audit_event::{AuditEvent, ListParams},
    encode_cursor, Interface, List,
};

#[derive(Clone, Debug)]
pub struct AuditEventImpl {
    pool: MySqlPool,
    /// Read-replica pool for `list` scans when configured; `None`
    /// keeps every query on the primary.
    ro: Option<MySqlPool>,
}

impl AuditEventImpl {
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
impl Interface for AuditEventImpl {
    type T = AuditEvent;
    type L = ListParams;

    /// Append-only: plain INSERT, a second write with the same id fails
    /// instead of overwriting.
    #[tracing::instrument]
    async fn create(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let account_id = match &input.account_id {
            Some(v) => Some(
                v.parse::<u64>().map_err(|err| errors::bad_request(&err))?,
            ),
            None => None,
        };
        sqlx::query(
            r#"INSERT INTO `audit_event`
            (`id`,`account_id`,`category`,`action`,`subject`,`ip`,`detail`)
            VALUES(?,?,?,?,?,?,?);"#,
        )
        .bind(id)
        .bind(account_id)
        .bind(&input.category)
        .bind(&input.action)
        .bind(&input.subject)
        .bind(&input.ip)
        .bind(input.detail.as_ref().map(|v| v.get()))
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// The audit trail is append-only; there is no update path.
    #[tracing::instrument]
    async fn update(&self, _input: &Self::T) -> Result<()> {
        Err(errors::bad_request("audit events are append-only"))
    }

    /// The audit trail is append-only; there is no delete path.
    #[tracing::instrument]
    async fn delete(&self, _input: &Self::T) -> Result<()> {
        Err(errors::forbidden("audit events are append-only"))
    }

    #[tracing::instrument]
    async fn get(&self, output: &mut Self::T) -> Result<()> {
        let id = output
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let row = match sqlx::query(
            r#"SELECT `id`,`account_id`,`category`,`action`,`subject`,`ip`,`detail`,`created_at`
                FROM `audit_event`
                WHERE id = ?;"#,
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
        output.category = row.try_get("category").map_err(errors::any)?;
        output.action = row.try_get("action").map_err(errors::any)?;
        output.subject = row.try_get("subject").map_err(errors::any)?;
        output.ip = row.try_get("ip").map_err(errors::any)?;
        output.detail = row
            .try_get::<Option<String>, _>("detail")
            .map_err(errors::any)?
            .map(|v| RawValue::from_string(v).unwrap());
        output.created_at = row.try_get("created_at").map_err(errors::any)?;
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
        // this table has no soft-delete column, so wheres may be empty
        let where_clause = if wheres.is_empty() {
            String::new()
        } else {
            format!("WHERE {wheres}")
        };

        // 查询total
        if !opts.pagination.count_disable {
            let result = sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"SELECT COUNT(*) as count FROM `audit_event`
                    {where_clause};"#,
            )))
            .fetch_one(self.list_pool())
            .await
            .map_err(errors::any)?;

            output.total = result.try_get("count").map_err(errors::any)?;
        }

        // 查询列表: pagination.convert appends the keyset predicate,
        // ORDER BY and LIMIT to the tail; recombine with the predicate
        // captured above (the audit table has no soft-delete column).
        let mut tail = String::new();
        opts.pagination.convert(&mut tail)?;
        let full_clause = build_full_clause(&where_clause, &tail);

        output.limit = opts.pagination.limit;

        let rows = sqlx::query(sqlx::AssertSqlSafe( format!(
                r#"SELECT `id`,`account_id`,`category`,`action`,`subject`,`ip`,`detail`,`created_at`
                FROM `audit_event`
                {full_clause};"#,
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
                category: row.try_get("category").map_err(errors::any)?,
                action: row.try_get("action").map_err(errors::any)?,
                subject: row.try_get("subject").map_err(errors::any)?,
                ip: row.try_get("ip").map_err(errors::any)?,
                detail: row
                    .try_get::<Option<String>, _>("detail")
                    .map_err(errors::any)?
                    .map(|v| RawValue::from_string(v).unwrap()),
                created_at: row.try_get("created_at").map_err(errors::any)?,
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
    if let Some(v) = &opts.category {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(r#"`category` = "#);
        crate::convert::convert_param(wheres, v);
    }

    if let Some(v) = &opts.subject {
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(r#"`subject` = "#);
        crate::convert::convert_param(wheres, v);
    }

    // Tenant scoping: events recorded for this account only.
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

/// Recombine the WHERE predicate with the pagination tail into the SQL
/// clause between `FROM \`audit_event\`` and the terminating `;`.
///
/// `where_clause` is the `WHERE …` form of the combine_param output
/// (empty when the audit table had no filters), `tail` is what
/// `Pagination::convert` appended: a keyset predicate (cursor given),
/// bare `ORDER BY … LIMIT …` (no cursor), or nothing (limit 0). A
/// `WHERE` keyword is only valid when the tail actually carries a
/// predicate — prefixing it onto a bare ORDER BY/LIMIT tail yields
/// `WHERE  ORDER BY …`, a MariaDB 1064.
fn build_full_clause(where_clause: &str, tail: &str) -> String {
    if !where_clause.is_empty() {
        return format!("{where_clause} {tail}");
    }
    if tail.is_empty() {
        return String::new();
    }
    if tail.trim_start().starts_with("ORDER BY") {
        tail.to_owned()
    } else {
        format!("WHERE {tail}")
    }
}

#[cfg(test)]
mod tests {
    use super::build_full_clause;

    #[test]
    fn empty_filter_no_cursor_emits_bare_order_by() {
        assert_eq!(
            build_full_clause("", " ORDER BY `id` desc LIMIT 21"),
            " ORDER BY `id` desc LIMIT 21"
        );
    }

    #[test]
    fn empty_filter_with_cursor_prepends_where() {
        assert_eq!(
            build_full_clause("", " `id` < 123 ORDER BY `id` desc LIMIT 21"),
            "WHERE  `id` < 123 ORDER BY `id` desc LIMIT 21"
        );
    }

    #[test]
    fn predicate_with_tail_keeps_where() {
        assert_eq!(
            build_full_clause(
                "WHERE `category` = 'login'",
                " AND `id` < 123 ORDER BY `id` desc LIMIT 21"
            ),
            "WHERE `category` = 'login'  AND `id` < 123 ORDER BY `id` desc LIMIT 21"
        );
    }

    #[test]
    fn all_empty_emits_nothing() {
        assert_eq!(build_full_clause("", ""), "");
    }
}
