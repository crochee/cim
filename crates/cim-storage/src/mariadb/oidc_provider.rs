use async_trait::async_trait;
use sqlx::{MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{
    encode_cursor,
    oidc_provider::{ListParams, OidcProvider},
    Interface, List,
};

#[derive(Clone, Debug)]
pub struct OidcProviderImpl {
    pool: MySqlPool,
}

impl OidcProviderImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl Interface for OidcProviderImpl {
    type T = OidcProvider;
    type L = ListParams;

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
            r#"INSERT INTO `oidc_provider`
            (`id`,`account_id`,`name`,`issuer`,`audience`)
            VALUES(?,?,?,?,?);"#,
        )
        .bind(id)
        .bind(account_id)
        .bind(&input.name)
        .bind(&input.issuer)
        .bind(&input.audience)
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
        let account_id = match &input.account_id {
            Some(v) => Some(
                v.parse::<u64>().map_err(|err| errors::bad_request(&err))?,
            ),
            None => None,
        };
        sqlx::query(
            r#"UPDATE `oidc_provider`
            SET `account_id` = ?, `name` = ?, `issuer` = ?, `audience` = ?
            WHERE `id` = ? AND `deleted` = 0;"#,
        )
        .bind(account_id)
        .bind(&input.name)
        .bind(&input.issuer)
        .bind(&input.audience)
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
            r#"UPDATE `oidc_provider` SET `deleted` = `id`,`deleted_at`= now()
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
            r#"SELECT `id`,`account_id`,`name`,`issuer`,`audience`,`created_at`,`updated_at`
                FROM `oidc_provider`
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
        output.issuer = row.try_get("issuer").map_err(errors::any)?;
        output.audience = row.try_get("audience").map_err(errors::any)?;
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
                r#"SELECT COUNT(*) as count FROM `oidc_provider`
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

        let rows = sqlx::query(sqlx::AssertSqlSafe( format!(
                r#"SELECT `id`,`account_id`,`name`,`issuer`,`audience`,`created_at`,`updated_at`
                FROM `oidc_provider`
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
                name: row.try_get("name").map_err(errors::any)?,
                issuer: row.try_get("issuer").map_err(errors::any)?,
                audience: row.try_get("audience").map_err(errors::any)?,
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

/// The provider↔role↔policy graph, kept in storage so the admin
/// handlers and the federation service share one SQL surface.
impl OidcProviderImpl {
    /// The `role_id` the provider is bound to via
    /// `role_assignment(principal_type=OidcProvider)`.
    pub async fn role_id_for(
        &self,
        provider_id: &str,
    ) -> Result<Option<String>> {
        let row = sqlx::query(
            r#"SELECT `role_id` FROM `role_assignment`
                WHERE `principal_type` = 5 AND `principal_id` = ? AND `deleted` = 0
                LIMIT 1"#,
        )
        .bind(provider_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(errors::any)?;
        Ok(match row {
            Some(v) => Some(
                v.try_get::<u64, _>("role_id")
                    .map_err(errors::any)?
                    .to_string(),
            ),
            None => None,
        })
    }

    /// The federation `policy.id` bound to the same role the provider
    /// assumes — the `policy` row whose `role_policy_binding.role_id`
    /// shares `role_id` with the provider's
    /// `role_assignment(principal_type=OidcProvider)` row.
    ///
    /// `Ok(None)` when no provider→role binding exists yet, or when
    /// the role has no policy attached yet; `Err(bad_request)` when
    /// more than one policy shares that role (the contract is one
    /// federation policy per provider).
    pub async fn policy_id_for(
        &self,
        provider_id: &str,
    ) -> Result<Option<String>> {
        let rows = sqlx::query(
            r#"SELECT p.id
                 FROM `policy` p
                 INNER JOIN `role_policy_binding` rpb
                     ON rpb.`policy_id` = p.id
                    AND rpb.`deleted` = 0
                 INNER JOIN `role_assignment` ra_o
                     ON ra_o.`principal_type` = 5
                    AND ra_o.`principal_id` = ?
                    AND ra_o.`role_id` = rpb.`role_id`
                    AND ra_o.`deleted` = 0
                WHERE p.`deleted` = 0"#,
        )
        .bind(provider_id)
        .fetch_all(&self.pool)
        .await
        .map_err(errors::any)?;
        match rows.len() {
            0 => Ok(None),
            1 => Ok(Some(
                rows[0]
                    .try_get::<u64, _>("id")
                    .map_err(errors::any)?
                    .to_string(),
            )),
            n => Err(errors::bad_request(&format!(
                "expected at most one policy bound to oidc_provider {provider_id}, found {n}"
            ))),
        }
    }

    /// Atomically replace the provider's role edges: soft-delete every
    /// existing `role_assignment(principal_type=OidcProvider)` row for
    /// the provider and every `role_policy_binding` row for its
    /// policy, then write the new edges. `account_id` on both edges is
    /// derived from the `role` row (the stores' authoritative
    /// convention); a missing role rolls the whole transaction back.
    pub async fn rebind(
        &self,
        provider_id: &str,
        role_id: &str,
        policy_id: &str,
        assignment_id: &str,
        binding_id: &str,
    ) -> Result<()> {
        let role_id_u = role_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let policy_id_u = policy_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let assignment_id_u = assignment_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let binding_id_u = binding_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;

        let mut tx = self.pool.begin().await.map_err(errors::any)?;
        sqlx::query(
            r#"UPDATE `role_assignment`
                  SET `deleted` = `id`, `deleted_at` = now()
                WHERE `principal_type` = 5 AND `principal_id` = ?
                  AND `deleted` = 0"#,
        )
        .bind(provider_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::any)?;
        sqlx::query(
            r#"UPDATE `role_policy_binding`
                  SET `deleted` = `id`, `deleted_at` = now()
                WHERE `policy_id` = ? AND `deleted` = 0"#,
        )
        .bind(policy_id_u)
        .execute(&mut *tx)
        .await
        .map_err(errors::any)?;

        let assigned = sqlx::query(
            r#"REPLACE INTO `role_assignment`
                (`id`,`account_id`,`role_id`,`principal_type`,`principal_id`,`condition`)
                SELECT ?, COALESCE(r.`account_id`, 0), ?, 5, ?, NULL
                FROM `role` r WHERE r.`id` = ? AND r.`deleted` = 0"#,
        )
        .bind(assignment_id_u)
        .bind(role_id_u)
        .bind(provider_id)
        .bind(role_id_u)
        .execute(&mut *tx)
        .await
        .map_err(errors::any)?;
        let bound = sqlx::query(
            r#"REPLACE INTO `role_policy_binding`
                (`id`,`account_id`,`role_id`,`policy_id`,`condition`)
                SELECT ?, COALESCE(r.`account_id`, 0), ?, ?, NULL
                FROM `role` r WHERE r.`id` = ? AND r.`deleted` = 0"#,
        )
        .bind(binding_id_u)
        .bind(role_id_u)
        .bind(policy_id_u)
        .bind(role_id_u)
        .execute(&mut *tx)
        .await
        .map_err(errors::any)?;
        if assigned.rows_affected() == 0 || bound.rows_affected() == 0 {
            tx.rollback().await.map_err(errors::any)?;
            return Err(errors::not_found("role not found"));
        }
        tx.commit().await.map_err(errors::any)?;
        Ok(())
    }

    /// Soft-delete the provider's role edges in one transaction:
    /// every `role_assignment(principal_type=OidcProvider)` row for
    /// the provider and — when a policy id is known — every
    /// `role_policy_binding` row for it. The caller separately
    /// removes the policy and provider rows themselves.
    pub async fn unbind(
        &self,
        provider_id: &str,
        policy_id: Option<&str>,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(errors::any)?;
        sqlx::query(
            r#"UPDATE `role_assignment`
                  SET `deleted` = `id`, `deleted_at` = now()
                WHERE `principal_type` = 5 AND `principal_id` = ?
                  AND `deleted` = 0"#,
        )
        .bind(provider_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::any)?;
        if let Some(policy_id) = policy_id {
            let policy_id_u = policy_id
                .parse::<u64>()
                .map_err(|err| errors::bad_request(&err))?;
            sqlx::query(
                r#"UPDATE `role_policy_binding`
                      SET `deleted` = `id`, `deleted_at` = now()
                    WHERE `policy_id` = ? AND `deleted` = 0"#,
            )
            .bind(policy_id_u)
            .execute(&mut *tx)
            .await
            .map_err(errors::any)?;
        }
        tx.commit().await.map_err(errors::any)?;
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

    // Tenant visibility: an account-scoped caller sees its own rows
    // plus the global self 'cim' row (the self provider name constant
    // lives in `crates/cim-server/src/oidc/protocol.rs`; storage must
    // not depend on the server crate, so the literal is pinned here
    // with the server's bootstrap writing exactly that name) — never
    // another account's providers. Platform callers leave this unset
    // and see all.
    if let Some(account_id) = &opts.visible_account_id {
        let id = account_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        if !wheres.is_empty() {
            wheres.push_str(" AND ");
        }
        wheres.push_str(&format!(r#"(`account_id` = {id} OR `name` = 'cim')"#));
    }

    Ok(())
}
