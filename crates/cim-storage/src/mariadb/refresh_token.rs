use async_trait::async_trait;
use sqlx::{types::Json, MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{
    encode_cursor, refresh_token::ListParams, refresh_token::RefreshToken,
    Claim, Interface, List,
};
#[derive(Clone, Debug)]
pub struct RefreshTokenImpl {
    pool: MySqlPool,
}

impl RefreshTokenImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }

    /// Revoke a refresh token in place: stamp `revoked_at`. The row
    /// stays visible (the session admin lists it with the revocation
    /// marker) while the refresh grant rejects it. Idempotent — a
    /// second revoke is a no-op.
    #[tracing::instrument]
    pub async fn revoke(&self, id: &str) -> Result<()> {
        let id = id.parse::<u64>().map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"UPDATE `refresh_token`
            SET `revoked_at` = now()
            WHERE id = ? AND `deleted` = 0 AND `revoked_at` IS NULL;"#,
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;
        Ok(())
    }

    /// Compare-and-swap rotation of one refresh session.
    ///
    /// Writes `row` (token / obsolete_token / last_used_at / claim)
    /// only while the stored row still holds `expected_token` and is
    /// alive (`revoked_at IS NULL`, `deleted = 0`). `true` = this
    /// writer's rotation landed; `false` = a concurrent grant already
    /// rotated or revoked the session — the caller must treat it as a
    /// reuse (revoke the family, reject the grant).
    ///
    /// Multi-replica safe: two replicas racing the same refresh token
    /// both pass the read-time checks, but only one `UPDATE` matches
    /// the `WHERE token = ?` guard, so only one new token value is
    /// ever issued. Without this guard the last `REPLACE` wins and
    /// two different tokens leave the `/token` endpoint for one
    /// session (OAuth 2.1 BCP §4.14.2 rotation, §4.14.3 reuse).
    #[tracing::instrument]
    pub async fn rotate_cas(
        &self,
        row: &RefreshToken,
        expected_token: &str,
    ) -> Result<bool> {
        let id = row
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        let result = sqlx::query(
            r#"UPDATE `refresh_token`
            SET `token` = ?, `obsolete_token` = ?, `last_used_at` = ?,
                `claim` = ?
            WHERE id = ? AND `token` = ? AND `revoked_at` IS NULL
              AND `deleted` = 0;"#,
        )
        .bind(&row.token)
        .bind(&row.obsolete_token)
        .bind(row.last_used_at)
        .bind(Json(&row.claim))
        .bind(id)
        .bind(expected_token)
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;
        Ok(result.rows_affected() == 1)
    }
}

#[async_trait]
impl Interface for RefreshTokenImpl {
    type T = RefreshToken;
    type L = ListParams;

    #[tracing::instrument]
    async fn put(&self, content: &Self::T) -> Result<()> {
        // `client_id` is the self provider id (snowflake) minted by
        // `next_id`, or a numeric relying-party label. A strict parse
        // is the invariant check: an empty or non-numeric value means
        // a grant skipped caller identification and must fail loudly,
        // not be papered over with a sentinel.
        let client_id = content
            .client_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"REPLACE INTO `refresh_token`
            (`id`,`client_id`,`scopes`,`nonce`,`token`,`obsolete_token`,
            `claim`,`last_used_at`,`revoked_at`)
            VALUES(?,?,?,?,?,?,?,?,?);"#,
        )
        .bind(&content.id)
        .bind(client_id)
        .bind(Json(&content.scopes))
        .bind(&content.nonce)
        .bind(&content.token)
        .bind(&content.obsolete_token)
        .bind(Json(&content.claim))
        .bind(content.last_used_at)
        .bind(content.revoked_at)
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

        sqlx::query(
            r#"UPDATE `refresh_token` SET `deleted` = `id`,`deleted_at`= now()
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
            r#"SELECT `id`,`client_id`,`scopes`,`nonce`,`token`,`obsolete_token`,
            `claim`,`last_used_at`,`created_at`,`updated_at`,`revoked_at`
            FROM `refresh_token`
            WHERE id = ? AND deleted = 0;"#,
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
        output.client_id = row
            .try_get::<u64, _>("client_id")
            .map_err(errors::any)?
            .to_string();

        output.scopes = row
            .try_get::<Json<Vec<String>>, _>("scopes")
            .map_err(errors::any)?
            .0;
        output.nonce = row.try_get("nonce").map_err(errors::any)?;
        output.token = row.try_get("token").map_err(errors::any)?;
        output.obsolete_token =
            row.try_get("obsolete_token").map_err(errors::any)?;
        output.claim = row
            .try_get::<Json<Claim>, _>("claim")
            .map_err(errors::any)?
            .0;
        output.created_at = row.try_get("created_at").map_err(errors::any)?;
        output.updated_at = row.try_get("updated_at").map_err(errors::any)?;
        output.last_used_at =
            row.try_get("last_used_at").map_err(errors::any)?;
        output.revoked_at = row.try_get("revoked_at").map_err(errors::any)?;
        Ok(())
    }
    #[tracing::instrument]
    async fn list(
        &self,
        opts: &Self::L,
        output: &mut List<Self::T>,
    ) -> Result<()> {
        let mut wheres = String::from("`deleted` = 0");
        if let Some(v) = &opts.id {
            wheres.push_str(
                format!(
                    " AND `id` = {}",
                    v.parse::<u64>()
                        .map_err(|err| errors::bad_request(&err))?
                )
                .as_str(),
            );
        }
        if let Some(v) = &opts.client_id {
            wheres.push_str(
                format!(
                    " AND `client_id` = {}",
                    v.parse::<u64>()
                        .map_err(|err| errors::bad_request(&err))?
                )
                .as_str(),
            );
        }
        // `sub` lives inside the flattened claim JSON — reach it via
        // JSON_EXTRACT so the session admin surface can filter by the
        // logged-in subject.
        if let Some(v) = &opts.user_id {
            wheres.push_str(
                " AND JSON_UNQUOTE(JSON_EXTRACT(`claim`, '$.sub')) = ",
            );
            crate::convert::convert_param(&mut wheres, v);
        }
        if !opts.pagination.count_disable {
            let result = sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"SELECT COUNT(*) as count FROM `refresh_token`
                    WHERE {};"#,
                wheres,
            )))
            .fetch_one(&self.pool)
            .await
            .map_err(errors::any)?;
            output.total = result.try_get("count").map_err(errors::any)?;
        }

        opts.pagination.convert(&mut wheres)?;
        output.limit = opts.pagination.limit;

        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"SELECT `id`,`client_id`,`scopes`,`nonce`,`token`,`obsolete_token`,
            `claim`,`last_used_at`,`created_at`,`updated_at`,`revoked_at`
            FROM `refresh_token`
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
                client_id: row
                    .try_get::<u64, _>("client_id")
                    .map_err(errors::any)?
                    .to_string(),
                scopes: row
                    .try_get::<Json<Vec<String>>, _>("scopes")
                    .map_err(errors::any)?
                    .0,
                nonce: row.try_get("nonce").map_err(errors::any)?,
                token: row.try_get("token").map_err(errors::any)?,
                obsolete_token: row
                    .try_get("obsolete_token")
                    .map_err(errors::any)?,
                claim: row
                    .try_get::<Json<Claim>, _>("claim")
                    .map_err(errors::any)?
                    .0,
                created_at: row.try_get("created_at").map_err(errors::any)?,
                updated_at: row.try_get("updated_at").map_err(errors::any)?,
                last_used_at: row
                    .try_get("last_used_at")
                    .map_err(errors::any)?,
                revoked_at: row.try_get("revoked_at").map_err(errors::any)?,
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
