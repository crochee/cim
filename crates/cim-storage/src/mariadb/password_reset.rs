use async_trait::async_trait;
use sha2::{Digest, Sha256};
use sqlx::{mysql::MySqlRow, MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{password_reset::PasswordReset, Interface, List};

/// Lowercase hex SHA-256 digest of a one-time code — the only form
/// ever stored (same discipline as `hash_refresh_token`).
pub fn hash_password_reset_token(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Debug)]
pub struct PasswordResetImpl {
    pool: MySqlPool,
}

impl PasswordResetImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }

    /// Load a row by its server-side row id.
    #[tracing::instrument]
    pub async fn get_by_id(&self, id: &str) -> Result<PasswordReset> {
        let mut output = PasswordReset {
            id: id.to_owned(),
            ..Default::default()
        };
        self.get(&mut output).await?;
        Ok(output)
    }

    /// Load the row whose stored digest matches a presented code. The
    /// client only ever holds the raw code, so the confirm endpoint
    /// resolves the row through its digest.
    #[tracing::instrument]
    pub async fn get_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<PasswordReset> {
        let row = sqlx::query(
            r#"SELECT `id`,`user_id`,`purpose`,`token_hash`,`expiry`,
            `consumed_at`,`created_at`
            FROM `password_reset`
            WHERE `token_hash` = ? LIMIT 1;"#,
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(errors::any)?;
        match row {
            Some(row) => Self::decode_row(row),
            None => Err(errors::not_found("no rows")),
        }
    }

    /// Atomically claim a row: stamp `consumed_at` only while the row
    /// is still unconsumed AND unexpired. `true` = this caller won
    /// the claim; `false` = missing, already consumed, or expired —
    /// the caller must fail with the generic invalid-token error so
    /// the three outcomes stay indistinguishable on the wire.
    #[tracing::instrument]
    pub async fn consume(&self, id: &str) -> Result<bool> {
        let result = sqlx::query(
            r#"UPDATE `password_reset`
            SET `consumed_at` = now()
            WHERE id = ? AND `consumed_at` IS NULL
              AND `expiry` >= UNIX_TIMESTAMP();"#,
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;
        Ok(result.rows_affected() == 1)
    }

    fn decode_row(row: MySqlRow) -> Result<PasswordReset> {
        Ok(PasswordReset {
            id: row.try_get("id").map_err(errors::any)?,
            user_id: row
                .try_get::<u64, _>("user_id")
                .map_err(errors::any)?
                .to_string(),
            purpose: row.try_get("purpose").map_err(errors::any)?,
            token_hash: row.try_get("token_hash").map_err(errors::any)?,
            expiry: row.try_get("expiry").map_err(errors::any)?,
            consumed_at: row.try_get("consumed_at").map_err(errors::any)?,
            created_at: row.try_get("created_at").map_err(errors::any)?,
        })
    }
}

#[async_trait]
impl Interface for PasswordResetImpl {
    type T = PasswordReset;
    type L = ();

    #[tracing::instrument]
    async fn create(&self, content: &Self::T) -> Result<()> {
        let user_id = content
            .user_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"INSERT INTO `password_reset`
            (`id`,`user_id`,`purpose`,`token_hash`,`expiry`)
            VALUES(?,?,?,?,?);"#,
        )
        .bind(&content.id)
        .bind(user_id)
        .bind(&content.purpose)
        .bind(&content.token_hash)
        .bind(content.expiry)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// One-time codes are immutable after creation (consumption is
    /// `consume()`, not an update), so an id-keyed overwrite is the
    /// same as create — matching the mfa_pending pattern. Nothing in
    /// the server ever calls this.
    #[tracing::instrument]
    async fn update(&self, content: &Self::T) -> Result<()> {
        self.create(content).await
    }

    #[tracing::instrument]
    async fn delete(&self, input: &Self::T) -> Result<()> {
        sqlx::query(r#"DELETE FROM `password_reset` WHERE id = ?;"#)
            .bind(&input.id)
            .execute(&self.pool)
            .await
            .map_err(errors::any)?;
        Ok(())
    }

    #[tracing::instrument]
    async fn get(&self, output: &mut Self::T) -> Result<()> {
        let row = match sqlx::query(
            r#"SELECT `id`,`user_id`,`purpose`,`token_hash`,`expiry`,
            `consumed_at`,`created_at`
            FROM `password_reset`
            WHERE id = ?;"#,
        )
        .bind(&output.id)
        .fetch_optional(&self.pool)
        .await
        {
            Ok(v) => match v {
                Some(value) => Ok(value),
                None => Err(errors::not_found("no rows")),
            },
            Err(err) => Err(errors::any(err)),
        }?;

        *output = Self::decode_row(row)?;
        Ok(())
    }
    async fn list(
        &self,
        _opts: &Self::L,
        _output: &mut List<Self::T>,
    ) -> Result<()> {
        // One-time codes are transient internal state resolved by the
        // presented code — there is no enumeration use case.
        Err(errors::forbidden("password reset rows cannot be listed"))
    }
}

#[cfg(test)]
mod tests {
    use super::hash_password_reset_token;

    #[test]
    fn hash_is_lowercase_hex_sha256() {
        // Canonical SHA-256 of "abc", lowercase hex.
        assert_eq!(
            hash_password_reset_token("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // A uuid-shaped code hashes to exactly 64 hex chars.
        assert_eq!(
            hash_password_reset_token("6f1b0f9a-4c1a-4d5e-9f2a-1b2c3d4e5f60")
                .len(),
            64
        );
    }

    #[test]
    fn hash_is_deterministic_and_distinguishes_values() {
        let code = "4c3d2f1a-9e8b-4a6f-b7c2-1a2b3c4d5e6f";
        assert_eq!(
            hash_password_reset_token(code),
            hash_password_reset_token(code)
        );
        assert_ne!(
            hash_password_reset_token(code),
            hash_password_reset_token("4c3d2f1a-9e8b-4a6f-b7c2-1a2b3c4d5e60")
        );
    }
}
