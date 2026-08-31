use async_trait::async_trait;
use sqlx::{types::Json, MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{authcode::AuthCode, Claim, Interface, List};

#[derive(Clone, Debug)]
pub struct AuthCodeImpl {
    pool: MySqlPool,
}

impl AuthCodeImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }

    /// Atomically consume a single-use authorization code.
    ///
    /// `true` when **this** call deleted the row — the caller won
    /// the single-use race (RFC 6749 §4.1.2). `false` when the row
    /// was already gone: never issued, already redeemed, or expired.
    ///
    /// Multi-replica safe: two replicas racing the same code both
    /// attempt the `DELETE`; InnoDB row locking serializes them and
    /// exactly one sees `rows_affected == 1`. The grant must gate
    /// token issuance on this result, not on a prior read — a
    /// read-then-delete window would let a concurrent replica redeem
    /// the same code twice.
    #[tracing::instrument(skip(self))]
    pub async fn consume(&self, id: &str) -> Result<bool> {
        let result = sqlx::query(
            r#"DELETE FROM `auth_code`
            WHERE id = ?;"#,
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;
        Ok(result.rows_affected() == 1)
    }
}

#[async_trait]
impl Interface for AuthCodeImpl {
    type T = AuthCode;
    type L = ();

    #[tracing::instrument]
    async fn create(&self, content: &Self::T) -> Result<()> {
        let client_id = content
            .client_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;

        sqlx::query(
            r#"REPLACE INTO `auth_code`
            (`id`,`client_id`,`scopes`,`nonce`,`redirect_uri`,`code_challenge`,`code_challenge_method`,
            `claim`,`expiry`)
            VALUES(?,?,?,?,?,?,?,?,?);"#,
        )
        .bind(&content.id)
        .bind(client_id)
        .bind(Json(&content.scopes))
        .bind(&content.nonce)
        .bind(&content.redirect_uri)
        .bind(&content.code_challenge)
        .bind(&content.code_challenge_method)
        .bind(Json(&content.claim))
        .bind(content.expiry)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Protocol temp data is id-keyed: an existing row is an
    /// overwrite, not a conflict, so update is the same upsert as
    /// create.
    #[tracing::instrument]
    async fn update(&self, content: &Self::T) -> Result<()> {
        self.create(content).await
    }

    #[tracing::instrument]
    async fn delete(&self, input: &Self::T) -> Result<()> {
        sqlx::query(
            r#"DELETE FROM `auth_code`
            WHERE id = ?;"#,
        )
        .bind(&input.id)
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;
        Ok(())
    }

    #[tracing::instrument]
    async fn get(&self, output: &mut Self::T) -> Result<()> {
        let row = match sqlx::query(
            r#"SELECT `id`,`client_id`,`scopes`,`nonce`,`redirect_uri`,`code_challenge`,`code_challenge_method`,
            `claim`,`expiry`,`created_at`,`updated_at`
            FROM `auth_code`
            WHERE id = ?;"#)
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

        output.id = row.try_get("id").map_err(errors::any)?;
        output.client_id = row
            .try_get::<u64, _>("client_id")
            .map_err(errors::any)?
            .to_string();
        output.scopes = row
            .try_get::<Json<Vec<String>>, _>("scopes")
            .map_err(errors::any)?
            .0;
        output.nonce = row.try_get("nonce").map_err(errors::any)?;
        output.redirect_uri =
            row.try_get("redirect_uri").map_err(errors::any)?;
        output.code_challenge =
            row.try_get("code_challenge").map_err(errors::any)?;
        output.code_challenge_method =
            row.try_get("code_challenge_method").map_err(errors::any)?;
        output.claim = row
            .try_get::<Json<Claim>, _>("claim")
            .map_err(errors::any)?
            .0;
        output.expiry = row.try_get("expiry").map_err(errors::any)?;
        output.created_at = row.try_get("created_at").map_err(errors::any)?;
        output.updated_at = row.try_get("updated_at").map_err(errors::any)?;

        Ok(())
    }
    async fn list(
        &self,
        _opts: &Self::L,
        _output: &mut List<Self::T>,
    ) -> Result<()> {
        // Authorization codes are single-use, short-lived secrets —
        // enumerating them must never be possible.
        Err(errors::forbidden("auth codes cannot be listed"))
    }
}
