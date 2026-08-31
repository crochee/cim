use async_trait::async_trait;
use sqlx::{mysql::MySqlRow, types::Json, MySqlPool, Row};

use cim_slo::{errors, Result};

use crate::{mfa_pending::MfaPending, Claim, Interface, List};

#[derive(Clone, Debug)]
pub struct MfaPendingImpl {
    pool: MySqlPool,
}

impl MfaPendingImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }

    /// Load the pending second-factor challenge by the `auth_request`
    /// state it belongs to. The row `id` is a server-side UUID, so
    /// the login flow keys its lookup on the state, exactly like
    /// `auth_request`'s `get_by_state`.
    #[tracing::instrument]
    pub async fn get_by_state(&self, state: &str) -> Result<MfaPending> {
        let row = sqlx::query(
            r#"SELECT `id`,`user_id`,`claim`,`state`,`expiry`,`created_at`
            FROM `mfa_pending`
            WHERE `state` = ? LIMIT 1;"#,
        )
        .bind(state)
        .fetch_optional(&self.pool)
        .await
        .map_err(errors::any)?;
        match row {
            Some(row) => Self::decode_row(row),
            None => Err(errors::not_found("no rows")),
        }
    }

    /// Drop every challenge bound to one state. Used by the password
    /// leg before inserting a fresh challenge, so a re-login while an
    /// old challenge is still pending leaves exactly one live row per
    /// state.
    #[tracing::instrument]
    pub async fn delete_by_state(&self, state: &str) -> Result<()> {
        sqlx::query(r#"DELETE FROM `mfa_pending` WHERE `state` = ?;"#)
            .bind(state)
            .execute(&self.pool)
            .await
            .map_err(errors::any)?;
        Ok(())
    }

    fn decode_row(row: MySqlRow) -> Result<MfaPending> {
        Ok(MfaPending {
            id: row.try_get("id").map_err(errors::any)?,
            user_id: row
                .try_get::<u64, _>("user_id")
                .map_err(errors::any)?
                .to_string(),
            claim: row
                .try_get::<Json<Claim>, _>("claim")
                .map_err(errors::any)?
                .0,
            state: row.try_get("state").map_err(errors::any)?,
            expiry: row.try_get("expiry").map_err(errors::any)?,
            created_at: row.try_get("created_at").map_err(errors::any)?,
        })
    }
}

#[async_trait]
impl Interface for MfaPendingImpl {
    type T = MfaPending;
    type L = ();

    #[tracing::instrument]
    async fn create(&self, content: &Self::T) -> Result<()> {
        let user_id = content
            .user_id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        sqlx::query(
            r#"INSERT INTO `mfa_pending`
            (`id`,`user_id`,`claim`,`state`,`expiry`)
            VALUES(?,?,?,?,?);"#,
        )
        .bind(&content.id)
        .bind(user_id)
        .bind(Json(&content.claim))
        .bind(&content.state)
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
        sqlx::query(r#"DELETE FROM `mfa_pending` WHERE id = ?;"#)
            .bind(&input.id)
            .execute(&self.pool)
            .await
            .map_err(errors::any)?;
        Ok(())
    }

    #[tracing::instrument]
    async fn get(&self, output: &mut Self::T) -> Result<()> {
        let row = match sqlx::query(
            r#"SELECT `id`,`user_id`,`claim`,`state`,`expiry`,`created_at`
            FROM `mfa_pending`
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
        // Pending second-factor challenges are transient internal
        // state keyed by auth-request state — there is no enumeration
        // use case.
        Err(errors::forbidden("mfa pending rows cannot be listed"))
    }
}
