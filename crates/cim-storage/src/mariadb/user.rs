use async_trait::async_trait;
use rand::distr::SampleString;
use sqlx::{mysql::MySqlRow, MySqlPool, Row};

use cim_slo::{crypto::password::encrypt, errors, Result};

use crate::{
    encode_cursor,
    user::{ListParams, User},
    ClaimOpts, Interface, List,
};

#[derive(Clone, Debug)]
pub struct UserImpl {
    pool: MySqlPool,
    /// Read-replica pool for `list` scans when configured; `None`
    /// keeps every query on the primary.
    ro: Option<MySqlPool>,
}

impl UserImpl {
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

    /// Load a user by email address (exact match, soft-deleted rows
    /// excluded). Emails are unique per account, not globally, so a
    /// shared address resolves deterministically to the lowest id —
    /// the forgot-password flow only needs *a* matching user to mint
    /// the reset code.
    #[tracing::instrument]
    pub async fn get_by_email(&self, email: &str) -> Result<User> {
        let row = sqlx::query(
            r#"SELECT `id`,`account_id`,`desc`,`email`,`email_verified`,
                `name`,`given_name`,`family_name`,`middle_name`,`nickname`,
                `preferred_username`,`profile`,`picture`,`website`,`gender`,
                `birthdate`,`zoneinfo`,`locale`,`phone_number`,
                `phone_number_verified`,`address`,`secret`,`password`,`status`,
                `mfa_secret`,`mfa_enabled`,`attrs`,`created_at`,`updated_at`
                FROM `user`
                WHERE `email` = ? AND `deleted` = 0
                ORDER BY `id` ASC LIMIT 1;"#,
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(errors::any)?;
        match row {
            Some(row) => Self::decode_row(row),
            None => Err(errors::not_found("no rows")),
        }
    }

    /// Decode one `user` row (full column set) into the entity.
    fn decode_row(row: MySqlRow) -> Result<User> {
        let mut address = None;
        if let Some(v) = row
            .try_get::<Option<String>, _>("address")
            .map_err(errors::any)?
        {
            address = Some(serde_json::from_str(&v).map_err(errors::any)?);
        }

        let mut output = User {
            id: row
                .try_get::<u64, _>("id")
                .map_err(errors::any)?
                .to_string(),
            account_id: row
                .try_get::<u64, _>("account_id")
                .map_err(errors::any)?
                .to_string(),
            created_at: row.try_get("created_at").map_err(errors::any)?,
            updated_at: row.try_get("updated_at").map_err(errors::any)?,
            desc: row.try_get("desc").map_err(errors::any)?,
            claim: ClaimOpts {
                email: row.try_get("email").map_err(errors::any)?,
                email_verified: row
                    .try_get("email_verified")
                    .map_err(errors::any)?,
                name: row.try_get("name").map_err(errors::any)?,
                given_name: row.try_get("given_name").map_err(errors::any)?,
                family_name: row.try_get("family_name").map_err(errors::any)?,
                middle_name: row.try_get("middle_name").map_err(errors::any)?,
                nickname: row.try_get("nickname").map_err(errors::any)?,
                preferred_username: row
                    .try_get("preferred_username")
                    .map_err(errors::any)?,
                profile: row.try_get("profile").map_err(errors::any)?,
                picture: row.try_get("picture").map_err(errors::any)?,
                website: row.try_get("website").map_err(errors::any)?,
                gender: row.try_get("gender").map_err(errors::any)?,
                birthdate: row.try_get("birthdate").map_err(errors::any)?,
                zoneinfo: row.try_get("zoneinfo").map_err(errors::any)?,
                locale: row.try_get("locale").map_err(errors::any)?,
                phone_number: row
                    .try_get("phone_number")
                    .map_err(errors::any)?,
                phone_number_verified: row
                    .try_get("phone_number_verified")
                    .map_err(errors::any)?,
                address,
            },
            secret: row.try_get("secret").map_err(errors::any)?,
            password: row.try_get("password").map_err(errors::any)?,
            status: row.try_get("status").map_err(errors::any)?,
            mfa_secret: row.try_get("mfa_secret").map_err(errors::any)?,
            mfa_enabled: row.try_get("mfa_enabled").map_err(errors::any)?,
            ..Default::default()
        };
        if let Some(v) = row
            .try_get::<Option<String>, _>("attrs")
            .map_err(errors::any)?
        {
            output.attrs = Some(
                serde_json::value::RawValue::from_string(v)
                    .map_err(errors::any)?,
            );
        }
        Ok(output)
    }
}

#[async_trait]
impl Interface for UserImpl {
    type T = User;
    type L = ListParams;

    #[tracing::instrument]
    async fn create(&self, input: &Self::T) -> Result<()> {
        let mut address = None;
        if let Some(v) = &input.claim.address {
            address = Some(serde_json::to_string(&v).map_err(errors::any)?)
        }

        let secret =
            rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 64);
        let temp_password = input
            .password
            .as_ref()
            .ok_or_else(|| errors::bad_request("password is required"))?;
        let password = encrypt(temp_password, &secret)?;

        sqlx::query(
            r#"INSERT INTO `user`
            (`id`,`account_id`,`desc`,`email`,`email_verified`,
            `name`,`given_name`,`family_name`,`middle_name`,`nickname`,
            `preferred_username`,`profile`,`picture`,`website`,`gender`,
            `birthdate`,`zoneinfo`,`locale`,`phone_number`,
            `phone_number_verified`,`address`,`secret`,`password`,`status`,
            `mfa_secret`,`mfa_enabled`,`attrs`)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);"#,
        )
        .bind(&input.id)
        .bind(&input.account_id)
        .bind(&input.desc)
        .bind(&input.claim.email)
        .bind(input.claim.email_verified)
        .bind(&input.claim.name)
        .bind(&input.claim.given_name)
        .bind(&input.claim.family_name)
        .bind(&input.claim.middle_name)
        .bind(&input.claim.nickname)
        .bind(&input.claim.preferred_username)
        .bind(&input.claim.profile)
        .bind(&input.claim.picture)
        .bind(&input.claim.website)
        .bind(&input.claim.gender)
        .bind(&input.claim.birthdate)
        .bind(&input.claim.zoneinfo)
        .bind(&input.claim.locale)
        .bind(&input.claim.phone_number)
        .bind(input.claim.phone_number_verified)
        .bind(address)
        .bind(secret)
        .bind(password)
        .bind(input.status)
        .bind(&input.mfa_secret)
        .bind(input.mfa_enabled)
        .bind(input.attrs.as_ref().map(|v| v.get().to_string()))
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
        let mut address = None;
        if let Some(v) = &input.claim.address {
            address = Some(serde_json::to_string(&v).map_err(errors::any)?)
        }

        // The credential pair is only touched when the caller supplied
        // a new password. `None` preserves the stored secret/hash by
        // omitting both columns entirely — a fresh salt must never be
        // minted for an unchanged password (it would invalidate the
        // stored hash).
        if let Some(new_password) = &input.password {
            let secret =
                rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 64);
            let password = encrypt(new_password, &secret)?;
            sqlx::query(
                r#"UPDATE `user`
                SET `account_id` = ?, `desc` = ?, `email` = ?, `email_verified` = ?,
                `name` = ?, `given_name` = ?, `family_name` = ?, `middle_name` = ?,
                `nickname` = ?, `preferred_username` = ?, `profile` = ?, `picture` = ?,
                `website` = ?, `gender` = ?, `birthdate` = ?, `zoneinfo` = ?,
                `locale` = ?, `phone_number` = ?, `phone_number_verified` = ?,
                `address` = ?, `secret` = ?, `password` = ?, `status` = ?,
                `mfa_secret` = ?, `mfa_enabled` = ?, `attrs` = ?
                WHERE `id` = ? AND `deleted` = 0;"#,
            )
            .bind(&input.account_id)
            .bind(&input.desc)
            .bind(&input.claim.email)
            .bind(input.claim.email_verified)
            .bind(&input.claim.name)
            .bind(&input.claim.given_name)
            .bind(&input.claim.family_name)
            .bind(&input.claim.middle_name)
            .bind(&input.claim.nickname)
            .bind(&input.claim.preferred_username)
            .bind(&input.claim.profile)
            .bind(&input.claim.picture)
            .bind(&input.claim.website)
            .bind(&input.claim.gender)
            .bind(&input.claim.birthdate)
            .bind(&input.claim.zoneinfo)
            .bind(&input.claim.locale)
            .bind(&input.claim.phone_number)
            .bind(input.claim.phone_number_verified)
            .bind(address)
            .bind(secret)
            .bind(password)
            .bind(input.status)
            .bind(&input.mfa_secret)
            .bind(input.mfa_enabled)
            .bind(input.attrs.as_ref().map(|v| v.get().to_string()))
            .bind(id)
            .execute(&self.pool)
            .await?;
        } else {
            sqlx::query(
                r#"UPDATE `user`
                SET `account_id` = ?, `desc` = ?, `email` = ?, `email_verified` = ?,
                `name` = ?, `given_name` = ?, `family_name` = ?, `middle_name` = ?,
                `nickname` = ?, `preferred_username` = ?, `profile` = ?, `picture` = ?,
                `website` = ?, `gender` = ?, `birthdate` = ?, `zoneinfo` = ?,
                `locale` = ?, `phone_number` = ?, `phone_number_verified` = ?,
                `address` = ?, `status` = ?, `mfa_secret` = ?, `mfa_enabled` = ?, `attrs` = ?
                WHERE `id` = ? AND `deleted` = 0;"#,
            )
            .bind(&input.account_id)
            .bind(&input.desc)
            .bind(&input.claim.email)
            .bind(input.claim.email_verified)
            .bind(&input.claim.name)
            .bind(&input.claim.given_name)
            .bind(&input.claim.family_name)
            .bind(&input.claim.middle_name)
            .bind(&input.claim.nickname)
            .bind(&input.claim.preferred_username)
            .bind(&input.claim.profile)
            .bind(&input.claim.picture)
            .bind(&input.claim.website)
            .bind(&input.claim.gender)
            .bind(&input.claim.birthdate)
            .bind(&input.claim.zoneinfo)
            .bind(&input.claim.locale)
            .bind(&input.claim.phone_number)
            .bind(input.claim.phone_number_verified)
            .bind(address)
            .bind(input.status)
            .bind(&input.mfa_secret)
            .bind(input.mfa_enabled)
            .bind(input.attrs.as_ref().map(|v| v.get().to_string()))
            .bind(id)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    #[tracing::instrument]
    async fn delete(&self, input: &Self::T) -> Result<()> {
        let id = input
            .id
            .parse::<u64>()
            .map_err(|err| errors::bad_request(&err))?;
        // 单一 SQL 执行：NOT EXISTS 守卫把「两次预查 COUNT + UPDATE」
        // 合并为一条 UPDATE，存在引用时整条语句不命中任何行。
        let result = sqlx::query(
            r#"UPDATE `user` u
            SET u.`deleted` = u.`id`, u.`deleted_at` = now()
            WHERE u.`id` = ? AND u.`deleted` = 0
              AND NOT EXISTS (
                  SELECT 1 FROM `group_user` gu
                  WHERE gu.`user_id` = u.`id` AND gu.`deleted` = 0
              )
              AND NOT EXISTS (
                  SELECT 1 FROM `role_assignment` ra
                  WHERE ra.`principal_type` = 1 AND ra.`principal_id` = u.`id`
                    AND ra.`deleted` = 0
              );"#,
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;

        if result.rows_affected() != 0 {
            return Ok(());
        }

        // UPDATE 未命中：用户已不存在/已删除（幂等成功），或守卫拦截。
        // 仅在失败路径上做一次诊断查询，还原原有错误信息。
        let row = sqlx::query(
            r#"SELECT
                EXISTS(SELECT 1 FROM `user` WHERE `id` = ? AND `deleted` = 0) AS alive,
                EXISTS(SELECT 1 FROM `group_user` WHERE `user_id` = ? AND `deleted` = 0) AS in_group,
                EXISTS(
                    SELECT 1 FROM `role_assignment`
                    WHERE `principal_type` = 1 AND `principal_id` = ? AND `deleted` = 0
                ) AS has_role;"#,
        )
        .bind(id)
        .bind(id)
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(errors::any)?;

        let alive: bool = row.try_get("alive").map_err(errors::any)?;
        let in_group: bool = row.try_get("in_group").map_err(errors::any)?;
        let has_role: bool = row.try_get("has_role").map_err(errors::any)?;

        if !alive {
            return Ok(());
        }
        if in_group {
            return Err(errors::forbidden(
                &"can't delete user, because it is attached to group"
                    .to_string(),
            ));
        }
        if has_role {
            return Err(errors::forbidden(
                &"can't delete user, because it has a role assignment"
                    .to_string(),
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
            r#"SELECT `id`,`account_id`,`desc`,`email`,`email_verified`,
                `name`,`given_name`,`family_name`,`middle_name`,`nickname`,
                `preferred_username`,`profile`,`picture`,`website`,`gender`,
                `birthdate`,`zoneinfo`,`locale`,`phone_number`,
                `phone_number_verified`,`address`,`secret`,`password`,`status`,
                `mfa_secret`,`mfa_enabled`,`attrs`,`created_at`,`updated_at`
                FROM `user`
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

        *output = Self::decode_row(row)?;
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
                r#"SELECT COUNT(*) as count FROM `user`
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
                r#"SELECT `id`,`account_id`,`desc`,`email`,`email_verified`,
                `name`,`given_name`,`family_name`,`middle_name`,`nickname`,
                `preferred_username`,`profile`,`picture`,`website`,`gender`,
                `birthdate`,`zoneinfo`,`locale`,`phone_number`,
                `phone_number_verified`,`address`,`status`,`mfa_enabled`,`attrs`,`created_at`,`updated_at`
                FROM `user`
                WHERE {};"#,
                wheres,
            )))
        .fetch_all(self.list_pool())
        .await
        .map_err(errors::any)?;
        for row in rows.iter() {
            let mut address = None;
            if let Some(v) = row
                .try_get::<Option<String>, _>("address")
                .map_err(errors::any)?
            {
                address = Some(serde_json::from_str(&v).map_err(errors::any)?);
            }

            output.data.push(Self::T {
                id: row
                    .try_get::<u64, _>("id")
                    .map_err(errors::any)?
                    .to_string(),
                account_id: row
                    .try_get::<u64, _>("account_id")
                    .map_err(errors::any)?
                    .to_string(),
                desc: row.try_get("desc").map_err(errors::any)?,
                claim: ClaimOpts {
                    email: row.try_get("email").map_err(errors::any)?,
                    email_verified: row
                        .try_get("email_verified")
                        .map_err(errors::any)?,
                    name: row.try_get("name").map_err(errors::any)?,
                    given_name: row
                        .try_get("given_name")
                        .map_err(errors::any)?,
                    family_name: row
                        .try_get("family_name")
                        .map_err(errors::any)?,
                    middle_name: row
                        .try_get("middle_name")
                        .map_err(errors::any)?,
                    nickname: row.try_get("nickname").map_err(errors::any)?,
                    preferred_username: row
                        .try_get("preferred_username")
                        .map_err(errors::any)?,
                    profile: row.try_get("profile").map_err(errors::any)?,
                    picture: row.try_get("picture").map_err(errors::any)?,
                    website: row.try_get("website").map_err(errors::any)?,
                    gender: row.try_get("gender").map_err(errors::any)?,
                    birthdate: row.try_get("birthdate").map_err(errors::any)?,
                    zoneinfo: row.try_get("zoneinfo").map_err(errors::any)?,
                    locale: row.try_get("locale").map_err(errors::any)?,
                    phone_number: row
                        .try_get("phone_number")
                        .map_err(errors::any)?,
                    phone_number_verified: row
                        .try_get("phone_number_verified")
                        .map_err(errors::any)?,
                    address,
                },
                secret: None,
                password: None,
                status: row.try_get("status").map_err(errors::any)?,
                mfa_secret: None,
                mfa_enabled: row.try_get("mfa_enabled").map_err(errors::any)?,
                attrs: row
                    .try_get::<Option<String>, _>("attrs")
                    .map_err(errors::any)?
                    .map(|v| {
                        serde_json::value::RawValue::from_string(v)
                            .map_err(errors::any)
                    })
                    .transpose()?,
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
        wheres.push_str(format!(r#"`id` IN (SELECT `user_id` FROM `group_user` WHERE `group_id` = {} AND `deleted` = 0)"#,
            group_id_u64).as_str());
    };
    Ok(())
}
