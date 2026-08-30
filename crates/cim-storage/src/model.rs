use std::fmt;

use base64::Engine as _;
use serde::de::{
    self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor,
};
use serde::Serialize;
use validator::Validate;

use cim_slo::errors::{self, Error};
use cim_slo::regexp::check_order;

#[derive(Debug, Serialize, Default, utoipa::ToSchema)]
pub struct List<T> {
    pub data: Vec<T>,
    pub limit: u64,
    pub total: i64,
    /// Opaque keyset cursor for the next page; absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ID {
    pub id: String,
}

#[derive(Debug, Default, Validate, utoipa::ToSchema)]
pub struct Pagination {
    pub limit: u64,
    /// Opaque keyset cursor taken from a previous page's
    /// `next_cursor`; omit for the first page. The cursor pins both
    /// the boundary row and the direction.
    #[validate(length(min = 1))]
    pub cursor: Option<String>,
    /// Sort direction for the first page: `asc` or `desc` (default
    /// `desc`). The direction is embedded into the returned cursor and
    /// must stay stable across pages.
    #[validate(custom(function = "check_order"))]
    pub order: Option<String>,
    // 内部字段，不参与序列化, 标识不启用计数查询
    pub count_disable: bool,
}

/// Opaque keyset cursor for one row position: base64url of
/// `{"id":"<snowflake id>"}`. The id is the unique, monotonic primary
/// key of every collection, so it alone pins the page boundary. The
/// sort direction stays a separate `order` request param — keeping it
/// out of the cursor makes order changes cheap.
pub fn encode_cursor(id: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::json!({ "id": id }).to_string())
}

/// Decode and validate an opaque cursor, returning the boundary row id.
pub fn decode_cursor(raw: &str) -> Result<u64, Error> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|err| {
            errors::bad_request(&format!("invalid cursor: {err}"))
        })?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|err| {
            errors::bad_request(&format!("invalid cursor: {err}"))
        })?;
    let id = value
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| errors::bad_request("invalid cursor: missing id"))?;
    id.parse::<u64>()
        .map_err(|err| errors::bad_request(&format!("invalid cursor: {err}")))
}

impl<'de> Deserialize<'de> for Pagination {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        enum Field {
            Limit,
            Cursor,
            Order,
            Ignore,
        }
        impl<'de> Deserialize<'de> for Field {
            fn deserialize<D>(deserializer: D) -> Result<Field, D::Error>
            where
                D: Deserializer<'de>,
            {
                struct FieldVisitor;

                impl Visitor<'_> for FieldVisitor {
                    type Value = Field;

                    fn expecting(
                        &self,
                        formatter: &mut fmt::Formatter,
                    ) -> fmt::Result {
                        formatter.write_str("field identifier")
                    }

                    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
                    where
                        E: de::Error,
                    {
                        match value {
                            "limit" => Ok(Field::Limit),
                            "cursor" => Ok(Field::Cursor),
                            "order" => Ok(Field::Order),
                            _ => Ok(Field::Ignore),
                        }
                    }
                    fn visit_bytes<E>(
                        self,
                        value: &[u8],
                    ) -> Result<Self::Value, E>
                    where
                        E: de::Error,
                    {
                        match value {
                            b"limit" => Ok(Field::Limit),
                            b"cursor" => Ok(Field::Cursor),
                            b"order" => Ok(Field::Order),
                            _ => Ok(Field::Ignore),
                        }
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct PaginationVisitor;

        impl<'de> Visitor<'de> for PaginationVisitor {
            type Value = Pagination;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("struct Pagination")
            }

            fn visit_seq<V>(self, mut seq: V) -> Result<Pagination, V::Error>
            where
                V: SeqAccess<'de>,
            {
                let limit: String = seq
                    .next_element()?
                    .unwrap_or_else(|| Pagination::DEFAULT_LIMIT.to_string());
                let cursor: Option<String> = seq.next_element()?;
                let order: Option<String> = seq.next_element()?;
                Ok(Pagination {
                    limit: limit.parse().map_err(|err| {
                        de::Error::custom(format_args!(
                            "invalid limit: {}",
                            err
                        ))
                    })?,
                    cursor,
                    order,
                    count_disable: false,
                })
            }

            fn visit_map<V>(self, mut map: V) -> Result<Pagination, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut limit: Option<String> = None;
                let mut cursor: Option<String> = None;
                let mut order: Option<String> = None;
                while let Some(key) = MapAccess::next_key::<Field>(&mut map)? {
                    match key {
                        Field::Limit => {
                            if Option::is_some(&limit) {
                                return Err(
                                    <V::Error as de::Error>::duplicate_field(
                                        "limit",
                                    ),
                                );
                            }
                            limit = Some(MapAccess::next_value::<String>(
                                &mut map,
                            )?);
                        }
                        Field::Cursor => {
                            if Option::is_some(&cursor) {
                                return Err(
                                    <V::Error as de::Error>::duplicate_field(
                                        "cursor",
                                    ),
                                );
                            }
                            cursor = MapAccess::next_value::<Option<String>>(
                                &mut map,
                            )?;
                        }
                        Field::Order => {
                            if Option::is_some(&order) {
                                return Err(
                                    <V::Error as de::Error>::duplicate_field(
                                        "order",
                                    ),
                                );
                            }
                            order = MapAccess::next_value::<Option<String>>(
                                &mut map,
                            )?;
                        }
                        _ => {
                            let _ = MapAccess::next_value::<de::IgnoredAny>(
                                &mut map,
                            )?;
                        }
                    }
                }
                // 填写默认值
                let limit = limit
                    .unwrap_or_else(|| Pagination::DEFAULT_LIMIT.to_string());
                Ok(Pagination {
                    limit: limit.parse().map_err(|err| {
                        de::Error::custom(format_args!(
                            "invalid limit: {}",
                            err
                        ))
                    })?,
                    cursor,
                    order,
                    count_disable: false,
                })
            }
        }

        const FIELDS: &[&str] = &["limit", "cursor", "order"];
        deserializer.deserialize_struct("Pagination", FIELDS, PaginationVisitor)
    }
}

impl Pagination {
    const DEFAULT_LIMIT: &'static str = "20";

    /// Append the keyset predicate, ordering and page window to the
    /// WHERE clause. With a cursor this yields
    /// `AND `id` </> <cursor id> ORDER BY `id` <asc|desc> LIMIT <n+1>`
    /// — the +1 row lets the caller detect whether another page
    /// follows. The direction always comes from the `order` request
    /// param (default `desc`), never from the cursor.
    pub fn convert(&self, wheres: &mut String) -> Result<(), Error> {
        let mut order =
            self.order.as_deref().unwrap_or("desc").to_ascii_lowercase();
        if order != "asc" {
            order = "desc".to_owned();
        }
        if let Some(raw) = &self.cursor {
            let id = decode_cursor(raw)?;
            if !wheres.is_empty() {
                wheres.push_str(" AND ");
            }
            match order.as_str() {
                "asc" => wheres.push_str(&format!("`id` > {id}")),
                _ => wheres.push_str(&format!("`id` < {id}")),
            }
        }
        if self.limit > 0 {
            wheres.push_str(&format!(
                " ORDER BY `id` {order} LIMIT {}",
                self.limit + 1
            ));
        }
        Ok(())
    }
}

#[derive(
    Debug,
    Clone,
    Validate,
    serde::Deserialize,
    Default,
    Serialize,
    PartialEq,
    Eq,
    utoipa::ToSchema,
)]
pub struct Claim {
    #[validate(length(min = 1, max = 255))]
    pub sub: String,
    #[serde(flatten)]
    pub opts: ClaimOpts,
}

#[derive(
    Debug,
    Clone,
    Validate,
    serde::Deserialize,
    Default,
    Serialize,
    PartialEq,
    Eq,
    utoipa::ToSchema,
)]
pub struct ClaimOpts {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[validate(email)]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[validate(length(min = 1, max = 255))]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[validate(length(min = 1, max = 255))]
    pub given_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[validate(length(min = 1, max = 255))]
    pub family_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[validate(length(min = 1, max = 255))]
    pub middle_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[validate(length(min = 1, max = 255))]
    pub nickname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[validate(length(min = 1, max = 255))]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[validate(url)]
    pub picture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[validate(url)]
    pub website: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gender: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub birthdate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zoneinfo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_number_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<AddressClaim>,
}

/// Address claims.
#[derive(
    Clone,
    Debug,
    Default,
    Validate,
    serde::Deserialize,
    Serialize,
    PartialEq,
    Eq,
    utoipa::ToSchema,
)]
pub struct AddressClaim {
    /// Full mailing address, formatted for display or use on a mailing label.
    ///
    /// This field MAY contain multiple lines, separated by newlines. Newlines can be represented
    /// either as a carriage return/line feed pair (`\r\n`) or as a single line feed character
    /// (`\n`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    /// Full street address component, which MAY include house number, street name, Post Office Box,
    /// and multi-line extended street address information.
    ///
    /// This field MAY contain multiple lines, separated by newlines. Newlines can be represented
    /// either as a carriage return/line feed pair (`\r\n`) or as a single line feed character
    /// (`\n`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub street_address: Option<String>,
    /// City or locality component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
    /// State, province, prefecture, or region component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Zip code or postal code component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    /// Country name component.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}
