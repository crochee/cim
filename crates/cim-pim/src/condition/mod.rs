pub(crate) mod and;
pub(crate) mod boolean;
pub(crate) mod cidr;
pub(crate) mod numeric_cmp;
pub(crate) mod resource_contains;
pub(crate) mod string_cmp;
pub(crate) mod string_match;
pub(crate) mod time_cmp;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::req::Request;
use crate::Result;
use cim_slo::errors::Error;

#[derive(Debug, Deserialize, Serialize, Clone, utoipa::ToSchema)]
pub struct JsonCondition {
    #[serde(rename = "type")]
    pub jtype: String,
    #[schema(format = Binary, value_type = String)]
    pub options: Box<RawValue>,
}

impl PartialEq for JsonCondition {
    fn eq(&self, other: &Self) -> bool {
        if self.jtype == other.jtype {
            return self.options.get() == other.options.get();
        }
        false
    }
}

impl JsonCondition {
    pub fn into(&self) -> Result<Box<dyn Condition>> {
        match self.jtype.as_str() {
            "And" => {
                let result: and::And = serde_json::from_str(self.options.get())
                    .map_err(|source| Error::parse_condition("And", source))?;
                Ok(Box::new(result))
            }
            "StringCmp" => {
                let result: string_cmp::StringCmp =
                    serde_json::from_str(self.options.get()).map_err(
                        |source| Error::parse_condition("StringCmp", source),
                    )?;
                Ok(Box::new(result))
            }
            "StringMatch" => {
                let result: string_match::StringMatch =
                    serde_json::from_str(self.options.get()).map_err(
                        |source| Error::parse_condition("StringMatch", source),
                    )?;
                Ok(Box::new(result))
            }
            "CIDR" => {
                let result: cidr::Cidr = serde_json::from_str(
                    self.options.get(),
                )
                .map_err(|source| Error::parse_condition("Cidr", source))?;
                Ok(Box::new(result))
            }
            "Boolean" => {
                let result: boolean::Boolean = serde_json::from_str(
                    self.options.get(),
                )
                .map_err(|source| Error::parse_condition("Boolean", source))?;
                Ok(Box::new(result))
            }
            "NumericCmp" => {
                let result: numeric_cmp::NumericCmp =
                    serde_json::from_str(self.options.get()).map_err(
                        |source| Error::parse_condition("NumericCmp", source),
                    )?;
                Ok(Box::new(result))
            }
            "TimeCmp" => {
                let result: time_cmp::TimeCmp = serde_json::from_str(
                    self.options.get(),
                )
                .map_err(|source| Error::parse_condition("TimeCmp", source))?;
                Ok(Box::new(result))
            }
            "ResourceContains" => {
                Ok(Box::new(resource_contains::ResourceContains))
            }
            v => Err(Error::unknown_condition_type(v.to_owned())),
        }
    }
}

pub trait Condition {
    fn evaluate(&self, input: Box<RawValue>, req: &Request) -> bool;
}
