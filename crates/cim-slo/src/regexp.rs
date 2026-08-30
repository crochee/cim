use regex::Regex;
use validator::ValidationError;

lazy_static::lazy_static! {
    static ref PASSWORD_REGEX: Regex = Regex::new(
        r"^[a-zA-Z][a-zA-Z0-9_#@\$]{14,254}$",
    ).unwrap();

    static ref ORDER_REGEX: Regex = Regex::new(
        r"^(?i:asc|desc)$",
    ).unwrap();
}

// 以字母开头，需要包含数字，字母，特殊字符（_,#,@,$）之一，长度不少于15位，最大不超过255位
pub fn check_password(password: &str) -> Result<(), ValidationError> {
    if PASSWORD_REGEX.is_match(password) {
        return Ok(());
    }
    Err(ValidationError::new("invalid password"))
}

/// Keyset pagination direction: `asc` or `desc` (case-insensitive).
pub fn check_order(order: &str) -> Result<(), ValidationError> {
    if ORDER_REGEX.is_match(order) {
        return Ok(());
    }
    Err(ValidationError::new("invalid order"))
}
