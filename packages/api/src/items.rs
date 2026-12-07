//! The objects inside a list of a request (`estimates`, `transactions`): their shape and their
//! values, with the refusals of the request's own fields and the path of the entry in
//! `details.field` (`estimates[2].size`).

use serde_json::{Map, Value};

use crate::errors::ApiError;

/// One object of a list in the request.
pub struct Item<'a> {
    map: &'a Map<String, Value>,
    path: String,
}

impl<'a> Item<'a> {
    /// The object `value`, the entry `index` of the list `list`; `bad_json` when it is not one.
    pub fn of(value: &'a Value, list: &str, index: usize) -> Result<Item<'a>, ApiError> {
        let path = format!("{list}[{index}]");
        match value {
            Value::Object(map) => Ok(Item { map, path }),
            _ => Err(ApiError::invalid("bad_json", Some(&path))),
        }
    }

    /// The name of `field` as `details.field` shows it.
    pub fn path_of(&self, field: &str) -> String {
        format!("{}.{field}", self.path)
    }

    /// No field outside `allowed` (`unknown_field`), then every field of `required`
    /// (`missing_field`).
    pub fn shape(&self, allowed: &[&str], required: &[&str]) -> Result<(), ApiError> {
        if let Some(unknown) = self.map.keys().find(|key| !allowed.contains(&key.as_str())) {
            return Err(ApiError::invalid(
                "unknown_field",
                Some(&self.path_of(unknown)),
            ));
        }
        if let Some(missing) = required.iter().find(|name| !self.map.contains_key(**name)) {
            return Err(ApiError::invalid(
                "missing_field",
                Some(&self.path_of(missing)),
            ));
        }
        Ok(())
    }

    /// The value of `name`, if present.
    pub fn get(&self, name: &str) -> Option<&'a Value> {
        self.map.get(name)
    }

    /// The text of `name`; `bad_json` when it is not a string.
    pub fn text(&self, name: &str) -> Result<Option<&'a str>, ApiError> {
        match self.map.get(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.as_str())),
            Some(_) => Err(ApiError::invalid("bad_json", Some(&self.path_of(name)))),
        }
    }

    /// The whole number `name` from `min` to `max`: `bad_json` for a value that is not a number,
    /// `bad_number` for one that is not a whole number or is out of range.
    pub fn number(&self, name: &str, min: u64, max: u64) -> Result<Option<u64>, ApiError> {
        match self.map.get(name) {
            None => Ok(None),
            Some(Value::Number(number)) => match number.as_u64() {
                Some(value) if (min..=max).contains(&value) => Ok(Some(value)),
                _ => Err(ApiError::invalid("bad_number", Some(&self.path_of(name)))),
            },
            Some(_) => Err(ApiError::invalid("bad_json", Some(&self.path_of(name)))),
        }
    }
}
