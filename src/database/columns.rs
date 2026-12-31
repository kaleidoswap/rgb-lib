//! Reading the unsigned integer columns the same way on every database.
//!
//! PostgreSQL has no unsigned integers, so sea-orm stores them in the next wider signed type (`u8`
//! as SMALLINT, `u16` as INTEGER and `u32` as BIGINT) but can't read them back: it doesn't support
//! `u8` and `u16` there, and it expects an OID or an INTEGER for `u32`. The entities having such
//! columns use [`impl_model!`] instead of sea-orm's `DeriveModel`, to read them as the type they're
//! stored in and fail if the value is out of range, rather than wrapping it.

use sea_orm::{QueryResult, TryGetError, TryGetable, prelude::*};

use crate::database::enums::{AssetSchema, Assignment, TransferStatus};
use crate::no_wallet::{RgbBridgeLocationInfo, RgbRejectListInfo};

/// A type a model field can have.
pub(crate) trait ColumnValue: Sized {
    /// Read the value of the column `col`, `None` if it's NULL and the type can't represent that.
    fn read(row: &QueryResult, pre: &str, col: &str) -> Result<Option<Self>, TryGetError>;

    /// Whether the value [`read`](ColumnValue::read) returned stands for a NULL.
    fn is_null(value: &Option<Self>) -> bool {
        value.is_none()
    }
}

impl<T: ColumnValue> ColumnValue for Option<T> {
    fn read(row: &QueryResult, pre: &str, col: &str) -> Result<Option<Self>, TryGetError> {
        T::read(row, pre, col).map(Some)
    }

    fn is_null(value: &Option<Self>) -> bool {
        value.as_ref().is_none_or(T::is_null)
    }
}

macro_rules! impl_native {
    ($($ty:ty),+ $(,)?) => {
        $(impl ColumnValue for $ty {
            fn read(row: &QueryResult, pre: &str, col: &str) -> Result<Option<Self>, TryGetError> {
                row.try_get_nullable(pre, col)
            }
        })+
    };
}

impl_native!(
    bool,
    i32,
    i64,
    String,
    Vec<u8>,
    Assignment,
    AssetSchema,
    RgbBridgeLocationInfo,
    RgbRejectListInfo,
    TransferStatus,
);

/// Read a column stored as the signed type `S`, failing if the value isn't in the range of `T`.
fn read_as<S, T>(row: &QueryResult, pre: &str, col: &str) -> Result<Option<T>, TryGetError>
where
    S: TryGetable + Copy + std::fmt::Display,
    T: TryFrom<S>,
{
    let Some(stored) = row.try_get_nullable::<Option<S>>(pre, col)? else {
        return Ok(None);
    };
    T::try_from(stored).map(Some).map_err(|_| {
        TryGetError::DbErr(DbErr::Type(format!(
            "value {stored} of column '{col}' is out of range for {}",
            std::any::type_name::<T>()
        )))
    })
}

macro_rules! impl_unsigned {
    ($($ty:ty => $stored:ty),+ $(,)?) => {
        $(impl ColumnValue for $ty {
            fn read(row: &QueryResult, pre: &str, col: &str) -> Result<Option<Self>, TryGetError> {
                read_as::<$stored, $ty>(row, pre, col)
            }
        })+
    };
}

impl_unsigned!(u8 => i16, u16 => i32, u32 => i64);

/// Implement what `DeriveModel` does for the `Model` in scope, given its fields and their columns,
/// reading the values through [`ColumnValue`].
macro_rules! impl_model {
    ($($field:ident => $column:ident),+ $(,)?) => {
        impl sea_orm::FromQueryResult for Model {
            fn from_query_result(row: &sea_orm::QueryResult, pre: &str) -> Result<Self, DbErr> {
                Self::from_query_result_nullable(row, pre).map_err(Into::into)
            }

            fn from_query_result_nullable(
                row: &sea_orm::QueryResult,
                pre: &str,
            ) -> Result<Self, sea_orm::TryGetError> {
                use crate::database::columns::ColumnValue;

                fn is_null<T: ColumnValue>(value: &Option<T>) -> bool {
                    T::is_null(value)
                }

                $(let $field = ColumnValue::read(
                    row,
                    pre,
                    sea_orm::IdenStatic::as_str(&Column::$column),
                )?;)+
                // the model of a LEFT JOIN without a match
                if true $(&& is_null(&$field))+ {
                    return Err(sea_orm::TryGetError::Null(
                        "All fields of nested model are null".into(),
                    ));
                }
                Ok(Self {
                    $($field: $field.ok_or_else(|| {
                        DbErr::Type(format!(
                            "Missing value for column '{}'",
                            sea_orm::IdenStatic::as_str(&Column::$column)
                        ))
                    })?,)+
                })
            }
        }

        impl sea_orm::ModelTrait for Model {
            type Entity = Entity;

            fn get(&self, c: Column) -> sea_orm::Value {
                match c {
                    $(Column::$column => self.$field.clone().into(),)+
                }
            }

            fn get_value_type(c: Column) -> sea_orm::sea_query::ArrayType {
                fn array_type<T: sea_orm::sea_query::ValueType>(
                    _: impl Fn(&Model) -> &T,
                ) -> sea_orm::sea_query::ArrayType {
                    T::array_type()
                }
                match c {
                    $(Column::$column => array_type(|m| &m.$field),)+
                }
            }

            fn try_set(&mut self, c: Column, v: sea_orm::Value) -> Result<(), DbErr> {
                match c {
                    $(Column::$column => {
                        self.$field = sea_orm::sea_query::ValueType::try_from(v)
                            .map_err(|e| DbErr::Type(e.to_string()))?
                    })+
                }
                Ok(())
            }
        }
    };
}

pub(crate) use impl_model;
