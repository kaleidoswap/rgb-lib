//! Tests of the database layer, run on each backend.

mod data;
#[cfg(feature = "postgres")]
mod export;
mod schema;
pub(crate) mod store;

use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

use super::*;
#[cfg(feature = "postgres")]
use crate::wallet::PostgresConfig;
use store::{TestStore, backend_tests};
