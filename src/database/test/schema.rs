//! The schema: upgrades from each of its versions, column types and ranges.

use super::*;

/// The number of migrations, so the version of an up to date schema.
fn latest() -> u32 {
    Migrator::migrations().len() as u32
}

/// The version of the schema including the migration `name`.
fn version_of(name: &str) -> u32 {
    let position = Migrator::migrations()
        .iter()
        .position(|m| m.name().contains(name));
    position.unwrap() as u32 + 1
}

/// A value to store, whose SQL literal depends on the backend.
#[derive(Clone)]
enum Val {
    Null,
    Int(i64),
    Bool(bool),
    Text(String),
    Blob(Vec<u8>),
}

use Val::{Blob, Bool, Int, Null};

fn text(value: impl ToString) -> Val {
    Val::Text(value.to_string())
}

fn json(value: &impl Serialize) -> Val {
    text(serde_json::to_string(value).unwrap())
}

impl Val {
    fn sql(&self, backend: DatabaseBackend) -> String {
        let postgres = backend == DatabaseBackend::Postgres;
        match self {
            Null => s!("NULL"),
            Int(i) => i.to_string(),
            Bool(b) if postgres => b.to_string(),
            Bool(b) => i32::from(*b).to_string(),
            Val::Text(t) => format!("'{}'", t.replace('\'', "''")),
            Blob(b) if postgres => format!("'\\x{}'", hex::encode(b)),
            Blob(b) => format!("X'{}'", hex::encode(b)),
        }
    }
}

fn query(connection: &DatabaseConnection, sql: &str) -> Vec<QueryResult> {
    let backend = connection.get_database_backend();
    block_on(connection.query_all_raw(Statement::from_string(backend, sql))).unwrap()
}

pub(super) fn execute(connection: &DatabaseConnection, sql: &str) -> Result<(), DbErr> {
    block_on(connection.execute_unprepared(sql)).map(|_| ())
}

/// The columns of each table of the wallet, with their type.
fn columns(connection: &DatabaseConnection) -> BTreeMap<String, BTreeMap<String, String>> {
    let sql = if connection.get_database_backend() == DatabaseBackend::Postgres {
        "SELECT table_name::text AS t, column_name::text AS c, data_type::text AS k \
         FROM information_schema.columns WHERE table_schema = current_schema()"
    } else {
        "SELECT m.name AS t, p.name AS c, lower(p.type) AS k \
         FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type = 'table'"
    };
    let mut columns: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for row in query(connection, sql) {
        let table: String = row.try_get("", "t").unwrap();
        // the tables only PostgreSQL has are not part of the schema shared by the backends
        if !["seaql_migrations", "sqlite_sequence"].contains(&table.as_str())
            && !table.starts_with("rgb_lib_wallet_")
        {
            columns
                .entry(table)
                .or_default()
                .insert(row.try_get("", "c").unwrap(), row.try_get("", "k").unwrap());
        }
    }
    columns
}

/// Insert `row` in `table`, leaving out the columns the schema doesn't have at its version.
fn insert(connection: &DatabaseConnection, table: &str, row: &[(&str, Val)]) {
    let columns = columns(connection);
    let Some(columns) = columns.get(table) else {
        return;
    };
    let row: Vec<_> = row
        .iter()
        .filter(|(name, _)| columns.contains_key(*name))
        .collect();
    let names: Vec<_> = row.iter().map(|(name, _)| format!("\"{name}\"")).collect();
    let backend = connection.get_database_backend();
    let values: Vec<_> = row.iter().map(|(_, value)| value.sql(backend)).collect();
    execute(
        connection,
        &format!(
            "INSERT INTO \"{table}\" ({}) VALUES ({})",
            names.join(", "),
            values.join(", ")
        ),
    )
    .unwrap_or_else(|e| panic!("cannot insert in {table}: {e}"));
}

const REJECT_LIST_URL: &str = r#"https://example.org/"list"\1"#;

/// Fill the tables of a schema, at any version, with the data of a wallet.
///
/// Each value is the one the upgrades from the previous versions are expected to set, so that the
/// upgraded data is the same from any of them. The exceptions are the pending send, which fails if
/// it was started before the `proxy_v1` migration, and the reject list, which the first versions
/// didn't store.
pub(super) fn seed(connection: &DatabaseConnection) {
    let ins = |table: &str, row: &[(&str, Val)]| insert(connection, table, row);
    let blob = |byte: u8| Blob(vec![byte; 32]);
    let vout = || Int(u32::MAX.into());

    ins(
        "media",
        &[("digest", text("digest")), ("mime", text("text/plain"))],
    );
    ins(
        "asset",
        &[
            ("media_idx", Int(1)),
            ("id", text("rgb:asset")),
            ("schema", Int(4)),
            ("added_at", Int(1_700_000_000)),
            ("details", text("it's ℧nicode")),
            ("issued_supply", text(u64::MAX)),
            ("initial_supply", text(u64::MAX)),
            ("name", text("asset name")),
            ("precision", Int(u8::MAX.into())),
            ("ticker", text("TICKER")),
            ("timestamp", Int(1_700_000_001)),
            ("reject_list_url", text(REJECT_LIST_URL)),
            (
                "reject_list",
                json(&crate::no_wallet::RgbRejectListInfo::Url(
                    REJECT_LIST_URL.to_string(),
                )),
            ),
        ],
    );
    ins(
        "token",
        &[
            ("asset_idx", Int(1)),
            ("index", vout()),
            ("embedded_media", Bool(true)),
            ("reserves", Bool(false)),
        ],
    );
    ins(
        "token_media",
        &[
            ("token_idx", Int(1)),
            ("media_idx", Int(1)),
            ("attachment_id", Int(u8::MAX.into())),
        ],
    );
    for (txid, spent) in [("aa", true), ("bb", false)] {
        ins(
            "txo",
            &[
                ("txid", text(txid)),
                ("vout", vout()),
                ("btc_amount", text(1000)),
                ("spent", Bool(spent)),
                ("exists", Bool(true)),
                ("pending_witness", Bool(!spent)),
            ],
        );
    }

    let settled = TransferStatus::Settled as i64;
    let waiting = TransferStatus::WaitingCounterparty as i64;
    let transfer = TypeOfTransition::Transfer as i64;
    let burn = TypeOfTransition::Burn as i64;
    let inflate = TypeOfTransition::Inflate as i64;
    // a settled send, a pending one, a pending receive, a burn and an inflation
    for (idx, status, incoming, transition, recipient) in [
        (1, settled, false, Some(transfer), true),
        (2, waiting, false, Some(transfer), true),
        (3, waiting, true, None, true),
        (4, settled, false, Some(burn), false),
        (5, settled, false, Some(inflate), true),
    ] {
        ins(
            "batch_transfer",
            &[
                ("txid", text(format!("txid{idx}"))),
                ("status", Int(status)),
                ("created_at", Int(1_700_000_000 + idx)),
                ("updated_at", Int(1_700_000_000 + idx)),
                ("expiration", Int(i64::from(u32::MAX) + idx)),
                ("min_confirmations", Int(u8::MAX.into())),
                ("incoming", Bool(incoming)),
            ],
        );
        ins(
            "asset_transfer",
            &[
                ("user_driven", Bool(true)),
                ("batch_transfer_idx", Int(idx)),
                ("asset_id", text("rgb:asset")),
                ("transition_type", transition.map_or(Null, Int)),
            ],
        );
        let recipient_id = if recipient {
            text(format!("recipient{idx}"))
        } else {
            Null
        };
        ins(
            "transfer",
            &[
                ("asset_transfer_idx", Int(idx)),
                ("requested_assignment", json(&Assignment::Fungible(66))),
                ("incoming", Bool(incoming)),
                (
                    "recipient_type",
                    json(&RecipientTypeFull::Witness {
                        vout: Some(u32::MAX),
                    }),
                ),
                ("recipient_id", recipient_id),
                ("ack", Bool(true)),
                ("invoice_string", text("rgb:invoice")),
                ("recipient_encryption", Int(Encryption::Unsupported as i64)),
            ],
        );
        let coloring = if transition == Some(inflate) {
            ColoringType::Issue
        } else {
            ColoringType::Change
        };
        ins(
            "coloring",
            &[
                ("txo_idx", Int(1)),
                ("asset_transfer_idx", Int(idx)),
                ("type", Int(coloring as i64)),
                ("assignment", json(&Assignment::Fungible(u64::MAX))),
            ],
        );
    }
    ins(
        "transport_endpoint",
        &[
            ("transport_type", Int(1)),
            ("endpoint", text("http://proxy")),
        ],
    );
    ins(
        "transfer_transport_endpoint",
        &[
            ("transfer_idx", Int(1)),
            ("transport_endpoint_idx", Int(1)),
            ("used", Bool(true)),
            ("kind", Int(TransportEndpointKind::RecipientProxy as i64)),
        ],
    );
    ins(
        "wallet_transaction",
        &[("txid", text("cc")), ("type", Int(1))],
    );
    ins("pending_witness_script", &[("script", text("5120aa"))]);
    ins(
        "backup_info",
        &[
            ("last_backup_timestamp", text(1)),
            ("last_operation_timestamp", text(2)),
        ],
    );
    ins(
        "reserved_txo",
        &[
            ("txid", text("dd")),
            ("vout", vout()),
            ("reserved_for", Int(1)),
            ("reserved_for_vanilla", Int(1)),
        ],
    );

    ins(
        "bdk_wallet",
        &[("id", Int(0)), ("network", text("regtest"))],
    );
    let txid = || text("ab".repeat(32));
    ins(
        "bdk_wallet_locked_outpoint",
        &[("txid", txid()), ("vout", vout())],
    );
    ins(
        "bdk_block",
        &[("block_height", vout()), ("block_hash", txid())],
    );
    ins(
        "bdk_tx",
        &[("txid", txid()), ("last_evicted", text(u64::MAX))],
    );
    ins(
        "bdk_txout",
        &[
            ("txid", txid()),
            ("vout", vout()),
            ("value", text(1000)),
            ("script", Blob(vec![])),
        ],
    );
    ins(
        "bdk_anchor",
        &[
            ("txid", txid()),
            ("block_height", vout()),
            ("block_hash", txid()),
            ("confirmation_time", text(u64::MAX)),
        ],
    );
    ins(
        "bdk_descriptor_last_revealed",
        &[("descriptor_id", txid()), ("last_revealed", vout())],
    );
    ins(
        "reuse_address_index",
        &[("keychain", Int(0)), ("derivation_index", vout())],
    );

    ins(
        "rgb_witness_ord",
        &[
            ("txid", blob(1)),
            ("status", Int(0)),
            ("height", vout()),
            ("timestamp", Int(1_700_000_000)),
            ("layer1", Int(1)),
        ],
    );
    ins("rgb_invalid_op", &[("opid", blob(0xff))]);
    ins(
        "rgb_schema",
        &[
            ("schema_id", blob(2)),
            ("schema_blob", Blob((0..=u8::MAX).collect())),
        ],
    );

    ins(
        "invoice",
        &[
            ("quota", vout()),
            ("asset_id", Null),
            ("deadline", Int(i64::MAX)),
        ],
    );
}

/// The rows of each table as text, by column.
pub(super) type Dump = BTreeMap<String, Vec<BTreeMap<String, Option<String>>>>;

pub(super) fn dump(connection: &DatabaseConnection) -> Dump {
    let postgres = connection.get_database_backend() == DatabaseBackend::Postgres;
    columns(connection)
        .into_iter()
        .map(|(table, columns)| {
            let exprs: Vec<_> = columns
                .iter()
                .map(|(name, kind)| {
                    let expr = match (postgres, kind.as_str()) {
                        (true, "bytea") => format!("encode(\"{name}\", 'hex')"),
                        (true, "boolean") => format!("\"{name}\"::int::text"),
                        (true, _) => format!("\"{name}\"::text"),
                        (false, _) => format!(
                            "CASE typeof(\"{name}\") WHEN 'blob' THEN lower(hex(\"{name}\")) \
                             ELSE CAST(\"{name}\" AS TEXT) END"
                        ),
                    };
                    format!("{expr} AS \"{name}\"")
                })
                .collect();
            let rows = query(
                connection,
                &format!("SELECT {} FROM \"{table}\" ORDER BY 1, 2", exprs.join(", ")),
            );
            let rows = rows
                .iter()
                .map(|row| {
                    let value = |name: &String| row.try_get("", name).unwrap();
                    columns.keys().map(|c| (c.clone(), value(c))).collect()
                })
                .collect();
            (table, rows)
        })
        .collect()
}

/// Read all the seeded data through the entities, checking the values at the limits.
fn check_entities(db: &RgbLibDatabase) {
    let txn = db.begin_transaction().unwrap();
    assert!(txn.iter_txos().unwrap().iter().all(|t| t.vout == u32::MAX));
    let asset = txn.iter_assets().unwrap().remove(0);
    assert_eq!(asset.precision, u8::MAX);
    assert_eq!(asset.schema, AssetSchema::Ifa);
    if let Some(reject_list) = asset.reject_list {
        let expected = crate::no_wallet::RgbRejectListInfo::Url(REJECT_LIST_URL.to_string());
        assert_eq!(reject_list, expected);
    }
    assert_eq!(txn.iter_tokens().unwrap()[0].index, u32::MAX);
    let token_media = txn.iter_token_medias().unwrap().remove(0);
    assert_eq!(token_media.attachment_id, Some(u8::MAX));
    let batch_transfers = txn.iter_batch_transfers().unwrap();
    assert!(
        batch_transfers
            .iter()
            .all(|b| b.min_confirmations == u8::MAX)
    );
    let transitions: Vec<_> = txn
        .iter_asset_transfers()
        .unwrap()
        .iter()
        .map(|a| a.transition_type)
        .collect();
    assert_eq!(
        transitions,
        [
            Some(TypeOfTransition::Transfer),
            Some(TypeOfTransition::Transfer),
            None,
            Some(TypeOfTransition::Burn),
            Some(TypeOfTransition::Inflate),
        ]
    );
    let transfer = txn.iter_transfers().unwrap().remove(0);
    assert_eq!(
        transfer.requested_assignment,
        Some(Assignment::Fungible(66))
    );
    assert_eq!(transfer.recipient_encryption, Encryption::Unsupported);
    let coloring = txn.iter_colorings().unwrap().remove(0);
    assert_eq!(coloring.assignment, Assignment::Fungible(u64::MAX));
    assert_eq!(txn.iter_media().unwrap().len(), 1);
    let endpoints = txn.get_transport_endpoints_by_transfer(&[1]).unwrap();
    assert_eq!(
        endpoints[&1][0].0.kind,
        TransportEndpointKind::RecipientProxy
    );
    // the tables added later are empty after an upgrade from a version without them
    for reserved in txn.iter_reserved_txos().unwrap() {
        assert_eq!(reserved.vout, u32::MAX);
        assert_eq!(reserved.reserved_for_vanilla, Some(1));
        assert_eq!(reserved.reserved_for_colored, None);
    }
    for invoice in txn.iter_invoices().unwrap() {
        assert_eq!(invoice.quota, u32::MAX);
    }
    let changeset = txn.get_bdk_changeset().unwrap();
    for (_, last_revealed) in changeset.indexer.last_revealed {
        assert_eq!(last_revealed, u32::MAX);
    }
    for row in block_on(RgbWitnessOrd::find().all(txn.inner())).unwrap() {
        assert_eq!((row.height, row.layer1), (Some(u32::MAX), Some(1)));
    }
}

fn upgrade_from_each_version(make_store: impl Fn() -> TestStore) {
    let proxy_v1 = version_of("proxy_v1");
    let reject_list_url = version_of("m20251105_132121_asset_update");

    let store = make_store();
    let connection = store.connect();
    store.migrate(&connection);
    seed(&connection);
    let expected = dump(&connection);
    check_entities(&RgbLibDatabase::new(connection));

    for version in 1..=latest() {
        let store = make_store();
        let connection = store.connect();
        block_on(Migrator::up(&connection, Some(version))).unwrap();
        let tables: HashSet<String> = columns(&connection).into_keys().collect();
        seed(&connection);
        let before = now().unix_timestamp();
        store.migrate(&connection);

        let mut upgraded = dump(&connection);
        let mut expected = expected.clone();
        // nothing to upgrade in the tables added later
        for (table, rows) in &mut expected {
            if !tables.contains(table) {
                rows.clear();
            }
        }
        if version < reject_list_url {
            let asset = &mut expected.get_mut("asset").unwrap()[0];
            asset.insert(s!("reject_list"), None);
        }
        if version < proxy_v1 {
            // the pending send has failed just now
            let pending = &mut expected.get_mut("batch_transfer").unwrap()[1];
            let failed = &upgraded["batch_transfer"][1];
            let updated_at: i64 = failed["updated_at"].as_ref().unwrap().parse().unwrap();
            assert!((before - 60..=before + 60).contains(&updated_at));
            pending.insert(s!("updated_at"), failed["updated_at"].clone());
            let status = (TransferStatus::Failed as i32).to_string();
            pending.insert(s!("status"), Some(status));
        }
        for (table, rows) in &expected {
            assert_eq!(
                upgraded.remove(table).as_ref(),
                Some(rows),
                "{table} upgraded from version {version}"
            );
        }
        assert!(upgraded.is_empty());

        // the upgraded data can be used, and the indexes go on from the last ones
        let db = RgbLibDatabase::new(connection);
        check_entities(&db);
        let txn = db.begin_transaction().unwrap();
        let idx = txn
            .set_batch_transfer(DbBatchTransferActMod {
                status: ActiveValue::Set(TransferStatus::Initiated),
                created_at: ActiveValue::Set(1),
                min_confirmations: ActiveValue::Set(1),
                incoming: ActiveValue::Set(false),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(idx, 6);
        let last_reserved = txn.iter_reserved_txos().unwrap().last().map(|r| r.idx);
        let reserved = reserved_txo::ActiveModel {
            txid: ActiveValue::Set(s!("ee")),
            vout: ActiveValue::Set(0),
            reserved_for_vanilla: ActiveValue::Set(None),
            reserved_for_colored: ActiveValue::Set(Some(idx)),
            ..Default::default()
        };
        let reserved = block_on(ReservedTxo::insert(reserved).exec(txn.inner())).unwrap();
        assert_eq!(reserved.last_insert_id, last_reserved.unwrap_or(0) + 1);
        txn.commit().unwrap();
    }
}

/// The data is the same once stored on either backend.
#[cfg(feature = "postgres")]
#[test]
fn same_data_on_each_backend() {
    let [sqlite, postgres] = [TestStore::sqlite(), TestStore::postgres()].map(|store| {
        let connection = store.connect();
        store.migrate(&connection);
        seed(&connection);
        dump(&connection)
    });
    assert_eq!(sqlite, postgres);
}

/// Undoing the migrations and applying them again works with data in the tables.
fn refresh(store: TestStore) {
    let connection = store.connect();
    store.migrate(&connection);
    seed(&connection);
    if connection.get_database_backend() == DatabaseBackend::Postgres {
        // it's not created by the migrations but refers to the tables they create
        execute(&connection, "DROP TABLE rgb_lib_wallet_operation").unwrap();
    }
    block_on(Migrator::down(&connection, None)).unwrap();
    assert!(columns(&connection).is_empty());
    store.migrate(&connection);
    seed(&connection);
}

/// Each column has the PostgreSQL type its values are read as.
#[cfg(feature = "postgres")]
#[test]
fn postgres_column_types() {
    use sea_orm::sea_query::ArrayType;

    let store = TestStore::postgres();
    let connection = store.connect();
    store.migrate(&connection);
    let mut stored = columns(&connection);
    for (table, column, value_type) in postgres::columns() {
        let expected: &[&str] = match value_type {
            ArrayType::Bool => &["boolean"],
            ArrayType::TinyUnsigned | ArrayType::SmallInt => &["smallint"],
            ArrayType::SmallUnsigned | ArrayType::Int => &["integer"],
            ArrayType::Unsigned | ArrayType::BigInt => &["bigint"],
            ArrayType::String => &["character varying", "text"],
            ArrayType::Bytes => &["bytea"],
            ArrayType::Json => &["json"],
            other => panic!("unexpected type {other:?} of {table}.{column}"),
        };
        let kind = stored.get_mut(&table).and_then(|c| c.remove(&column));
        let kind = kind.unwrap_or_else(|| panic!("no column {table}.{column}"));
        assert!(
            expected.contains(&kind.as_str()),
            "{table}.{column}: {kind}"
        );
    }
    // nothing is left out, but for the table the entities don't cover
    stored.retain(|_, columns| !columns.is_empty());
    assert_eq!(stored.keys().collect::<Vec<_>>(), ["reuse_address_index"]);
}

/// Values out of range for an unsigned column are never read back as something else.
fn out_of_range_values(store: TestStore) {
    let connection = store.connect();
    store.migrate(&connection);
    let postgres = connection.get_database_backend() == DatabaseBackend::Postgres;
    seed(&connection);

    for (table, column, values) in [
        ("txo", "vout", [-1, i64::from(u32::MAX) + 1]),
        ("token", "index", [-1, i64::from(u32::MAX) + 1]),
        ("invoice", "quota", [-1, i64::from(u32::MAX) + 1]),
        ("batch_transfer", "min_confirmations", [-1, 256]),
        ("rgb_witness_ord", "layer1", [-1, 256]),
    ] {
        for value in values {
            let update = format!("UPDATE \"{table}\" SET \"{column}\" = {value}");
            if postgres {
                // the database itself refuses the value
                let err = execute(&connection, &update).unwrap_err().to_string();
                let constraint = format!("range-{table}-{column}");
                assert!(err.contains(&constraint), "{err}");
                execute(
                    &connection,
                    &format!("ALTER TABLE \"{table}\" DROP CONSTRAINT \"{constraint}\""),
                )
                .unwrap();
            }
            // one row, as the columns of some tables are unique
            execute(
                &connection,
                &format!("{update} WHERE idx = (SELECT min(idx) FROM \"{table}\")"),
            )
            .unwrap();
            let err = match table {
                "txo" => block_on(Txo::find().all(&connection)).err(),
                "token" => block_on(Token::find().all(&connection)).err(),
                "invoice" => block_on(Invoice::find().all(&connection)).err(),
                "batch_transfer" => block_on(BatchTransfer::find().all(&connection)).err(),
                _ => block_on(RgbWitnessOrd::find().all(&connection)).err(),
            };
            let err = err.expect("the value is out of range").to_string();
            assert!(err.contains(&format!("value {value} of column")), "{err}");
            execute(
                &connection,
                &format!("UPDATE \"{table}\" SET \"{column}\" = 0 WHERE \"{column}\" = {value}"),
            )
            .unwrap();
            // opening the wallet restores the missing constraint
            store.migrate(&connection);
        }
    }
}

backend_tests!(refresh, out_of_range_values);

#[test]
fn upgrade_from_each_version_sqlite() {
    upgrade_from_each_version(TestStore::sqlite);
}

#[cfg(feature = "postgres")]
#[test]
fn upgrade_from_each_version_postgres() {
    upgrade_from_each_version(TestStore::postgres);
}
