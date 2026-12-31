//! Portable backups of a PostgreSQL wallet database.
//!
//! An export is a snapshot of all the wallet data, read in a single repeatable read transaction,
//! so it can be taken while the wallet is in use. It's encrypted as it's read: no cleartext is
//! written anywhere. Importing it into an empty database, in a single transaction too, gives a
//! database the wallet can be opened from.
//!
//! The file starts with [`MAGIC`], the version of the format and the public parameters of the
//! encryption, as JSON preceded by its length. The rest is encrypted, in chunks, and is a sequence
//! of [`Frame`]s: the header, then for each table its name, its rows and their checksum, and lastly
//! the state of the sequences. Rows are the JSON objects PostgreSQL makes out of them, so they
//! don't depend on the order of the columns.

use std::io::BufReader;

use sea_orm::{AccessMode, ConnectionTrait, IsolationLevel, TransactionTrait};

use super::*;
use crate::database::files::postgres::FILE_TABLE;
use crate::database::postgres::{
    check_fingerprint, create_identity_table, create_own_tables, data_tables, lock_schema,
    read_identity, stmt, update_schema,
};
use crate::wallet::PostgresConfig;
use crate::wallet::backup::{
    BACKUP_NONCE_LENGTH, BackupPubData, ScryptParams, get_cypher_secrets, read_backup_chunk,
    stream_be32_nonce,
};

const MAGIC: &[u8; 8] = b"RGBLIBPG";

/// Version of the format.
const EXPORT_VERSION: u8 = 1;

/// Length of the cleartext of each encrypted chunk but the last, which is shorter.
const CHUNK_LEN: usize = 64 * 1024;
const TAG_LEN: usize = 16;

/// The most the public parameters can take.
const MAX_PUB_DATA_LEN: usize = 4096;

/// How many rows to read at once.
const READ_ROWS: usize = 200;

/// The rows to insert at once, unless they take more than [`INSERT_LEN`].
const INSERT_ROWS: usize = 500;
const INSERT_LEN: usize = 4 * 1024 * 1024;

fn invalid(details: impl Into<String>) -> Error {
    Error::InvalidPostgresExport {
        details: details.into(),
    }
}

/// What the export is of.
#[derive(Debug, Serialize, Deserialize)]
struct Header {
    /// When the snapshot was taken
    created_at: i64,
    master_fingerprint: String,
    /// The migrations applied to the database, by name: this is the version of its schema
    migrations: Vec<String>,
    /// The tables that follow, each after the ones it refers to
    tables: Vec<String>,
}

/// The number of rows of a table and the hash of their hashes, sorted: rows are in no particular
/// order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Checksum {
    rows: u64,
    sha256: String,
}

#[derive(Default)]
struct Hasher(Vec<[u8; 32]>);

impl Hasher {
    fn row(&mut self, row: &str) {
        self.0.push(sha256_digest(row.as_bytes()));
    }

    fn finish(mut self) -> Checksum {
        self.0.sort_unstable();
        Checksum {
            rows: self.0.len() as u64,
            sha256: hex::encode(sha256_digest(self.0.as_flattened())),
        }
    }
}

/// A piece of the encrypted part of the file: its kind, the length of its content and its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Frame {
    Header = b'H',
    Table = b'T',
    Row = b'R',
    Checksum = b'C',
    Sequences = b'S',
}

impl Frame {
    fn from_byte(byte: u8) -> Result<Self, Error> {
        [
            Self::Header,
            Self::Table,
            Self::Row,
            Self::Checksum,
            Self::Sequences,
        ]
        .into_iter()
        .find(|f| *f as u8 == byte)
        .ok_or_else(|| invalid(format!("unknown frame {byte}")))
    }
}

struct Encryptor<W: Write> {
    aead: XChaCha20Poly1305,
    nonce: [u8; BACKUP_NONCE_LENGTH],
    position: u32,
    buffer: Vec<u8>,
    out: W,
}

impl<W: Write> Encryptor<W> {
    /// Write the start of the file, then encrypt what's written next.
    fn new(mut out: W, password: &str, scrypt_params: ScryptParams) -> Result<Self, Error> {
        let pub_data = BackupPubData::generate(scrypt_params);
        let aead = XChaCha20Poly1305::new(&get_cypher_secrets(password, &pub_data)?);
        let nonce = pub_data.nonce()?;
        let pub_data = serde_json::to_vec(&pub_data).map_err(InternalError::from)?;
        out.write_all(MAGIC)?;
        out.write_all(&[EXPORT_VERSION])?;
        out.write_all(&(pub_data.len() as u32).to_be_bytes())?;
        out.write_all(&pub_data)?;
        Ok(Self {
            aead,
            nonce,
            position: 0,
            buffer: Vec::with_capacity(CHUNK_LEN),
            out,
        })
    }

    fn frame(&mut self, frame: Frame, content: &[u8]) -> Result<(), Error> {
        self.write(&[frame as u8])?;
        self.write(&(content.len() as u64).to_be_bytes())?;
        self.write(content)
    }

    fn json(&mut self, frame: Frame, content: &impl Serialize) -> Result<(), Error> {
        self.frame(
            frame,
            &serde_json::to_vec(content).map_err(InternalError::from)?,
        )
    }

    fn write(&mut self, mut bytes: &[u8]) -> Result<(), Error> {
        while !bytes.is_empty() {
            let (now, later) = bytes.split_at(bytes.len().min(CHUNK_LEN - self.buffer.len()));
            self.buffer.extend_from_slice(now);
            bytes = later;
            if self.buffer.len() == CHUNK_LEN {
                self.chunk(false)?;
            }
        }
        Ok(())
    }

    fn chunk(&mut self, last: bool) -> Result<(), Error> {
        let nonce = stream_be32_nonce(&self.nonce, self.position, last);
        let ciphertext = self
            .aead
            .encrypt(&nonce, self.buffer.as_slice())
            .expect("chunk size is within XChaCha20Poly1305 limits");
        self.out.write_all(&ciphertext)?;
        self.buffer.clear();
        self.position = self
            .position
            .checked_add(1)
            .ok_or_else(|| invalid("the export is too large"))?;
        Ok(())
    }

    /// Write the last chunk, which tells that nothing is missing.
    fn finish(mut self) -> Result<W, Error> {
        self.chunk(true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

struct Decryptor<R: Read> {
    aead: XChaCha20Poly1305,
    nonce: [u8; BACKUP_NONCE_LENGTH],
    position: u32,
    /// The current chunk and how much of it has been read
    buffer: Vec<u8>,
    read: usize,
    last: bool,
    source: R,
}

impl<R: Read> Decryptor<R> {
    fn new(mut source: R, password: &str) -> Result<Self, Error> {
        let mut start = [0u8; MAGIC.len() + 1 + 4];
        source
            .read_exact(&mut start)
            .map_err(|_| invalid("the file is too short"))?;
        let (magic, rest) = start.split_at(MAGIC.len());
        if magic != MAGIC {
            return Err(invalid("the file is not an export"));
        }
        if rest[0] != EXPORT_VERSION {
            return Err(Error::UnsupportedBackupVersion {
                version: rest[0].to_string(),
            });
        }
        let len = u32::from_be_bytes(rest[1..].try_into().expect("4 bytes")) as usize;
        if len > MAX_PUB_DATA_LEN {
            return Err(invalid("invalid encryption parameters"));
        }
        let mut pub_data = vec![0; len];
        source
            .read_exact(&mut pub_data)
            .map_err(|_| invalid("the file is too short"))?;
        let pub_data: BackupPubData = serde_json::from_slice(&pub_data)
            .map_err(|e| invalid(format!("invalid encryption parameters: {e}")))?;
        Ok(Self {
            aead: XChaCha20Poly1305::new(&get_cypher_secrets(password, &pub_data)?),
            nonce: pub_data
                .nonce()
                .map_err(|_| invalid("invalid encryption parameters"))?,
            position: 0,
            buffer: vec![],
            read: 0,
            last: false,
            source,
        })
    }

    /// Decrypt the next chunk. Failing on the first one, the password is wrong; on the others, the
    /// file is damaged.
    fn chunk(&mut self) -> Result<(), Error> {
        if self.last {
            return Err(invalid("the content ends early"));
        }
        let mut ciphertext = vec![0; CHUNK_LEN + TAG_LEN];
        let len = read_backup_chunk(&mut self.source, &mut ciphertext)?;
        self.last = len != ciphertext.len();
        let nonce = stream_be32_nonce(&self.nonce, self.position, self.last);
        self.buffer =
            self.aead
                .decrypt(&nonce, &ciphertext[..len])
                .map_err(|_| match self.position {
                    0 => Error::WrongPassword,
                    _ => invalid("the file is damaged or incomplete"),
                })?;
        self.read = 0;
        self.position = self
            .position
            .checked_add(1)
            .ok_or_else(|| invalid("the export is too large"))?;
        Ok(())
    }

    fn read(&mut self, len: u64) -> Result<Vec<u8>, Error> {
        // not allocated upfront, as the length is not known to be right
        let mut bytes = vec![];
        while (bytes.len() as u64) < len {
            if self.read == self.buffer.len() {
                self.chunk()?;
            }
            let missing = len - bytes.len() as u64;
            let available = &self.buffer[self.read..];
            let taken = available
                .len()
                .min(usize::try_from(missing).unwrap_or(usize::MAX));
            bytes.extend_from_slice(&available[..taken]);
            self.read += taken;
        }
        Ok(bytes)
    }

    fn next(&mut self) -> Result<(Frame, Vec<u8>), Error> {
        let frame = Frame::from_byte(self.read(1)?[0])?;
        let len = u64::from_be_bytes(self.read(8)?.try_into().expect("8 bytes"));
        Ok((frame, self.read(len)?))
    }

    fn json<T: serde::de::DeserializeOwned>(&mut self, expected: Frame) -> Result<T, Error> {
        let (frame, content) = self.next()?;
        if frame != expected {
            return Err(invalid(format!("expected {expected:?}, found {frame:?}")));
        }
        parse(&content)
    }

    /// Check that there's nothing left, up to the last chunk.
    fn finish(mut self) -> Result<(), Error> {
        while !self.last && self.read == self.buffer.len() {
            self.chunk()?;
        }
        if self.read != self.buffer.len() {
            return Err(invalid("unexpected content at the end"));
        }
        Ok(())
    }
}

fn parse<T: serde::de::DeserializeOwned>(content: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(content).map_err(|e| invalid(e.to_string()))
}

/// Call `each` with every row of `table`, returning their checksum.
fn read_rows<C: ConnectionTrait>(
    txn: &C,
    table: &str,
    mut each: impl FnMut(&str) -> Result<(), Error>,
) -> Result<Checksum, Error> {
    // files can be large
    let count = if table == FILE_TABLE { 1 } else { READ_ROWS };
    block_on(txn.execute_unprepared(&format!(
        "DECLARE export_rows NO SCROLL CURSOR FOR \
         SELECT row_to_json(t)::text AS content FROM \"{table}\" t"
    )))?;
    let mut hasher = Hasher::default();
    loop {
        let rows = block_on(txn.query_all_raw(stmt(
            &format!("FETCH FORWARD {count} FROM export_rows"),
            vec![],
        )))?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let row: String = row.try_get("", "content")?;
            hasher.row(&row);
            each(&row)?;
        }
    }
    block_on(txn.execute_unprepared("CLOSE export_rows"))?;
    Ok(hasher.finish())
}

/// Have the rows represented in the same way whatever the settings of the database.
fn set_output<C: ConnectionTrait>(txn: &C) -> Result<(), Error> {
    block_on(txn.execute_unprepared("SET LOCAL bytea_output = 'hex'"))?;
    Ok(())
}

/// The tables to export, each after the ones it refers to.
fn sorted_tables<C: ConnectionTrait>(txn: &C) -> Result<Vec<String>, Error> {
    let references = block_on(txn.query_all_raw(stmt(
        "SELECT c.relname::text AS name, r.relname::text AS referred FROM pg_constraint k \
         JOIN pg_class c ON c.oid = k.conrelid JOIN pg_class r ON r.oid = k.confrelid \
         WHERE k.contype = 'f' AND k.connamespace = current_schema()::regnamespace \
         AND k.conrelid <> k.confrelid",
        vec![],
    )))?
    .iter()
    .map(|row| Ok((row.try_get("", "name")?, row.try_get("", "referred")?)))
    .collect::<Result<Vec<(String, String)>, DbErr>>()?;
    // the schema may not be up to date, if the wallet hasn't been opened since updating rgb-lib
    let existing = block_on(txn.query_all_raw(stmt(
        "SELECT tablename::text AS name FROM pg_tables WHERE schemaname = current_schema()",
        vec![],
    )))?
    .iter()
    .map(|row| row.try_get("", "name"))
    .collect::<Result<HashSet<String>, _>>()?;
    let mut left = data_tables();
    left.retain(|table| existing.contains(table));
    let mut sorted = vec![];
    while !left.is_empty() {
        let (ready, waiting): (Vec<_>, Vec<_>) = left.iter().cloned().partition(|table| {
            !references
                .iter()
                .any(|(name, referred)| name == table && left.contains(referred))
        });
        if ready.is_empty() {
            return Err(Error::Internal {
                details: format!("tables refer to each other: {waiting:?}"),
            });
        }
        sorted.extend(ready);
        left = waiting;
    }
    Ok(sorted)
}

fn write_snapshot<C: ConnectionTrait>(
    txn: &C,
    master_fingerprint: &str,
    out: &mut Encryptor<impl Write>,
) -> Result<(), Error> {
    check_fingerprint(txn, master_fingerprint)?;
    set_output(txn)?;
    let migrations = block_on(txn.query_all_raw(stmt(
        "SELECT version FROM seaql_migrations ORDER BY version",
        vec![],
    )))?
    .iter()
    .map(|row| row.try_get("", "version"))
    .collect::<Result<_, _>>()?;
    let header = Header {
        created_at: now().unix_timestamp(),
        master_fingerprint: master_fingerprint.to_string(),
        migrations,
        tables: sorted_tables(txn)?,
    };
    out.json(Frame::Header, &header)?;
    for table in &header.tables {
        out.frame(Frame::Table, table.as_bytes())?;
        let checksum = read_rows(txn, table, |row| out.frame(Frame::Row, row.as_bytes()))?;
        out.json(Frame::Checksum, &checksum)?;
    }
    let sequences = block_on(txn.query_all_raw(stmt(
        "SELECT sequencename::text AS name, last_value FROM pg_sequences \
         WHERE schemaname = current_schema() ORDER BY 1",
        vec![],
    )))?
    .iter()
    .map(|row| Ok((row.try_get("", "name")?, row.try_get("", "last_value")?)))
    .collect::<Result<Vec<(String, Option<i64>)>, DbErr>>()?;
    out.json(Frame::Sequences, &sequences)
}

/// Export the wallet with the given fingerprint to a new file at `path`.
pub(crate) fn export_store(
    config: &PostgresConfig,
    master_fingerprint: &str,
    path: &Path,
    password: &str,
    scrypt_params: ScryptParams,
) -> Result<(), Error> {
    let already_exists = || Error::FileAlreadyExists {
        path: path.to_string_lossy().to_string(),
    };
    if path.exists() {
        return Err(already_exists());
    }
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(dir)?;
    // so that a file at `path` is always a complete export
    let file = NamedTempFile::new_in(dir)?;
    let connection = config.connect()?;
    let res = (|| {
        let txn = block_on(connection.begin_with_config(
            Some(IsolationLevel::RepeatableRead),
            Some(AccessMode::ReadOnly),
        ))?;
        let res = (|| {
            let mut out = Encryptor::new(io::BufWriter::new(file), password, scrypt_params)?;
            write_snapshot(&txn, master_fingerprint, &mut out)?;
            out.finish()?
                .into_inner()
                .map_err(|e| Error::from(e.into_error()))
        })();
        // nothing has been written; in our runtime, as when dropping a DbTxn
        let _ = block_on(txn.rollback());
        res
    })();
    block_on(connection.close())?;
    let file = res?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path).map_err(|e| {
        if e.error.kind() == io::ErrorKind::AlreadyExists {
            already_exists()
        } else {
            e.error.into()
        }
    })?;
    sync_dir(dir)?;
    Ok(())
}

/// Insert `rows`, JSON objects separated by commas, then clear them.
fn insert_rows(txn: &DatabaseTransaction, table: &str, rows: &mut String) -> Result<(), Error> {
    if !rows.is_empty() {
        block_on(txn.execute_raw(stmt(
            &format!(
                "INSERT INTO \"{table}\" \
                 SELECT * FROM json_populate_recordset(NULL::\"{table}\", $1::text::json)"
            ),
            vec![format!("[{rows}]").into()],
        )))?;
        rows.clear();
    }
    Ok(())
}

/// Read the rows of `table` into the database, returning their checksum.
fn import_table(
    txn: &DatabaseTransaction,
    table: &str,
    source: &mut Decryptor<impl Read>,
) -> Result<Checksum, Error> {
    let (mut hasher, mut rows, mut count) = (Hasher::default(), String::new(), 0);
    loop {
        let (frame, content) = source.next()?;
        match frame {
            Frame::Row => {
                let row = String::from_utf8(content).map_err(|e| invalid(e.to_string()))?;
                hasher.row(&row);
                if !rows.is_empty() {
                    rows.push(',');
                }
                rows.push_str(&row);
                count += 1;
                if count == INSERT_ROWS || rows.len() >= INSERT_LEN {
                    insert_rows(txn, table, &mut rows)?;
                    count = 0;
                }
            }
            Frame::Checksum => {
                insert_rows(txn, table, &mut rows)?;
                let checksum = hasher.finish();
                if parse::<Checksum>(&content)? != checksum {
                    return Err(invalid(format!("wrong checksum of table {table}")));
                }
                return Ok(checksum);
            }
            _ => return Err(invalid(format!("unexpected {frame:?} in table {table}"))),
        }
    }
}

fn import_snapshot(
    txn: &DatabaseTransaction,
    master_fingerprint: &str,
    mut source: Decryptor<impl Read>,
    header: &Header,
) -> Result<(), Error> {
    lock_schema(txn)?;
    if read_identity(txn)?.is_some() {
        return Err(Error::DatabaseAlreadyInitialized);
    }
    let row = block_on(txn.query_one_raw(stmt(
        "SELECT EXISTS (SELECT 1 FROM pg_class WHERE relnamespace = current_schema()::regnamespace \
         AND relkind IN ('r', 'p')) AS used",
        vec![],
    )))?;
    if row.map_or(Ok(true), |r| r.try_get("", "used"))? {
        return Err(Error::DatabaseNotEmpty);
    }

    // the schema the export was made with, brought up to date only once the data is there
    block_on(Migrator::up(txn, Some(header.migrations.len() as u32)))?;
    block_on(txn.execute_unprepared(&create_identity_table()))?;
    create_own_tables(txn)?;
    set_output(txn)?;
    let known = data_tables();
    let mut checksums = vec![];
    for table in &header.tables {
        let (frame, name) = source.next()?;
        if frame != Frame::Table || name != table.as_bytes() || !known.contains(table) {
            return Err(invalid(format!("unexpected content in place of {table}")));
        }
        checksums.push((table, import_table(txn, table, &mut source)?));
    }
    // without these, indexes that have been used could be used again
    let sequences: Vec<(String, Option<i64>)> = source.json(Frame::Sequences)?;
    source.finish()?;
    for (name, last_value) in sequences {
        if let Some(last_value) = last_value {
            block_on(txn.query_one_raw(stmt(
                "SELECT setval(quote_ident($1)::regclass, $2)",
                vec![name.into(), last_value.into()],
            )))?;
        }
    }
    // what the database has is what the export has
    for (table, checksum) in checksums {
        if read_rows(txn, table, |_| Ok(()))? != checksum {
            return Err(Error::Database {
                details: format!("table {table} has not been imported as it was"),
            });
        }
    }
    check_fingerprint(txn, master_fingerprint)?;
    update_schema(txn)
}

/// Import the wallet with the given fingerprint from the export at `path` into an empty database.
pub(crate) fn import_store(
    config: &PostgresConfig,
    master_fingerprint: &str,
    path: &Path,
    password: &str,
) -> Result<(), Error> {
    let mut source = Decryptor::new(BufReader::new(fs::File::open(path)?), password)?;
    let header: Header = source.json(Frame::Header)?;
    if header.master_fingerprint != master_fingerprint {
        return Err(Error::FingerprintMismatch);
    }
    let migrations: Vec<String> = Migrator::migrations()
        .iter()
        .map(|m| m.name().to_string())
        .collect();
    // they're applied in the order of the migrator, which is not the one of the names
    let expected: HashSet<_> = migrations.iter().take(header.migrations.len()).collect();
    if let Some(unknown) = header.migrations.iter().find(|m| !expected.contains(m)) {
        return Err(Error::UnsupportedBackupVersion {
            version: unknown.clone(),
        });
    }
    let connection = config.connect()?;
    let res = (|| {
        let txn = block_on(connection.begin())?;
        match import_snapshot(&txn, master_fingerprint, source, &header) {
            Ok(()) => Ok(block_on(txn.commit())?),
            Err(e) => {
                // in our runtime, as when dropping a DbTxn
                let _ = block_on(txn.rollback());
                Err(e)
            }
        }
    })();
    block_on(connection.close())?;
    res
}
