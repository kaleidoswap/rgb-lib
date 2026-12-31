//! The files of a wallet.
//!
//! Part of the wallet data is in files inside the wallet directory: the manifest, consignments,
//! PSBTs, fascias, signed transactions, media and the state of operations in progress. For a
//! wallet in SQLite, the directory is where they're kept.
//!
//! For a wallet in PostgreSQL the database holds them, and the directory is a local copy of what
//! the database has: opening the wallet makes it match, from an empty directory too. Code that
//! needs a file reads and writes the local copy. The functions of this module are to be used to
//! write, rename or remove one, as they record that it changed: the next transaction to commit
//! then saves it along with the changes it belongs to, while [`RgbLibDatabase::flush_files`] saves
//! it right away, for a file that must be safe before going on (e.g. before broadcasting).
//!
//! A file changed by an operation that then failed stays recorded as changed, so what the
//! database has is what the directory had when the last transaction was committed.

use super::*;

/// Record that the file at `path` has been written, renamed or removed.
#[cfg(feature = "wallet")]
pub(crate) fn changed(path: &Path) {
    #[cfg(feature = "postgres")]
    if let Some((store, name)) = postgres::store_of(path) {
        store.changed(name);
    }
    #[cfg(not(feature = "postgres"))]
    let _ = path;
}

/// Save the file at `path`, which has changed, without waiting for a transaction to commit.
#[cfg(feature = "_online")]
pub(crate) fn save_now(path: &Path) -> Result<(), Error> {
    #[cfg(feature = "postgres")]
    if let Some((store, name)) = postgres::store_of(path) {
        store.changed(name);
        store.flush()?;
    }
    #[cfg(not(feature = "postgres"))]
    let _ = path;
    Ok(())
}

pub(crate) fn remove_file(path: &Path) -> io::Result<()> {
    let res = fs::remove_file(path);
    changed(path);
    res
}

#[cfg(feature = "_online")]
pub(crate) fn remove_dir_all(dir: &Path) -> io::Result<()> {
    let res = fs::remove_dir_all(dir);
    dir_changed(dir);
    res
}

#[cfg(feature = "_online")]
pub(crate) fn rename_dir(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    dir_changed(from);
    dir_changed(to);
    Ok(())
}

/// Record that the files in `dir`, or the ones it had, have changed.
#[cfg(feature = "_online")]
fn dir_changed(dir: &Path) {
    #[cfg(feature = "postgres")]
    if let Some((store, name)) = postgres::store_of(dir) {
        store.dir_changed(&name);
    }
    #[cfg(not(feature = "postgres"))]
    let _ = dir;
}

#[cfg(not(feature = "postgres"))]
impl RgbLibDatabase {
    /// Save the files that have changed, if the database is where they're kept.
    pub(crate) fn flush_files(&self) -> Result<(), Error> {
        Ok(())
    }
}

#[cfg(not(feature = "postgres"))]
impl DbTxn {
    /// Save the file at `path` with the given content in this transaction, if the database is
    /// where the files are kept. It's up to the caller to write it once this has committed.
    #[cfg(feature = "_online")]
    pub(crate) fn save_file_on_commit(&self, _path: &Path, _content: &[u8]) {}

    /// Counterpart of [`Self::save_file_on_commit`] for a file to be removed.
    pub(crate) fn remove_file_on_commit(&self, _path: &Path) {}
}

#[cfg(feature = "postgres")]
pub(crate) mod postgres {
    use std::collections::BTreeSet;

    use sea_orm::ConnectionTrait;
    use walkdir::WalkDir;

    use super::*;
    use crate::database::lease::{Lease, LeaseKeeper};
    use crate::database::postgres::stmt;
    use crate::utils::atomic_write;
    use crate::wallet::core::{
        MEDIA_DIR, RGB_LIB_DB_NAME, WALLET_LOCK_FILE, WALLET_MANIFEST_FILE, WALLET_RESTORE_MARKER,
    };
    use crate::wallet::utils::{LOG_FILE, hash_bytes_hex, hash_file};

    /// The table holding the files, by path relative to the wallet directory.
    pub(crate) const FILE_TABLE: &str = "rgb_lib_wallet_file";

    /// Where the local files that opening the wallet replaces or removes are moved.
    const SUPERSEDED_DIR: &str = "superseded_files";

    /// The stores of the open wallets, by wallet directory.
    static STORES: LazyLock<Mutex<HashMap<PathBuf, std::sync::Weak<FileStore>>>> =
        LazyLock::new(Default::default);

    /// The store holding the file at `path` and the name it has there, if it belongs to an open
    /// wallet in PostgreSQL.
    pub(super) fn store_of(path: &Path) -> Option<(Arc<FileStore>, String)> {
        let stores = STORES.lock().unwrap_or_else(|e| e.into_inner());
        if stores.is_empty() {
            return None;
        }
        let store = path
            .ancestors()
            .find_map(|dir| stores.get(dir).and_then(std::sync::Weak::upgrade))?;
        let name = file_name(&store.wallet_dir, path)?;
        Some((store, name))
    }

    /// The name in the database of the file at `path`, if it's one to be saved there.
    fn file_name(wallet_dir: &Path, path: &Path) -> Option<String> {
        let relative = path.strip_prefix(wallet_dir).ok()?;
        let parts: Vec<_> = relative
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect();
        let (first, last) = (parts.first()?, parts.last()?);
        let local_only = [
            LOG_FILE,
            WALLET_LOCK_FILE,
            WALLET_RESTORE_MARKER,
            SUPERSEDED_DIR,
        ]
        .contains(&first.as_ref())
            || first.starts_with(RGB_LIB_DB_NAME)
            || last.ends_with(".tmp");
        (!local_only).then(|| parts.join("/"))
    }

    /// The names of the files in `dir`, which is `wallet_dir` or inside it.
    fn list_files(wallet_dir: &Path, dir: &Path) -> Result<Vec<String>, Error> {
        let mut names = vec![];
        for entry in WalkDir::new(dir) {
            let entry = entry.map_err(io::Error::from)?;
            if entry.file_type().is_file() {
                names.extend(file_name(wallet_dir, entry.path()));
            }
        }
        Ok(names)
    }

    /// A file to be written to the database.
    pub(crate) struct Change {
        name: String,
        /// Its content and SHA256 hash, or None if it's to be removed
        content: Option<(Vec<u8>, String)>,
    }

    impl Change {
        fn new(name: String, content: Option<Vec<u8>>) -> Self {
            Self {
                name,
                content: content.map(|bytes| {
                    let hash = hash_bytes_hex(&bytes);
                    (bytes, hash)
                }),
            }
        }
    }

    #[derive(Default)]
    struct State {
        /// The hash of each file in the database
        stored: HashMap<String, String>,
        /// The files that may differ from the ones in the database
        changed: BTreeSet<String>,
    }

    /// The files of an open wallet.
    pub(crate) struct FileStore {
        wallet_dir: PathBuf,
        /// A connection of its own, to commit what must be safe while a transaction of the wallet
        /// is in progress. To never wait for that one, which only ends after, the wallet's
        /// transactions write to the tables written here only when they're about to commit.
        journal: DatabaseConnection,
        lease: LeaseKeeper,
        state: Mutex<State>,
    }

    impl FileStore {
        /// Make the wallet directory match the files in the database, then keep track of what
        /// changes there.
        ///
        /// The local files that are not the ones in the database, left by an operation that was
        /// interrupted before being committed or by another version of the wallet, are moved to a
        /// directory of their own rather than deleted.
        pub(crate) fn open(
            connection: &DatabaseConnection,
            journal: DatabaseConnection,
            lease: LeaseKeeper,
            wallet_dir: &Path,
            logger: &Logger,
        ) -> Result<Arc<Self>, Error> {
            let stored: HashMap<String, String> = block_on(connection.query_all_raw(stmt(
                &format!("SELECT path, sha256 FROM {FILE_TABLE}"),
                vec![],
            )))?
            .iter()
            .map(|row| Ok((row.try_get("", "path")?, row.try_get("", "sha256")?)))
            .collect::<Result<_, DbErr>>()?;
            if !stored.contains_key(WALLET_MANIFEST_FILE) {
                return Err(Error::Database {
                    details: s!("the database holds no wallet manifest"),
                });
            }

            let superseded = wallet_dir
                .join(SUPERSEDED_DIR)
                .join(now().unix_timestamp_nanos().to_string());
            let set_aside = |name: &str| -> Result<(), Error> {
                warn!(
                    logger,
                    "Moving local file {name} to {superseded:?}, as it's not the one in the database"
                );
                let destination = superseded.join(name);
                fs::create_dir_all(destination.parent().expect("a file is in a directory"))?;
                fs::rename(wallet_dir.join(name), destination)?;
                Ok(())
            };
            for name in list_files(wallet_dir, wallet_dir)? {
                // a media file is named after its hash and can have been provided by the user, to
                // be used by a later operation
                let media = name.split('/').next() == Some(MEDIA_DIR);
                if !stored.contains_key(&name) && !media {
                    set_aside(&name)?;
                }
            }
            for (name, hash) in &stored {
                let path = wallet_dir.join(name);
                if file_name(wallet_dir, &path).as_ref() != Some(name)
                    || Path::new(name)
                        .components()
                        .any(|c| !matches!(c, std::path::Component::Normal(_)))
                {
                    return Err(Error::Database {
                        details: format!("invalid file name in the database: {name}"),
                    });
                }
                if path.exists() {
                    if hash_file(&path)? == *hash {
                        continue;
                    }
                    set_aside(name)?;
                }
                let content = read(connection, name)?.ok_or_else(|| Error::Database {
                    details: format!("file {name} not found in the database"),
                })?;
                fs::create_dir_all(path.parent().expect("a file is in a directory"))?;
                atomic_write(&path, &content)?;
            }

            let store = Arc::new(Self {
                wallet_dir: wallet_dir.to_path_buf(),
                journal,
                lease,
                state: Mutex::new(State {
                    stored,
                    changed: BTreeSet::new(),
                }),
            });
            let mut stores = STORES.lock().unwrap_or_else(|e| e.into_inner());
            stores.retain(|_, store| store.strong_count() != 0);
            stores.insert(wallet_dir.to_path_buf(), Arc::downgrade(&store));
            Ok(store)
        }

        fn state(&self) -> std::sync::MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(|e| e.into_inner())
        }

        pub(crate) fn journal(&self) -> &DatabaseConnection {
            &self.journal
        }

        pub(crate) fn lease(&self) -> &Lease {
            &self.lease
        }

        pub(super) fn changed(&self, name: String) {
            self.state().changed.insert(name);
        }

        #[cfg(feature = "_online")]
        pub(super) fn dir_changed(&self, dir: &str) {
            let present = list_files(&self.wallet_dir, &self.wallet_dir.join(dir));
            let prefix = format!("{dir}/");
            let mut state = self.state();
            let gone: Vec<String> = state
                .stored
                .keys()
                .filter(|name| name.starts_with(&prefix))
                .cloned()
                .collect();
            state.changed.extend(gone);
            // a directory that can't be listed is one that has been removed
            state.changed.extend(present.unwrap_or_default());
        }

        /// The changes to be written to the database: the files in `on_commit`, with the content
        /// they're to have, and the other ones recorded as changed, as they are now.
        ///
        /// The latter are no longer recorded as changed: call [`Self::saved`] or [`Self::unsaved`]
        /// next.
        pub(crate) fn take_changes(
            &self,
            on_commit: Vec<(PathBuf, Option<Vec<u8>>)>,
        ) -> Result<Vec<Change>, Error> {
            let mut changes: Vec<Change> = vec![];
            for (path, content) in on_commit {
                let Some(name) = file_name(&self.wallet_dir, &path) else {
                    continue;
                };
                changes.retain(|c| c.name != name);
                changes.push(Change::new(name, content));
            }
            let recorded = std::mem::take(&mut self.state().changed);
            for name in &recorded {
                if changes.iter().any(|c| c.name == *name) {
                    continue;
                }
                let content = match fs::read(self.wallet_dir.join(name)) {
                    Ok(content) => Some(content),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => {
                        self.state().changed.extend(recorded);
                        return Err(e.into());
                    }
                };
                changes.push(Change::new(name.clone(), content));
            }
            let state = self.state();
            changes.retain(|c| state.stored.get(&c.name) != c.content.as_ref().map(|(_, h)| h));
            Ok(changes)
        }

        /// Record that `changes` have been committed.
        pub(crate) fn saved(&self, changes: Vec<Change>) {
            let mut state = self.state();
            for change in changes {
                match change.content {
                    Some((_, hash)) => state.stored.insert(change.name, hash),
                    None => state.stored.remove(&change.name),
                };
            }
        }

        /// Record that `changes` have not been committed.
        pub(crate) fn unsaved(&self, changes: Vec<Change>) {
            self.state()
                .changed
                .extend(changes.into_iter().map(|c| c.name));
        }

        /// Commit the files that have changed, along with what `also` writes, in a transaction of
        /// their own.
        pub(crate) fn flush_with<T>(
            &self,
            also: impl FnOnce(&DatabaseTransaction) -> Result<T, Error>,
        ) -> Result<T, Error> {
            let changes = self.take_changes(vec![])?;
            let res = (|| {
                let txn = block_on(self.journal.begin())?;
                let written = write(&txn, &changes)
                    .and_then(|()| also(&txn))
                    .and_then(|res| self.lease.renew(&txn).map(|()| res));
                match written {
                    Ok(res) => {
                        block_on(txn.commit())?;
                        Ok(res)
                    }
                    Err(e) => {
                        // in our runtime, as when dropping a DbTxn
                        let _ = block_on(txn.rollback());
                        Err(e)
                    }
                }
            })();
            match &res {
                Ok(_) => self.saved(changes),
                Err(_) => self.unsaved(changes),
            }
            res
        }

        /// Commit the files that have changed. This checks that the lease is held in any case, as
        /// what comes next can't be undone.
        pub(crate) fn flush(&self) -> Result<(), Error> {
            if self.state().changed.is_empty() {
                return self.lease.renew(&self.journal);
            }
            self.flush_with(|_| Ok(()))
        }

        /// Panic if the wallet directory isn't what the database has, but for the changes that are
        /// recorded: some code has then changed a file without using this module.
        ///
        /// The files in `on_commit` are left out, as they're written after the commit.
        #[cfg(test)]
        pub(crate) fn check_changes_recorded(&self, on_commit: &[PathBuf]) {
            let present = list_files(&self.wallet_dir, &self.wallet_dir).unwrap();
            let state = self.state();
            let mut names: BTreeSet<&String> = present.iter().collect();
            names.extend(state.stored.keys());
            for name in names {
                // the user can add media files, which are not saved until an operation uses them
                let unused_media = name.starts_with(MEDIA_DIR) && !state.stored.contains_key(name);
                let path = self.wallet_dir.join(name);
                if state.changed.contains(name) || unused_media || on_commit.contains(&path) {
                    continue;
                }
                let hash = path.exists().then(|| hash_file(&path).unwrap());
                assert_eq!(
                    hash.as_ref(),
                    state.stored.get(name),
                    "the change to {name} has not been recorded"
                );
            }
        }
    }

    /// Write `changes` to the database.
    pub(crate) fn write<C: ConnectionTrait>(
        connection: &C,
        changes: &[Change],
    ) -> Result<(), Error> {
        for change in changes {
            let statement = match &change.content {
                Some((content, hash)) => stmt(
                    &format!(
                        "INSERT INTO {FILE_TABLE} (path, content, sha256) VALUES ($1, $2, $3) \
                         ON CONFLICT (path) DO UPDATE \
                         SET content = excluded.content, sha256 = excluded.sha256"
                    ),
                    vec![
                        change.name.clone().into(),
                        content.clone().into(),
                        hash.clone().into(),
                    ],
                ),
                None => stmt(
                    &format!("DELETE FROM {FILE_TABLE} WHERE path = $1"),
                    vec![change.name.clone().into()],
                ),
            };
            block_on(connection.execute_raw(statement))?;
        }
        Ok(())
    }

    /// Write the file `name`, before the wallet is first opened.
    pub(crate) fn write_file<C: ConnectionTrait>(
        connection: &C,
        name: &str,
        content: Vec<u8>,
    ) -> Result<(), Error> {
        write(connection, &[Change::new(name.to_string(), Some(content))])
    }

    /// Read the file `name`, checking that its content is the one that was saved.
    pub(crate) fn read<C: ConnectionTrait>(
        connection: &C,
        name: &str,
    ) -> Result<Option<Vec<u8>>, Error> {
        let row = block_on(connection.query_one_raw(stmt(
            &format!("SELECT content, sha256 FROM {FILE_TABLE} WHERE path = $1"),
            vec![name.into()],
        )))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let content: Vec<u8> = row.try_get("", "content")?;
        let hash: String = row.try_get("", "sha256")?;
        if hash_bytes_hex(&content) != hash {
            return Err(Error::Database {
                details: format!("file {name} in the database doesn't match its hash"),
            });
        }
        Ok(Some(content))
    }

    impl RgbLibDatabase {
        /// Save the files that have changed, if the database is where they're kept, without
        /// waiting for a transaction to commit.
        pub(crate) fn flush_files(&self) -> Result<(), Error> {
            match &self.files {
                Some(files) => files.flush(),
                None => Ok(()),
            }
        }
    }

    impl DbTxn {
        /// Save the file at `path` with the given content in this transaction, if the database is
        /// where the files are kept. It's up to the caller to write it once this has committed.
        #[cfg(feature = "_online")]
        pub(crate) fn save_file_on_commit(&self, path: &Path, content: &[u8]) {
            self.file_on_commit(path, Some(content.to_vec()));
        }

        /// Counterpart of [`Self::save_file_on_commit`] for a file to be removed.
        pub(crate) fn remove_file_on_commit(&self, path: &Path) {
            self.file_on_commit(path, None);
        }

        fn file_on_commit(&self, path: &Path, content: Option<Vec<u8>>) {
            if self.files.is_some() {
                self.commit_work().files.push((path.to_path_buf(), content));
            }
        }
    }
}
