# RGB Lib

`rgb-lib` is a Rust library which provides tools to build cross-platform RGB
compatible wallets in a simple fashion, without having to worry about Bitcoin
and RGB internals.

It primarily uses [bdk] to provide Bitcoin walleting functionalities, and
several RGB libraries to provide RGB specific functionalities that can be found
in the [rgb-protocol] organization.

The library has been designed to offer an offline usage
(some APIs do not require using Internet) and also a watch-only usage (the
library can work without private keys, sign operations will need to be performed
with another tool).

Multisig wallets are supported: each cosigner uses rgb-lib with the same
multisig setup and a separate singlesig wallet for signing.
To coordinate cosigners (propose operations, review, approve or refuse them),
use the [RGB multisig hub]. See [Multisig][docs-multisig] for more info.

N.B.: this library is still a work in progress and in its testing phase. Also,
as long as the version is 0.*, API breaking changes should be expected.

## Important remark
> :warning: **Warning: never instantiate a wallet in multiple places!**
>
> Using the same wallet (mnemonic phrase) on multiple directories or devices
> can lead to RGB asset loss due to improper UTXO management.
>
> Concurrent opens of the same directory return `WalletAlreadyOpen`, including
> watch-only/signing roles. Drop the wallet before reopening; GC bindings must
> release it explicitly. Never delete `wallet.lock`: deleting it while in use can
> bypass the lock.
>
> Some FUSE/CIFS/NFS setups have unsupported or unreliable locking.
> Open wallets after a fork without exec to avoid inherited locks.
> On iOS, use the app's own container or release before suspension to avoid
> termination for holding locks in a shared App Group container.
> On Windows, backup/sync tools may fail to read `wallet.lock`; delayed crash
> cleanup can briefly cause `WalletAlreadyOpen` on restart.

This library is intended to exclusively handle all UTXOs for the wallet. Using
the same mnemonic phrase on any other device, including with this same library,
can lead to serious issues and ultimately to RGB asset loss.

Each time the wallet is brought online, a consistency check is carried out to
make sure the UTXO set has not changed since the last synchronization and an
error is returned in case discrepancies are detected.

## VSS backups

The optional `vss` feature uploads encrypted backups of the complete wallet state,
including a consistent SQLite snapshot of RGB and BDK data, public wallet settings,
and address reuse indices. New uploads require encryption; configuring a wallet
with `with_encryption(false)` returns `VssEncryptionRequired`. Existing plaintext
VSS backups can still be downloaded and restored with their original signing key
and store ID. They may need the original wallet settings and a Bitcoin rescan,
because the historical sanitized format omitted BDK files and the wallet manifest.

New uploads use version-2 manifests and immutable upload generations. Publishing
the manifest is atomic, so an interrupted replacement leaves the previous backup
readable. Restore requires a client supporting this format; version-1 encrypted
and plaintext backups remain readable. Earlier generations and abandoned uploads
are retained for readers that already fetched an older manifest. Explicit backup
deletion removes all generations in the store's `backup/` namespace.

Auto-backup coalesces capture requests while an upload is running, before copying
or compressing wallet files. Snapshots coordinate RGB persistence and database
transactions and exclude transient runtime locks. A completed upload marks only
the operations captured in that snapshot as backed up. The
signing key derives the encryption key, so it must be recoverable independently
of the encrypted backup. Keep the mnemonic outside the wallet backup as before.

## PostgreSQL database (experimental)

By default a wallet keeps its database in SQLite, inside the wallet directory.
The optional `postgres` feature lets a singlesig wallet keep it in PostgreSQL
instead, for server deployments where the wallet data must outlive the host. It
isn't enabled by the `all` feature nor by the language bindings.

Such a wallet has the `Postgres` database type and takes its connection settings
(`PostgresConfig`) at runtime: they're never written to the wallet directory or
manifest. The database must be initialized explicitly, once, with
`Wallet::create_postgres_store`, which records the wallet's identity (network,
master fingerprint and account xpubs) and its manifest; `Wallet::new_postgres`
and `Wallet::load_postgres` then refuse a database that holds no wallet or
another one. A wallet never changes database type silently: a wallet created on
SQLite doesn't open on PostgreSQL, and vice versa.

The database also holds the files of the wallet, such as consignments and PSBTs,
saved in the same transaction as the changes they belong to. The wallet
directory is a local copy of them: opening the wallet makes it match the
database, so an empty directory will do. Local files that aren't the ones in the
database are moved to `superseded_files`, inside the wallet directory. A wallet
uses up to two connections.

Each transfer and vanilla transaction of such a wallet is an operation, with an
ID that never changes, which applications can store and look up with
`Wallet::get_wallet_operation`. An operation is saved before its transaction is
broadcast. If the wallet stops before saving the outcome, or a method returns an
error leaving the outcome unknown, `Wallet::list_interrupted_operations` returns
the operation and `Wallet::resume_wallet_operation` completes it, without
broadcasting again a transaction the indexer already knows. Check for
interrupted operations before retrying a failed call: calling e.g.
`Wallet::send` again starts another operation, which could pay twice.

Only one instance of a wallet can use its database, by holding a lease that each
write checks and renews. Opening a second one, on any host, fails with
`Error::WalletLeaseHeld` until the first is closed or, if its host is lost, for
about a minute. `Wallet::take_over_postgres_store` ends the lease without
waiting: the instance that held it can't write anything anymore and its methods
fail with `Error::WalletLeaseLost`.

The file and VSS backups are refused for these wallets. Use the backups of the
database server or `Wallet::export_postgres_store`, which writes a consistent
snapshot of the wallet, encrypted, even while the wallet is in use.
`Wallet::import_postgres_store` imports it into an empty database, on this or
another server. Never use a wallet from two databases, such as the original one
and an imported copy: the lease can't detect it, and assets would be lost. As
with any backup, don't go back to an old one if the wallet has made transfers
since then.

PostgreSQL 16 or later is expected.

## Language bindings
Bindings for other languages are available. Check the [bindings] directory.

## Tests
In order to run the available tests, execute:
```sh
cargo test --workspace --all-features
```

This command will run five [bitcoind] nodes, five [electrs] nodes, one
[esplora] node, four [RGB proxy] instances, one [RGB multisig hub] instance, an
[nginx] server (serving reject lists), an EVM ([anvil]) node and a PostgreSQL
server (for the `postgres` feature), in order to
perform integration tests in regtest and custom signet environments.

The database tests run on both SQLite and PostgreSQL, while the wallets of the
other ones are stored in SQLite. To run the latter on PostgreSQL wallets, set
the `RGB_LIB_TEST_DATABASE` environment variable to `postgres`, leaving out the
tests that need SQLite:
```sh
RGB_LIB_TEST_DATABASE=postgres cargo test --all-features wallet::test::send::
```

Services will not be stopped automatically after the test run. To stop them and
remove all containers, from the project root execute:
```sh
docker compose -f tests/compose.yaml down
```

## Diagrams
The [`docs/`](/docs) directory contains some documents and UML diagrams
to simplify the initial understanding of how rgb-lib operates.

These include typical flows for issuing/sending/receiving assets, the state
transitions of an asset transfer and [multisig][docs-multisig] coordination.

## Roadmap
- add an API to extend `BlindData` expiration
- add support for more databases
- improve UTXO management
- improve the library's performance


[RGB multisig hub]: https://github.com/RGB-Tools/rgb-multisig-hub
[RGB proxy]: https://github.com/RGB-Tools/rgb-proxy-server
[anvil]: https://github.com/foundry-rs/foundry
[bdk]: https://github.com/bitcoindevkit/bdk
[bindings]: bindings/
[docs-multisig]: docs/multisig.md
[bitcoind]: https://github.com/bitcoin/bitcoin
[electrs]: https://github.com/romanz/electrs
[esplora]: https://github.com/Blockstream/esplora
[nginx]: https://nginx.org
[rgb-protocol]: https://github.com/rgb-protocol
