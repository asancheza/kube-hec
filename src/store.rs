use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use std::{fs, path::Path, time::Duration};

pub struct Store {
    pub connection: Connection,
}

pub struct Batch {
    pub first_id: i64,
    pub last_id: i64,
    pub count: usize,
    pub bytes: u64,
    pub body: Vec<u8>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).context("cannot create state directory")?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)?;
        }
        let connection = Connection::open(path).context("cannot open state database")?;
        connection.busy_timeout(Duration::from_secs(10))?;
        connection.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS cursors(
                 id TEXT PRIMARY KEY, offset INTEGER NOT NULL, prefix BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS partials(
                 id TEXT NOT NULL, stream TEXT NOT NULL,
                 timestamp TEXT NOT NULL, message TEXT NOT NULL,
                 PRIMARY KEY(id,stream)
             );
             CREATE TABLE IF NOT EXISTS queue(
                 id INTEGER PRIMARY KEY AUTOINCREMENT, payload BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS usage(
                 id INTEGER PRIMARY KEY CHECK(id=1), bytes INTEGER NOT NULL CHECK(bytes>=0)
             );
             CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT OR IGNORE INTO usage VALUES(1,0);
             CREATE TRIGGER IF NOT EXISTS queue_insert AFTER INSERT ON queue BEGIN
                 UPDATE usage SET bytes=bytes+length(NEW.payload) WHERE id=1;
             END;
             CREATE TRIGGER IF NOT EXISTS queue_delete AFTER DELETE ON queue BEGIN
                 UPDATE usage SET bytes=bytes-length(OLD.payload) WHERE id=1;
             END;
             CREATE TRIGGER IF NOT EXISTS partial_insert AFTER INSERT ON partials BEGIN
                 UPDATE usage SET bytes=bytes+length(CAST(NEW.message AS BLOB)) WHERE id=1;
             END;
             CREATE TRIGGER IF NOT EXISTS partial_update AFTER UPDATE ON partials BEGIN
                 UPDATE usage SET bytes=bytes+length(CAST(NEW.message AS BLOB))-length(CAST(OLD.message AS BLOB)) WHERE id=1;
             END;
             CREATE TRIGGER IF NOT EXISTS partial_delete AFTER DELETE ON partials BEGIN
                 UPDATE usage SET bytes=bytes-length(CAST(OLD.message AS BLOB)) WHERE id=1;
             END;",
        )?;
        Ok(Self { connection })
    }

    pub fn usage(&self) -> Result<u64> {
        Ok(self
            .connection
            .prepare_cached("SELECT bytes FROM usage WHERE id=1")?
            .query_row([], |r| unsigned(r, 0))?)
    }

    pub fn bind_profile(&self, profile: &str) -> Result<()> {
        let previous: Option<String> = self
            .connection
            .query_row(
                "SELECT value FROM settings WHERE key='profile'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        ensure!(
            previous.as_deref().is_none_or(|value| value == profile),
            "state directory belongs to a different pipeline; use a separate directory"
        );
        self.connection.execute(
            "INSERT OR IGNORE INTO settings VALUES('profile',?)",
            [profile],
        )?;
        Ok(())
    }

    pub fn bind_ack_policy(&self, enabled: bool) -> Result<()> {
        let previous: Option<String> = self
            .connection
            .query_row(
                "SELECT value FROM settings WHERE key='indexer_acks'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        ensure!(
            enabled || previous.as_deref() != Some("true") || self.queue_count()? == 0,
            "cannot disable indexer acknowledgements with queued events; drain with --indexer-acks first"
        );
        self.connection.execute(
            "INSERT INTO settings VALUES('indexer_acks',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [enabled.to_string()],
        )?;
        Ok(())
    }

    pub fn queue_count(&self) -> Result<u64> {
        Ok(self
            .connection
            .query_row("SELECT count(*) FROM queue", [], |r| unsigned(r, 0))?)
    }

    pub fn queue_window(&self, limit: usize) -> Result<(u64, u64)> {
        self.queue_window_after(0, limit)
    }

    pub fn queue_window_after(&self, after: i64, limit: usize) -> Result<(u64, u64)> {
        Ok(self
            .connection
            .prepare_cached(
                "SELECT count(*),coalesce(sum(bytes),0) FROM
             (SELECT length(payload)+1 AS bytes FROM queue WHERE id>? ORDER BY id LIMIT ?)",
            )?
            .query_row([after, i64::try_from(limit)?], |row| {
                Ok((unsigned(row, 0)?, unsigned(row, 1)?))
            })?)
    }

    pub fn batch(&self, max_events: usize, max_bytes: usize) -> Result<Option<Batch>> {
        self.batch_with_buffer(max_events, max_bytes, Vec::new())
    }

    pub fn batch_with_buffer(
        &self,
        max_events: usize,
        max_bytes: usize,
        body: Vec<u8>,
    ) -> Result<Option<Batch>> {
        self.batch_after(0, max_events, max_bytes, body)
    }

    pub fn batch_after(
        &self,
        after: i64,
        max_events: usize,
        max_bytes: usize,
        mut body: Vec<u8>,
    ) -> Result<Option<Batch>> {
        let mut query = self
            .connection
            .prepare_cached("SELECT id,payload FROM queue WHERE id>? ORDER BY id LIMIT ?")?;
        let mut rows = query.query([after, i64::try_from(max_events)?])?;
        body.clear();
        let mut count = 0;
        let mut bytes = 0;
        let mut last_id = 0;
        let mut first_id = 0;
        while let Some(row) = rows.next()? {
            let payload = row.get_ref(1)?.as_blob()?;
            let size = body
                .len()
                .checked_add(payload.len())
                .and_then(|n| n.checked_add(1))
                .context("batch size exceeds addressable memory")?;
            if count > 0 && size > max_bytes {
                break;
            }
            last_id = row.get(0)?;
            if count == 0 {
                first_id = last_id;
            }
            bytes += payload.len() as u64;
            body.extend_from_slice(payload);
            body.push(b'\n');
            count += 1;
        }
        Ok((count > 0).then_some(Batch {
            first_id,
            last_id,
            count,
            bytes,
            body,
        }))
    }

    pub fn acknowledge(&mut self, last_id: i64) -> Result<()> {
        self.acknowledge_range(0, last_id)
    }

    pub fn acknowledge_range(&mut self, first_id: i64, last_id: i64) -> Result<()> {
        ensure!(first_id <= last_id, "invalid acknowledgement range");
        let transaction = self.connection.transaction()?;
        transaction
            .prepare_cached("DELETE FROM queue WHERE id>=? AND id<=?")?
            .execute([first_id, last_id])?;
        transaction.commit()?;
        Ok(())
    }
}

pub fn cursor(transaction: &Transaction<'_>, id: &str) -> Result<Option<(u64, Vec<u8>)>> {
    Ok(transaction
        .prepare_cached("SELECT offset,prefix FROM cursors WHERE id=?")?
        .query_row([id], |row| Ok((unsigned(row, 0)?, row.get(1)?)))
        .optional()?)
}

pub fn set_cursor(
    transaction: &Transaction<'_>,
    id: &str,
    offset: u64,
    prefix: &[u8],
) -> Result<()> {
    ensure!(
        offset <= i64::MAX as u64,
        "input offset exceeds SQLite range"
    );
    transaction.prepare_cached(
        "INSERT INTO cursors VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET offset=excluded.offset,prefix=excluded.prefix",
    )?.execute(params![id, i64::try_from(offset)?, prefix])?;
    Ok(())
}

pub fn unsigned(row: &Row<'_>, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(row.get::<_, i64>(column)?).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}
