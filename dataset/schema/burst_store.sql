-- Uncloak burst store, schema 1.
--
-- The unit of storage is a burst, never a feature window. Feature windows are a
-- derived view, so changing the aggregator, the stride or the feature mathematics
-- never requires recollecting traffic.
--
-- One row per aggregated application burst of a (local, remote) flow.

PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS sessions (
    session_id      TEXT PRIMARY KEY,
    label           INTEGER NOT NULL CHECK (label IN (0, 1)),
    host_id         TEXT NOT NULL,
    os_family       TEXT,
    persona         TEXT,
    family          TEXT,
    framework       TEXT,
    framework_version TEXT,
    profile_name    TEXT,
    configured_sleep_s   REAL,
    configured_jitter_pct REAL,
    transport       TEXT,
    proc_name       TEXT,
    proc_path       TEXT,
    source_pcap     TEXT,
    pcap_sha256     TEXT,
    started_utc     TEXT,
    ended_utc       TEXT,
    notes           TEXT
);

CREATE TABLE IF NOT EXISTS bursts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    flow_key        TEXT NOT NULL,
    host_id         TEXT NOT NULL,
    proc_guid       TEXT,
    proc_name       TEXT,
    ts_start        REAL NOT NULL,
    ts_end          REAL NOT NULL,
    bytes_out       INTEGER NOT NULL DEFAULT 0,
    bytes_in        INTEGER NOT NULL DEFAULT 0,
    packets         INTEGER NOT NULL DEFAULT 0,
    -- Local source ports observed inside this burst, space separated.
    -- Required to reconstruct the exact connection cardinality of a window.
    local_ports     TEXT NOT NULL DEFAULT '',
    -- Seconds since the previous burst of the same flow. Windows never span a
    -- gap larger than the collector's max_gap_s, which is what removes the
    -- multi-hour inter-arrival artifacts.
    gap_before      REAL NOT NULL DEFAULT 0.0,
    sni             TEXT,
    dns_prior       INTEGER NOT NULL DEFAULT 0,
    raw_ip_flag     INTEGER NOT NULL DEFAULT 1,
    -- 1 when Sysmon/ETW attribution resolved this flow to a process image.
    -- Host-context features must be masked in training when this is 0.
    proc_known      INTEGER NOT NULL DEFAULT 0,
    proc_signed     INTEGER NOT NULL DEFAULT 1,
    proc_path_class INTEGER NOT NULL DEFAULT 3
);

CREATE INDEX IF NOT EXISTS idx_bursts_flow   ON bursts(session_id, flow_key, ts_start);
CREATE INDEX IF NOT EXISTS idx_bursts_ts     ON bursts(ts_start);
CREATE INDEX IF NOT EXISTS idx_bursts_proc   ON bursts(proc_guid);

-- Derived windows are cached here only to avoid recomputation during a training
-- session. They are always reproducible from ``bursts``.
CREATE TABLE IF NOT EXISTS windows (
    window_id       TEXT PRIMARY KEY,
    session_id      TEXT NOT NULL,
    flow_key        TEXT NOT NULL,
    label           INTEGER NOT NULL,
    window_start    REAL NOT NULL,
    window_end      REAL NOT NULL,
    window_span     REAL NOT NULL,
    span_per_burst  REAL NOT NULL,
    n_bursts        INTEGER NOT NULL,
    iat_median      REAL NOT NULL,
    iat_mad_ratio   REAL NOT NULL,
    iat_iqr_ratio   REAL NOT NULL,
    iat_bowley_skew REAL NOT NULL,
    size_out_median REAL NOT NULL,
    size_in_median  REAL NOT NULL,
    size_mad_ratio  REAL NOT NULL,
    conn_per_burst  REAL NOT NULL,
    raw_ip_flag     INTEGER NOT NULL,
    proc_signed     INTEGER NOT NULL,
    proc_path_class INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_windows_session ON windows(session_id, flow_key);
