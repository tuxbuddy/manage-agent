package httpreport

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "github.com/mattn/go-sqlite3"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// One immutable row is one HTTP request. In particular a retried packet must
// not acquire another cycle's samples. The control plane may have committed
// it before we saw a connection error, or before our process was stopped.
type hostMetricStore struct {
	db      *sql.DB
	limits  config.HostMetricsConfig
	machine string
	origin  string
}

func openHostStore(base, origin, machine string, limits config.HostMetricsConfig) (*hostMetricStore, error) {
	if base == "" || origin == "" || machine == "" {
		return nil, errors.New("missing metric spool identity or data directory")
	}
	dir, err := filepath.Abs(filepath.Join(base, "host-metrics"))
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("host metric spool must be a private directory")
	}
	path := filepath.Join(dir, "queue.sqlite")
	for _, ext := range []string{"", "-wal", "-shm", "-journal"} {
		st, e := os.Lstat(path + ext)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("unsafe host metric database file")
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	db, err := sql.Open("sqlite3", u.String()+"?_journal_mode=WAL&_synchronous=FULL&_busy_timeout=500&_txlock=immediate&_secure_delete=on")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(`CREATE TABLE IF NOT EXISTS packets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scope BLOB NOT NULL, queued INTEGER NOT NULL,
        samples INTEGER NOT NULL CHECK(samples BETWEEN 1 AND 1000),
        payload BLOB NOT NULL
    )`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open host metric queue: %w", err)
	}
	return &hostMetricStore{db: db, limits: limits, origin: origin, machine: machine}, nil
}

// Credentials and registration tokens are deliberately absent from the log.
// An ID alone can be reused by a different control plane.
func (s *hostMetricStore) scope(agent uint64) []byte {
	key, _ := json.Marshal([]any{s.origin, s.machine, agent})
	sum := sha256.Sum256(key)
	return sum[:]
}

type metricDepth struct {
	count, bytes, oldest int64
}
type hostRecord struct {
	id, queued, n, size int64
	raw                 []byte
}
type appendResult struct {
	metricDepth
	previous, rejected, expired, displaced, changed int64
}

// Capacity is measured in samples and encoded bytes, not SQLite file sizes.
// Keep the oldest packet intact until its response is known. Other packets
// cannot yet have been sent because the reader stops on the first failure.
func (s *hostMetricStore) append(id uint64, at int64, samples []MetricSample) (appendResult, error) {
	var out appendResult
	tx, err := s.db.Begin()
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	scope := s.scope(id)
	cutoff := at - s.limits.RetainSec
	if err = tx.QueryRow(`SELECT coalesce(max(id),0),
        coalesce(sum(CASE WHEN scope<>? THEN samples ELSE 0 END),0),
        coalesce(sum(CASE WHEN scope=? AND queued<=? THEN samples ELSE 0 END),0)
        FROM packets`, scope, scope, cutoff).Scan(&out.previous, &out.changed, &out.expired); err != nil {
		return out, err
	}
	if out.changed+out.expired > 0 {
		if _, err = tx.Exec("DELETE FROM packets WHERE scope<>? OR queued<=?", scope, cutoff); err != nil {
			return out, err
		}
	}
	if err = tx.QueryRow(`SELECT coalesce(sum(samples),0),coalesce(sum(length(payload)),0) FROM packets`).Scan(&out.count, &out.bytes); err != nil {
		return out, err
	}
	// Enforce reduced limits even on an empty collection. The first row is
	// the only one that might already have committed upstream.
	var headSamples, headBytes int64
	if out.count > 0 {
		if err = tx.QueryRow("SELECT samples,length(payload) FROM packets ORDER BY id LIMIT 1").Scan(&headSamples, &headBytes); err != nil {
			return out, err
		}
	}
	makeRoom := func(n, size int64) error {
		for out.count+n > s.limits.MaxEntries || out.bytes+size > s.limits.MaxBytes {
			var erased, bytes int64
			e := tx.QueryRow(`DELETE FROM packets WHERE id=(SELECT id FROM packets ORDER BY id LIMIT 1 OFFSET 1)
                RETURNING samples,length(payload)`).Scan(&erased, &bytes)
			if errors.Is(e, sql.ErrNoRows) {
				break
			}
			if e != nil {
				return e
			}
			out.displaced += erased
			out.count -= erased
			out.bytes -= bytes
		}

		return nil
	}
	if err = makeRoom(0, 0); err != nil {
		return out, err
	}
	for len(samples) > 0 {
		batch := samples[:min(len(samples), maxMetricUpload)]
		samples = samples[len(batch):]
		raw, e := json.Marshal(batch)
		n, size := int64(len(batch)), int64(len(raw))
		if e != nil || size > min(s.limits.MaxBytes, hostPacketBytes) || n > s.limits.MaxEntries {
			out.rejected += n
			continue
		}
		// A packet that cannot coexist with the protected head should
		// never evict any other waiting data.
		if headSamples+n > s.limits.MaxEntries || headBytes+size > s.limits.MaxBytes {
			out.rejected += n
			continue
		}
		if err = makeRoom(n, size); err != nil {
			return out, err
		}
		if _, err = tx.Exec("INSERT INTO packets(scope,queued,samples,payload) VALUES(?,?,?,?)", scope, at, n, raw); err != nil {
			return out, err
		}
		if headSamples == 0 {
			headSamples, headBytes = n, size
		}
		out.count += n
		out.bytes += size
	}
	if err = tx.QueryRow("SELECT coalesce((SELECT queued FROM packets ORDER BY id LIMIT 1),0)").Scan(&out.oldest); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

const hostPacketBytes int64 = 4 << 20

// Seed the first heartbeat from the journal. Never publish another
// registration's pending samples while the collector is warming up.
func (s *hostMetricStore) depth(id uint64) (metricDepth, error) {
	var d metricDepth
	err := s.db.QueryRow(`SELECT coalesce(sum(samples),0),coalesce(sum(length(payload)),0),
        coalesce(min(queued),0) FROM packets WHERE scope=?`, s.scope(id)).Scan(&d.count, &d.bytes, &d.oldest)
	return d, err
}

func (s *hostMetricStore) front(agent uint64) (hostRecord, error) {
	var p hostRecord
	err := s.db.QueryRow(`SELECT id,queued,samples,length(payload),
        CASE WHEN length(payload)<=? THEN payload END FROM packets
        WHERE scope=? ORDER BY id LIMIT 1`, hostPacketBytes, s.scope(agent)).Scan(&p.id, &p.queued, &p.n, &p.size, &p.raw)
	return p, err
}

func (p hostRecord) decode() ([]MetricSample, error) {
	var samples []MetricSample
	if len(p.raw) == 0 || json.Unmarshal(p.raw, &samples) != nil || int64(len(samples)) != p.n || len(samples) > maxMetricUpload || len(samples) == 0 {
		return nil, errors.New("corrupt host metric packet")
	}
	for _, m := range samples {
		if name := strings.TrimSpace(m.Metric); m.TS <= 0 || name == "" || len(name) > 64 {
			return nil, errors.New("invalid host sample")
		}
	}
	return samples, nil
}

func (s *hostMetricStore) remove(agent uint64, p hostRecord) (int64, error) {
	result, err := s.db.Exec("DELETE FROM packets WHERE id=? AND scope=?", p.id, s.scope(agent))
	if err != nil {
		return 0, err
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return 0, errors.New("metric packet changed during delivery")
	}
	var oldest int64
	err = s.db.QueryRow("SELECT coalesce((SELECT queued FROM packets ORDER BY id LIMIT 1),0)").Scan(&oldest)
	return oldest, err
}
