#include "core/store.hpp"

#include <sqlite3.h>

#include <filesystem>
#include <stdexcept>

namespace fs = std::filesystem;

namespace sentinel {
namespace {

struct Stmt {
    explicit Stmt(sqlite3* db, const char* sql) {
        if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            throw std::runtime_error(std::string("sqlite prepare: ") + sqlite3_errmsg(db));
        }
    }
    ~Stmt() {
        if (stmt) sqlite3_finalize(stmt);
    }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    void text(int idx, const std::string& value) {
        sqlite3_bind_text(stmt, idx, value.c_str(), -1, SQLITE_TRANSIENT);
    }
    sqlite3_stmt* stmt = nullptr;
};

void exec(sqlite3* db, const char* sql) {
    char* error = nullptr;
    if (sqlite3_exec(db, sql, nullptr, nullptr, &error) != SQLITE_OK) {
        std::string message = error ? error : "sqlite exec failed";
        sqlite3_free(error);
        throw std::runtime_error(message);
    }
}

}  // namespace

Store::Store(const std::string& db_path) {
    fs::path parent = fs::path(db_path).parent_path();
    if (!parent.empty()) {
        std::error_code ec;
        fs::create_directories(parent, ec);
        fs::permissions(parent, fs::perms::owner_all, fs::perm_options::replace, ec);
    }
    if (sqlite3_open_v2(db_path.c_str(), &db_,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
        std::string message = db_ ? sqlite3_errmsg(db_) : "sqlite open failed";
        sqlite3_close(db_);
        db_ = nullptr;
        throw std::runtime_error(message);
    }
    exec(db_, "PRAGMA journal_mode=WAL;");
    exec(db_, "PRAGMA synchronous=NORMAL;");
    exec(db_,
         "CREATE TABLE IF NOT EXISTS seen_keys("
         " category TEXT NOT NULL, key TEXT NOT NULL, first_seen INTEGER NOT NULL,"
         " detail TEXT, PRIMARY KEY(category, key));"
         "CREATE TABLE IF NOT EXISTS events("
         " id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, kind INTEGER NOT NULL,"
         " pid INTEGER, ppid INTEGER, title TEXT NOT NULL, summary TEXT NOT NULL,"
         " details TEXT NOT NULL);"
         "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);");
}

Store::~Store() {
    if (db_) sqlite3_close(db_);
}

bool Store::mark_seen(const std::string& category, const std::string& key,
                      const std::string& detail) {
    std::lock_guard<std::mutex> lock(mutex_);
    Stmt stmt(db_,
              "INSERT OR IGNORE INTO seen_keys(category, key, first_seen, detail)"
              " VALUES(?, ?, strftime('%s','now'), ?);");
    stmt.text(1, category);
    stmt.text(2, key);
    stmt.text(3, detail);
    if (sqlite3_step(stmt.stmt) != SQLITE_DONE) return false;
    return sqlite3_changes(db_) > 0;
}

bool Store::has_seen(const std::string& category, const std::string& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    Stmt stmt(db_, "SELECT 1 FROM seen_keys WHERE category = ? AND key = ? LIMIT 1;");
    stmt.text(1, category);
    stmt.text(2, key);
    return sqlite3_step(stmt.stmt) == SQLITE_ROW;
}

void Store::forget_seen(const std::string& category, const std::string& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    Stmt stmt(db_, "DELETE FROM seen_keys WHERE category = ? AND key = ?;");
    stmt.text(1, category);
    stmt.text(2, key);
    sqlite3_step(stmt.stmt);
}

void Store::record_event(const AlertEvent& event) {
    std::lock_guard<std::mutex> lock(mutex_);
    Stmt stmt(db_,
              "INSERT INTO events(ts, kind, pid, ppid, title, summary, details)"
              " VALUES(?, ?, ?, ?, ?, ?, ?);");
    sqlite3_bind_int64(stmt.stmt, 1, event.timestamp_unix);
    sqlite3_bind_int(stmt.stmt, 2, static_cast<int>(event.kind));
    sqlite3_bind_int(stmt.stmt, 3, event.pid);
    sqlite3_bind_int(stmt.stmt, 4, event.ppid);
    stmt.text(5, event.title);
    stmt.text(6, event.summary);
    stmt.text(7, event.details);
    if (sqlite3_step(stmt.stmt) != SQLITE_DONE) return;
    if (++inserts_since_prune_ >= 100) {
        inserts_since_prune_ = 0;
        prune_events_locked(1000);
    }
}

void Store::prune_events_locked(int keep) {
    Stmt stmt(db_,
              "DELETE FROM events WHERE id NOT IN"
              " (SELECT id FROM events ORDER BY id DESC LIMIT ?);");
    sqlite3_bind_int(stmt.stmt, 1, keep);
    sqlite3_step(stmt.stmt);
}

std::vector<AlertEvent> Store::recent_events(int limit) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<AlertEvent> out;
    Stmt stmt(db_,
              "SELECT id, ts, kind, pid, ppid, title, summary, details FROM events"
              " ORDER BY id DESC LIMIT ?;");
    sqlite3_bind_int(stmt.stmt, 1, limit);
    while (sqlite3_step(stmt.stmt) == SQLITE_ROW) {
        AlertEvent event;
        event.id = sqlite3_column_int64(stmt.stmt, 0);
        event.timestamp_unix = sqlite3_column_int64(stmt.stmt, 1);
        event.kind = static_cast<AlertKind>(sqlite3_column_int(stmt.stmt, 2));
        event.pid = sqlite3_column_int(stmt.stmt, 3);
        event.ppid = sqlite3_column_int(stmt.stmt, 4);
        const auto* title = reinterpret_cast<const char*>(sqlite3_column_text(stmt.stmt, 5));
        const auto* summary = reinterpret_cast<const char*>(sqlite3_column_text(stmt.stmt, 6));
        const auto* details = reinterpret_cast<const char*>(sqlite3_column_text(stmt.stmt, 7));
        event.title = title ? title : "";
        event.summary = summary ? summary : "";
        event.details = details ? details : "";
        out.push_back(std::move(event));
    }
    return out;
}

int64_t Store::event_count() {
    std::lock_guard<std::mutex> lock(mutex_);
    Stmt stmt(db_, "SELECT COUNT(*) FROM events;");
    if (sqlite3_step(stmt.stmt) != SQLITE_ROW) return 0;
    return sqlite3_column_int64(stmt.stmt, 0);
}

int64_t Store::latest_event_id() {
    std::lock_guard<std::mutex> lock(mutex_);
    Stmt stmt(db_, "SELECT COALESCE(MAX(id), 0) FROM events;");
    if (sqlite3_step(stmt.stmt) != SQLITE_ROW) return 0;
    return sqlite3_column_int64(stmt.stmt, 0);
}

void Store::clear_baselines() {
    std::lock_guard<std::mutex> lock(mutex_);
    Stmt seen(db_, "DELETE FROM seen_keys;");
    sqlite3_step(seen.stmt);
    Stmt meta(db_, "DELETE FROM meta WHERE key != 'last_ack_event_id';");
    sqlite3_step(meta.stmt);
}

std::string Store::get_meta(const std::string& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    Stmt stmt(db_, "SELECT value FROM meta WHERE key = ?;");
    stmt.text(1, key);
    if (sqlite3_step(stmt.stmt) != SQLITE_ROW) return {};
    const auto* value = reinterpret_cast<const char*>(sqlite3_column_text(stmt.stmt, 0));
    return value ? value : "";
}

void Store::set_meta(const std::string& key, const std::string& value) {
    std::lock_guard<std::mutex> lock(mutex_);
    Stmt stmt(db_,
              "INSERT INTO meta(key, value) VALUES(?, ?)"
              " ON CONFLICT(key) DO UPDATE SET value = excluded.value;");
    stmt.text(1, key);
    stmt.text(2, value);
    sqlite3_step(stmt.stmt);
}

void Store::erase_meta(const std::string& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    Stmt stmt(db_, "DELETE FROM meta WHERE key = ?;");
    stmt.text(1, key);
    sqlite3_step(stmt.stmt);
}

}  // namespace sentinel
