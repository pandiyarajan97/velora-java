package dev.velora.framework.database;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/** Thread-safe in-memory relational table store, QueryBuilder, Migrator, and Eloquent-style Model. */
public class DatabaseManager {
    private final Map<String, Table> tables = new ConcurrentHashMap<>();

    public static class Table {
        final AtomicLong autoInc = new AtomicLong(0);
        final List<Map<String, Object>> rows = Collections.synchronizedList(new ArrayList<>());
    }

    public void createTable(String name) {
        tables.computeIfAbsent(name, _k -> new Table());
    }

    public void dropIfExists(String name) {
        tables.remove(name);
    }

    public boolean hasTable(String name) {
        return tables.containsKey(name);
    }

    public QueryBuilder table(String name) {
        return new QueryBuilder(this, name);
    }

    public static class QueryBuilder {
        private final DatabaseManager db;
        private final String tableName;
        private final List<String> whereCols = new ArrayList<>();
        private final List<Object> whereVals = new ArrayList<>();
        private final List<String> nullCols = new ArrayList<>();
        private String orderCol;
        private boolean desc;

        QueryBuilder(DatabaseManager db, String tableName) {
            this.db = db;
            this.tableName = tableName;
        }

        public QueryBuilder where(String col, Object val) {
            whereCols.add(col);
            whereVals.add(val);
            return this;
        }

        public QueryBuilder whereNull(String col) {
            nullCols.add(col);
            return this;
        }

        public QueryBuilder latest(String col) {
            this.orderCol = col;
            this.desc = true;
            return this;
        }

        public List<Map<String, Object>> get() {
            Table t = db.tables.get(tableName);
            if (t == null) throw new IllegalStateException("Table does not exist: " + tableName);
            List<Map<String, Object>> out = new ArrayList<>();
            synchronized (t.rows) {
                for (Map<String, Object> r : t.rows) {
                    if (matches(r)) out.add(new LinkedHashMap<>(r));
                }
            }
            if (orderCol != null) {
                out.sort((a, b) -> {
                    int cmp = String.valueOf(a.get(orderCol)).compareTo(String.valueOf(b.get(orderCol)));
                    return desc ? -cmp : cmp;
                });
            }
            return out;
        }

        public Optional<Map<String, Object>> first() {
            List<Map<String, Object>> rows = get();
            return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
        }

        public int count() {
            return get().size();
        }

        public Map<String, Object> insert(Map<String, Object> data) {
            Table t = db.tables.get(tableName);
            if (t == null) throw new IllegalStateException("Table does not exist: " + tableName);
            Map<String, Object> row = new LinkedHashMap<>(data);
            row.putIfAbsent("id", t.autoInc.incrementAndGet());
            t.rows.add(row);
            return new LinkedHashMap<>(row);
        }

        public int update(Map<String, Object> updates) {
            Table t = db.tables.get(tableName);
            if (t == null) throw new IllegalStateException("Table does not exist: " + tableName);
            int updated = 0;
            synchronized (t.rows) {
                for (Map<String, Object> r : t.rows) {
                    if (matches(r)) {
                        r.putAll(updates);
                        updated++;
                    }
                }
            }
            return updated;
        }

        public int delete() {
            Table t = db.tables.get(tableName);
            if (t == null) throw new IllegalStateException("Table does not exist: " + tableName);
            int before = t.rows.size();
            synchronized (t.rows) {
                t.rows.removeIf(this::matches);
                return before - t.rows.size();
            }
        }

        private boolean matches(Map<String, Object> row) {
            for (String nc : nullCols) {
                if (row.get(nc) != null) return false;
            }
            for (int i = 0; i < whereCols.size(); i++) {
                Object actual = row.get(whereCols.get(i));
                Object expected = whereVals.get(i);
                if (!Objects.equals(String.valueOf(actual), String.valueOf(expected))) return false;
            }
            return true;
        }
    }

    public static class Model {
        private final DatabaseManager db;
        private final String table;
        private final Set<String> hidden;
        private final boolean softDeletes;

        public Model(DatabaseManager db, String table, Set<String> hidden, boolean softDeletes) {
            this.db = db;
            this.table = table;
            this.hidden = hidden;
            this.softDeletes = softDeletes;
        }

        public QueryBuilder query() {
            QueryBuilder q = db.table(table);
            if (softDeletes) q.whereNull("deleted_at");
            return q;
        }

        public Map<String, Object> create(Map<String, Object> input) {
            Map<String, Object> data = new LinkedHashMap<>(input);
            String now = Instant.now().toString();
            data.putIfAbsent("created_at", now);
            data.putIfAbsent("updated_at", now);
            return db.table(table).insert(data);
        }

        public Optional<Map<String, Object>> find(Object id) {
            return query().where("id", id).first();
        }

        public Map<String, Object> updateById(Object id, Map<String, Object> updates) {
            Map<String, Object> data = new LinkedHashMap<>(updates);
            data.put("updated_at", Instant.now().toString());
            query().where("id", id).update(data);
            return find(id).orElseThrow();
        }

        public void delete(Object id) {
            if (softDeletes) {
                db.table(table).where("id", id).update(Map.of("deleted_at", Instant.now().toString()));
            } else {
                db.table(table).where("id", id).delete();
            }
        }

        public Map<String, Object> sanitize(Map<String, Object> row) {
            Map<String, Object> copy = new LinkedHashMap<>(row);
            hidden.forEach(copy::remove);
            return copy;
        }
    }
}
