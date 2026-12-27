-- v2: task assignment + structured audit log. Applied once (tracked in schema_meta).
ALTER TABLE tasks ADD COLUMN assignee TEXT;
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,      -- owner | runner | anon
  action TEXT NOT NULL,     -- task_created | decision:<kind> | claim | login_ok:<method> | login_fail:<method>
  task_id TEXT,
  detail TEXT NOT NULL DEFAULT ''
);
