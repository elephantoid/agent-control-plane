-- Protocol v1 ledger schema. Shared verbatim by agentd (local mode) and the Durable Object.
CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  action TEXT NOT NULL,
  args_json TEXT NOT NULL,
  args_digest TEXT NOT NULL,
  state TEXT NOT NULL,
  reason TEXT,
  safe INTEGER NOT NULL DEFAULT 0,
  attempt_id TEXT,
  lease_token TEXT,
  lease_runner TEXT,
  lease_expires_at INTEGER,
  version INTEGER NOT NULL DEFAULT 1,
  result_json TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tasks_state ON tasks(state, created_at);
CREATE TABLE IF NOT EXISTS events (
  event_id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  attempt_id TEXT,
  type TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
  nonce TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL,
  kind TEXT NOT NULL,          -- native_approval | business_question
  action TEXT NOT NULL,
  args_digest TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  status TEXT NOT NULL,        -- pending | approved | denied | consumed
  prompt TEXT NOT NULL DEFAULT '',
  answer TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS runners (
  id TEXT PRIMARY KEY,
  last_seen INTEGER NOT NULL
);
