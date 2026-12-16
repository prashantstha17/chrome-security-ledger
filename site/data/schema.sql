-- Chrome Releases Security Ledger (SQLite mirror)
CREATE TABLE releases (
  id INTEGER PRIMARY KEY,
  date TEXT NOT NULL,
  title TEXT NOT NULL,
  url TEXT NOT NULL,
  channel TEXT,
  platform TEXT,
  versions TEXT,
  claimed_fixes INTEGER,
  author TEXT,
  is_security INTEGER,
  appearance_count INTEGER,
  unique_cve_count INTEGER,
  exploit_wild_count INTEGER
);
CREATE TABLE bugs (
  cve TEXT PRIMARY KEY,
  cve_year INTEGER,
  bug_id TEXT,
  severity TEXT,
  scope TEXT,
  bug_type TEXT,
  bug_type_raw TEXT,
  bug_family TEXT,
  component TEXT,
  description TEXT,
  finder TEXT,
  finder_org TEXT,
  finder_note TEXT,
  reporter_raw TEXT,
  reported_date TEXT,
  reward_state TEXT,
  reward_raw TEXT,
  reward_usd REAL,
  exploit_wild INTEGER,
  first_release_id INTEGER,
  first_release_date TEXT,
  last_release_date TEXT,
  appearances_count INTEGER,
  issue_url TEXT,
  nvd_url TEXT,
  source_url TEXT,
  FOREIGN KEY(first_release_id) REFERENCES releases(id)
);
CREATE TABLE appearances (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cve TEXT NOT NULL,
  release_id INTEGER NOT NULL,
  date TEXT,
  channel TEXT,
  platform TEXT,
  severity TEXT,
  reward_raw TEXT,
  reward_state TEXT,
  reward_usd REAL,
  bug_id TEXT,
  finder TEXT,
  reported_date TEXT,
  description TEXT,
  scope TEXT,
  FOREIGN KEY(cve) REFERENCES bugs(cve),
  FOREIGN KEY(release_id) REFERENCES releases(id)
);
CREATE TABLE release_cves (
  release_id INTEGER NOT NULL,
  cve TEXT NOT NULL,
  PRIMARY KEY (release_id, cve)
);
CREATE INDEX idx_bugs_type ON bugs(bug_type);
CREATE INDEX idx_bugs_family ON bugs(bug_family);
CREATE INDEX idx_bugs_finder ON bugs(finder);
CREATE INDEX idx_bugs_org ON bugs(finder_org);
CREATE INDEX idx_bugs_component ON bugs(component);
CREATE INDEX idx_bugs_severity ON bugs(severity);
CREATE INDEX idx_bugs_reward ON bugs(reward_usd);
CREATE INDEX idx_bugs_reported ON bugs(reported_date);
CREATE INDEX idx_bugs_first_release ON bugs(first_release_date);
CREATE INDEX idx_app_cve ON appearances(cve);
CREATE INDEX idx_app_release ON appearances(release_id);
CREATE INDEX idx_app_date ON appearances(date);
CREATE INDEX idx_app_scope ON appearances(scope);
CREATE INDEX idx_release_date ON releases(date);
CREATE INDEX idx_release_cves_cve ON release_cves(cve);
