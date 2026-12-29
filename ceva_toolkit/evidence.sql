-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Every bench run is bound to one immutable set of fixtures and expectations.
CREATE TABLE IF NOT EXISTS suites(
    suite TEXT PRIMARY KEY CHECK(length(suite)=64), abi TEXT NOT NULL, profile TEXT NOT NULL,
    manifest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cases(
    suite TEXT REFERENCES suites, id TEXT NOT NULL, instruction TEXT NOT NULL,
    kind TEXT NOT NULL, program_sha256 TEXT NOT NULL, expected TEXT NOT NULL,
    PRIMARY KEY(suite,id)
);
CREATE TABLE IF NOT EXISTS published_reports(
    id TEXT PRIMARY KEY, instruction TEXT NOT NULL, source TEXT NOT NULL,
    inputs TEXT NOT NULL, outputs TEXT NOT NULL, notes TEXT NOT NULL
);
-- A log by itself cannot authenticate the monitor or guarantee volatile operation.
CREATE TABLE IF NOT EXISTS isa1_batches(
    generation_digest TEXT PRIMARY KEY, suite TEXT NOT NULL REFERENCES suites,
    batch TEXT NOT NULL, measurements TEXT NOT NULL, record_digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts(
    id TEXT PRIMARY KEY, suite TEXT NOT NULL REFERENCES suites,
    started_utc TEXT NOT NULL, origin TEXT NOT NULL CHECK(origin IN ('simulator','mock','hardware')),
    provider_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('in_progress','uncertain','invalid','complete')),
    UNIQUE(id,suite)
);
CREATE UNIQUE INDEX IF NOT EXISTS hardware_lease ON attempts(origin)
    WHERE origin='hardware' AND state IN ('in_progress','uncertain');
CREATE TABLE IF NOT EXISTS sessions(
    id TEXT PRIMARY KEY, suite TEXT NOT NULL, ended_utc TEXT NOT NULL,
    receipts TEXT NOT NULL, record_digest TEXT NOT NULL,
    FOREIGN KEY(id,suite) REFERENCES attempts(id,suite), UNIQUE(id,suite)
);
CREATE TABLE IF NOT EXISTS observations(
    session TEXT NOT NULL, suite TEXT NOT NULL, case_id TEXT NOT NULL,
    actual TEXT NOT NULL, differing_words INTEGER NOT NULL CHECK(differing_words>=0),
    differences TEXT NOT NULL,
    PRIMARY KEY(session,case_id),
    FOREIGN KEY(session,suite) REFERENCES sessions(id,suite),
    FOREIGN KEY(suite,case_id) REFERENCES cases(suite,id)
);
CREATE VIEW IF NOT EXISTS coverage AS
SELECT o.suite, a.origin, c.instruction, c.kind, count(*) AS checked,
       count(DISTINCT o.case_id) AS distinct_cases, sum(o.differing_words>0) AS mismatches,
       sum(o.differing_words) AS differing_words
FROM observations AS o JOIN cases AS c ON c.suite=o.suite AND c.id=o.case_id
JOIN attempts AS a ON a.id=o.session AND a.state='complete'
GROUP BY o.suite, a.origin, c.instruction, c.kind;
CREATE VIEW IF NOT EXISTS hardware_results AS
SELECT o.* FROM observations AS o JOIN attempts AS a ON a.id=o.session
WHERE a.origin='hardware' AND a.state='complete';
