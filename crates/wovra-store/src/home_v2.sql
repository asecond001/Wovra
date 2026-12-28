CREATE TABLE workspace_policy (id INTEGER PRIMARY KEY CHECK (id = 1), policy_generation INTEGER NOT NULL,
  allow_single_host_self_verify INTEGER NOT NULL DEFAULT 0, allow_subscription_egress INTEGER NOT NULL DEFAULT 0,
  high_sensitivity INTEGER NOT NULL DEFAULT 1, body TEXT NOT NULL);
CREATE TABLE host (host_id TEXT PRIMARY KEY, label TEXT NOT NULL, os_family TEXT NOT NULL,
  confirmed_by TEXT NOT NULL, confirmed_at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE device_host (device_id TEXT PRIMARY KEY, host_id TEXT NOT NULL REFERENCES host(host_id),
  host_fingerprint TEXT NOT NULL, binding_gen INTEGER NOT NULL CHECK (binding_gen >= 1), bound_at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX device_host_fp ON device_host (host_fingerprint);
CREATE TABLE home_role (id INTEGER PRIMARY KEY CHECK (id = 1), role TEXT NOT NULL CHECK (role IN ('standalone_home_service', 'embedded_home')),
  binding_id TEXT NOT NULL, role_gen INTEGER NOT NULL);
CREATE TABLE feed_projection (device_id TEXT NOT NULL, feed TEXT NOT NULL, feature_digest BLOB NOT NULL,
  PRIMARY KEY (device_id, feed)) WITHOUT ROWID;
CREATE TABLE task_graph (graph_id TEXT PRIMARY KEY, session TEXT NOT NULL, graph_version INTEGER NOT NULL,
  buddy_id TEXT NOT NULL, project_id TEXT NOT NULL, rev INTEGER NOT NULL, state INTEGER NOT NULL, parent_budget_id TEXT NOT NULL, repo_id TEXT NOT NULL,
  publisher_device_id TEXT NOT NULL, target_branch TEXT NOT NULL, expected_target_sha TEXT NOT NULL,
  integration_gen INTEGER CHECK (integration_gen >= 1), trust INTEGER NOT NULL DEFAULT 0, body TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX task_graph_session ON task_graph (session, state);
CREATE TABLE graph_plan (graph_id TEXT NOT NULL REFERENCES task_graph(graph_id), graph_version INTEGER NOT NULL,
  plan_digest BLOB NOT NULL, plan_object TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (graph_id, graph_version)) WITHOUT ROWID;
CREATE TABLE graph_node (graph_id TEXT NOT NULL, graph_version INTEGER NOT NULL, node_id TEXT NOT NULL,
  execution_generation INTEGER NOT NULL CHECK (execution_generation >= 1), is_current INTEGER NOT NULL CHECK (is_current IN (0, 1)),
  task_id TEXT UNIQUE REFERENCES task(id), reused_from_task_id TEXT REFERENCES task(id), node_spec_digest BLOB NOT NULL,
  upstream_digest BLOB NOT NULL, effective_policy_digest BLOB NOT NULL, trust INTEGER NOT NULL DEFAULT 0, body TEXT NOT NULL,
  PRIMARY KEY (graph_id, graph_version, node_id, execution_generation),
  CHECK (task_id IS NULL OR reused_from_task_id IS NULL),
  FOREIGN KEY (graph_id, graph_version) REFERENCES graph_plan(graph_id, graph_version)) WITHOUT ROWID;
CREATE UNIQUE INDEX graph_node_current ON graph_node (graph_id, graph_version, node_id) WHERE is_current = 1;
CREATE INDEX graph_node_reuse ON graph_node (reused_from_task_id);
CREATE TABLE plan_approval (graph_id TEXT NOT NULL, graph_version INTEGER NOT NULL, plan_digest BLOB NOT NULL,
  policy_generation INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, state INTEGER NOT NULL, decided_by TEXT,
  PRIMARY KEY (graph_id, graph_version)) WITHOUT ROWID;
CREATE TABLE task_publish (task_publish_key TEXT PRIMARY KEY CHECK (task_publish_key <> ''), task_id TEXT NOT NULL UNIQUE REFERENCES task(id),
  repo_id TEXT NOT NULL, publisher_device_id TEXT NOT NULL, target_branch TEXT NOT NULL, expected_target_sha TEXT NOT NULL,
  integration_gen INTEGER CHECK (integration_gen >= 1)) WITHOUT ROWID;
CREATE TRIGGER task_publish_identity BEFORE UPDATE OF task_publish_key, task_id, repo_id, publisher_device_id, target_branch ON task_publish
  BEGIN SELECT RAISE(ABORT, 'task_publish identity cannot change'); END;
CREATE TRIGGER task_graph_identity BEFORE UPDATE OF graph_id ON task_graph
  BEGIN SELECT RAISE(ABORT, 'graph identity cannot change'); END;
CREATE TRIGGER task_graph_version_forward BEFORE UPDATE OF graph_version ON task_graph WHEN NEW.graph_version < OLD.graph_version
  BEGIN SELECT RAISE(ABORT, 'graph version cannot go back'); END;
CREATE TRIGGER graph_plan_identity BEFORE UPDATE ON graph_plan
  BEGIN SELECT RAISE(ABORT, 'graph plan cannot change'); END;
CREATE TRIGGER task_publish_not_graph BEFORE INSERT ON task_publish
  WHEN EXISTS (SELECT 1 FROM graph_node WHERE task_id = NEW.task_id OR reused_from_task_id = NEW.task_id)
  BEGIN SELECT RAISE(ABORT, 'graph task cannot publish alone'); END;
CREATE TRIGGER graph_node_not_standalone BEFORE INSERT ON graph_node
  WHEN EXISTS (SELECT 1 FROM task_publish WHERE task_id IN (NEW.task_id, NEW.reused_from_task_id))
  BEGIN SELECT RAISE(ABORT, 'standalone task cannot join a graph'); END;
CREATE TRIGGER graph_node_not_standalone_upd BEFORE UPDATE OF task_id, reused_from_task_id ON graph_node
  WHEN EXISTS (SELECT 1 FROM task_publish WHERE task_id IN (NEW.task_id, NEW.reused_from_task_id))
  BEGIN SELECT RAISE(ABORT, 'standalone task cannot join a graph'); END;
CREATE TABLE path_lock (holder_kind TEXT NOT NULL CHECK (holder_kind IN ('task', 'job')), holder_id TEXT NOT NULL,
  repo_id TEXT NOT NULL, path TEXT NOT NULL, PRIMARY KEY (holder_kind, holder_id, repo_id, path)) WITHOUT ROWID;
CREATE INDEX path_lock_path ON path_lock (repo_id, path);
CREATE TABLE runner_slot (instance_kind TEXT NOT NULL CHECK (instance_kind IN ('attempt', 'job')),
  instance_id TEXT NOT NULL, runner_device_id TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('active', 'stop_pending', 'quarantined')),
  since_ms INTEGER NOT NULL, PRIMARY KEY (instance_kind, instance_id)) WITHOUT ROWID;
CREATE INDEX runner_slot_runner ON runner_slot (runner_device_id);
CREATE TABLE verification_job (job_id TEXT PRIMARY KEY,
  job_kind TEXT NOT NULL CHECK (job_kind IN ('node_verify', 'compose_baseline', 'build_candidate', 'integrate_graph')),
  job_gen INTEGER NOT NULL CHECK (job_gen >= 1),
  state TEXT NOT NULL CHECK (state IN ('queued', 'assigned', 'claimed', 'reported', 'stop_pending', 'released', 'settled')),
  graph_id TEXT CHECK (graph_id <> ''), graph_version INTEGER, node_id TEXT CHECK (node_id <> ''),
  task_publish_key TEXT REFERENCES task_publish(task_publish_key), task_id TEXT REFERENCES task(id),
  attempt_id TEXT CHECK (attempt_id <> ''), task_rev INTEGER, manifest_digest TEXT, integration_gen INTEGER CHECK (integration_gen >= 1),
  input_digest BLOB NOT NULL, input_object TEXT NOT NULL, policy_generation INTEGER NOT NULL,
  assignment_id TEXT UNIQUE CHECK (assignment_id <> ''), verifier_device_id TEXT CHECK (verifier_device_id <> ''),
  home_epoch INTEGER, expires_at_mono INTEGER, workdir_nonce TEXT UNIQUE,
  CHECK ((graph_id IS NULL) = (graph_version IS NULL)),
  CHECK ((job_kind IN ('build_candidate', 'integrate_graph')) = (integration_gen IS NOT NULL)),
  CHECK (job_kind <> 'node_verify' OR (task_id IS NOT NULL AND attempt_id IS NOT NULL AND task_rev IS NOT NULL
    AND manifest_digest IS NOT NULL AND task_publish_key IS NULL)),
  CHECK (job_kind NOT IN ('compose_baseline', 'integrate_graph') OR (graph_id IS NOT NULL AND task_publish_key IS NULL)),
  CHECK (job_kind <> 'build_candidate' OR ((graph_id IS NULL) <> (task_publish_key IS NULL)
    AND (task_publish_key IS NULL OR task_id IS NOT NULL))),
  CHECK (state NOT IN ('assigned', 'claimed') OR (assignment_id IS NOT NULL AND verifier_device_id IS NOT NULL
    AND home_epoch IS NOT NULL AND expires_at_mono IS NOT NULL AND workdir_nonce IS NOT NULL)),
  CHECK (state <> 'queued' OR (assignment_id IS NULL AND verifier_device_id IS NULL))) WITHOUT ROWID;
CREATE INDEX verification_job_state ON verification_job (state, verifier_device_id);
CREATE TABLE verification_job_stop_pending (assignment_id TEXT PRIMARY KEY CHECK (assignment_id <> ''), job_id TEXT NOT NULL, job_gen INTEGER NOT NULL,
  verifier_device_id TEXT NOT NULL CHECK (verifier_device_id <> ''), home_epoch INTEGER, cause TEXT NOT NULL,
  evidence TEXT NOT NULL DEFAULT 'indeterminate' CHECK (evidence IN ('never_started', 'stopped', 'indeterminate', 'operator_isolated')),
  sealed_at_ms INTEGER NOT NULL, resolved_at_ms INTEGER, resolved_via TEXT CHECK (resolved_via IN ('release', 'operator')),
  CHECK ((evidence = 'indeterminate') = (resolved_at_ms IS NULL)), CHECK ((resolved_at_ms IS NULL) = (resolved_via IS NULL)),
  CHECK (resolved_via IS NULL OR (resolved_via = 'operator') = (evidence = 'operator_isolated'))) WITHOUT ROWID;
CREATE TRIGGER job_stop_final BEFORE UPDATE ON verification_job_stop_pending WHEN OLD.resolved_at_ms IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'resolved stop record cannot change'); END;
CREATE TRIGGER job_needs_stop BEFORE UPDATE OF state ON verification_job WHEN NEW.state IN ('settled', 'released', 'queued')
    AND EXISTS (SELECT 1 FROM verification_job_stop_pending s WHERE s.assignment_id = OLD.assignment_id AND s.resolved_at_ms IS NULL)
  BEGIN SELECT RAISE(ABORT, 'job cannot settle: stop unproven'); END;
CREATE TRIGGER slot_needs_stop BEFORE DELETE ON runner_slot WHEN OLD.instance_kind = 'job'
    AND EXISTS (SELECT 1 FROM verification_job_stop_pending s WHERE s.assignment_id = OLD.instance_id AND s.resolved_at_ms IS NULL)
  BEGIN SELECT RAISE(ABORT, 'slot cannot be freed: stop unproven'); END;
CREATE TRIGGER lock_needs_stop BEFORE DELETE ON path_lock
  WHEN EXISTS (SELECT 1 FROM verification_job_stop_pending s LEFT JOIN verification_job j ON j.job_id = s.job_id WHERE s.resolved_at_ms IS NULL
    AND ((OLD.holder_kind = 'job' AND s.job_id = OLD.holder_id) OR (OLD.holder_kind = 'task' AND j.task_id = OLD.holder_id)))
  BEGIN SELECT RAISE(ABORT, 'path lock cannot be freed: stop unproven'); END;
CREATE TABLE verification_job_receipt (assignment_id TEXT PRIMARY KEY CHECK (assignment_id <> ''), job_id TEXT NOT NULL REFERENCES verification_job(job_id),
  job_gen INTEGER NOT NULL, job_kind TEXT NOT NULL CHECK (job_kind IN ('node_verify', 'compose_baseline', 'build_candidate', 'integrate_graph')),
  outcome TEXT NOT NULL, exit_evidence TEXT NOT NULL CHECK (exit_evidence IN ('stopped', 'indeterminate')),
  graph_id TEXT, graph_version INTEGER, task_publish_key TEXT, task_id TEXT, attempt_id TEXT, manifest_digest TEXT, integration_gen INTEGER, candidate_sha TEXT,
  verifier_device_id TEXT NOT NULL, home_epoch INTEGER NOT NULL, verifier_host_id TEXT NOT NULL, upstream_hosts_json TEXT NOT NULL,
  result_digest BLOB NOT NULL, result_object TEXT NOT NULL, trust INTEGER NOT NULL CHECK (trust IN (1, 2)), committed_at_ms INTEGER NOT NULL,
  CHECK ((job_kind = 'compose_baseline' AND outcome IN ('composed', 'merge_conflict', 'failed'))
    OR (job_kind <> 'compose_baseline' AND outcome IN ('passed', 'failed'))),
  CHECK (outcome = 'failed' OR exit_evidence = 'stopped'),
  CHECK (outcome <> 'passed' OR job_kind = 'node_verify' OR (integration_gen IS NOT NULL AND candidate_sha IS NOT NULL))) WITHOUT ROWID;
CREATE INDEX job_receipt_job ON verification_job_receipt (job_id);
CREATE TRIGGER job_receipt_final BEFORE UPDATE ON verification_job_receipt
  BEGIN SELECT RAISE(ABORT, 'receipt cannot change'); END;
CREATE TABLE verification_receipt_trust (assignment_id TEXT PRIMARY KEY REFERENCES verification_job_receipt(assignment_id),
  effective_trust INTEGER NOT NULL CHECK (effective_trust IN (1, 2)), downgraded_at_ms INTEGER,
  downgrade_reason TEXT NOT NULL DEFAULT '') WITHOUT ROWID;
CREATE TRIGGER verification_receipt_trust_monotonic BEFORE UPDATE OF effective_trust ON verification_receipt_trust
  WHEN NEW.effective_trust > OLD.effective_trust
  BEGIN SELECT RAISE(ABORT, 'effective_trust cannot increase'); END;
CREATE VIEW passed_receipt AS SELECT r.assignment_id, r.job_id, r.job_gen, r.job_kind, r.outcome, r.exit_evidence,
    r.graph_id, r.graph_version, r.task_publish_key, r.task_id, r.attempt_id, r.manifest_digest, r.integration_gen,
    r.candidate_sha, r.verifier_device_id, r.home_epoch, r.verifier_host_id, r.upstream_hosts_json, r.result_digest,
    r.result_object, min(r.trust, coalesce(t.effective_trust, r.trust)) AS trust, r.committed_at_ms
  FROM verification_job_receipt r
  JOIN verification_job j ON j.job_id = r.job_id AND j.job_gen = r.job_gen AND j.assignment_id = r.assignment_id
  LEFT JOIN verification_receipt_trust t ON t.assignment_id = r.assignment_id
  WHERE j.state = 'settled' AND r.outcome = 'passed';
CREATE TABLE workdir_nonce (nonce TEXT PRIMARY KEY, holder_kind TEXT NOT NULL CHECK (holder_kind IN ('attempt', 'job')),
  holder_id TEXT NOT NULL, echoed_at_ms INTEGER, UNIQUE (holder_kind, holder_id)) WITHOUT ROWID;
CREATE TABLE self_verify_grant (grant_id TEXT PRIMARY KEY, assignment_id TEXT NOT NULL UNIQUE, job_kind TEXT NOT NULL,
  toolchain_digest BLOB NOT NULL, verifier_device_id TEXT NOT NULL, host_id TEXT NOT NULL REFERENCES host(host_id),
  host_binding_gen INTEGER NOT NULL, upstream_hosts_json TEXT NOT NULL, execution_nonces_json TEXT NOT NULL,
  verification_nonce TEXT NOT NULL REFERENCES workdir_nonce(nonce), policy_generation INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('issued', 'claimed', 'consumed', 'revoked')), issued_at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE object_upload_slot (slot_id TEXT PRIMARY KEY, holder_kind TEXT NOT NULL CHECK (holder_kind IN ('attempt', 'job')),
  holder_id TEXT NOT NULL CHECK (holder_id <> ''), slot_kind TEXT NOT NULL, ordinal INTEGER NOT NULL DEFAULT 0,
  max_bytes INTEGER NOT NULL CHECK (max_bytes > 0), received_bytes INTEGER NOT NULL DEFAULT 0, home_epoch INTEGER NOT NULL,
  expires_at_mono INTEGER NOT NULL, state TEXT NOT NULL CHECK (state IN ('open', 'committed', 'bound', 'revoked')), sha256 TEXT,
  UNIQUE (holder_kind, holder_id, slot_kind, ordinal), CHECK (received_bytes BETWEEN 0 AND max_bytes),
  CHECK (state NOT IN ('committed', 'bound') OR length(sha256) = 64)) WITHOUT ROWID;
CREATE TABLE budget_account (parent_budget_id TEXT PRIMARY KEY, device TEXT NOT NULL, command_id TEXT NOT NULL,
  pricing_version TEXT NOT NULL, limit_units INTEGER NOT NULL, reserved_units INTEGER NOT NULL DEFAULT 0,
  used_units INTEGER NOT NULL DEFAULT 0, UNIQUE (device, command_id),
  CHECK (limit_units >= 0 AND reserved_units >= 0 AND used_units >= 0 AND reserved_units + used_units <= limit_units)) WITHOUT ROWID;
CREATE TABLE budget_allowance (sub_allowance_id TEXT PRIMARY KEY, parent_budget_id TEXT NOT NULL REFERENCES budget_account(parent_budget_id),
  attempt_id TEXT NOT NULL CHECK (attempt_id <> ''), allowance_gen INTEGER NOT NULL CHECK (allowance_gen >= 1),
  granted_units INTEGER NOT NULL, used_units INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL CHECK (state IN ('open', 'settled', 'cost_unknown')), UNIQUE (attempt_id, allowance_gen),
  CHECK (used_units BETWEEN 0 AND granted_units)) WITHOUT ROWID;
CREATE TABLE budget_request (sub_allowance_id TEXT NOT NULL REFERENCES budget_allowance(sub_allowance_id), request_id TEXT NOT NULL,
  held_units INTEGER NOT NULL, final_units INTEGER, state TEXT NOT NULL CHECK (state IN ('held', 'settled', 'unknown')),
  CHECK ((state = 'settled') = (final_units IS NOT NULL)),
  PRIMARY KEY (sub_allowance_id, request_id)) WITHOUT ROWID;
CREATE VIEW budget_remainder AS SELECT a.sub_allowance_id, a.attempt_id, a.allowance_gen, a.state,
    a.granted_units - max(a.used_units, coalesce(sum(CASE WHEN r.state = 'settled' THEN r.final_units END), 0))
      - coalesce(sum(CASE WHEN r.state <> 'settled' THEN r.held_units END), 0) AS remainder,
    count(CASE WHEN r.state <> 'settled' THEN 1 END) AS open_requests
  FROM budget_allowance a LEFT JOIN budget_request r USING (sub_allowance_id) GROUP BY a.sub_allowance_id;
CREATE TABLE usage_event (attempt_id TEXT NOT NULL, usage_seq INTEGER NOT NULL, usage_scope_id TEXT NOT NULL,
  is_cumulative INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (attempt_id, usage_seq)) WITHOUT ROWID;
CREATE TABLE lead_turn (turn_id TEXT PRIMARY KEY, buddy_id TEXT NOT NULL, command_id TEXT NOT NULL, task_id TEXT NOT NULL,
  state TEXT NOT NULL, tries INTEGER NOT NULL CHECK (tries BETWEEN 0 AND 2), derived_from_private_memory INTEGER NOT NULL DEFAULT 0,
  body TEXT NOT NULL) WITHOUT ROWID;
CREATE UNIQUE INDEX lead_turn_serial ON lead_turn (buddy_id) WHERE state IN ('queued', 'running');
CREATE TABLE lead_outcome (turn_id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL, epoch INTEGER NOT NULL, fence INTEGER NOT NULL,
  task_rev INTEGER NOT NULL, outcome_digest BLOB NOT NULL, kind INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE logical_input (task_id TEXT NOT NULL REFERENCES task(id), input_no INTEGER NOT NULL CHECK (input_no >= 1),
  logical_input_id TEXT NOT NULL CHECK (logical_input_id <> ''), command_id TEXT NOT NULL, state INTEGER NOT NULL CHECK (state BETWEEN 1 AND 9),
  carried_to_task TEXT, updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (task_id, input_no), UNIQUE (task_id, logical_input_id)) WITHOUT ROWID;
CREATE TABLE input_delivery_attempt (task_id TEXT NOT NULL, logical_input_id TEXT NOT NULL, delivery_no INTEGER NOT NULL CHECK (delivery_no >= 1),
  attempt_id TEXT, turn_id TEXT, steer_id TEXT, state INTEGER NOT NULL CHECK (state BETWEEN 1 AND 9), upstream_code INTEGER,
  updated_at_ms INTEGER NOT NULL, PRIMARY KEY (task_id, logical_input_id, delivery_no),
  FOREIGN KEY (task_id, logical_input_id) REFERENCES logical_input(task_id, logical_input_id),
  CHECK (state NOT IN (2, 3, 4, 5) OR attempt_id IS NOT NULL), CHECK (state NOT IN (3, 4, 5) OR steer_id IS NOT NULL)) WITHOUT ROWID;
CREATE UNIQUE INDEX input_delivery_active ON input_delivery_attempt (logical_input_id) WHERE state IN (1, 2, 3, 5, 6);
CREATE UNIQUE INDEX input_delivery_steer ON input_delivery_attempt (attempt_id, steer_id) WHERE steer_id IS NOT NULL;
CREATE TABLE input_resolution (task_id TEXT NOT NULL, logical_input_id TEXT NOT NULL, delivery_no INTEGER CHECK (delivery_no >= 1),
  device_id TEXT NOT NULL, command_id TEXT NOT NULL, choice INTEGER NOT NULL CHECK (choice BETWEEN 1 AND 3), replacement_logical_input_id TEXT,
  evidence TEXT NOT NULL CHECK (evidence <> ''), at_ms INTEGER NOT NULL,
  PRIMARY KEY (task_id, logical_input_id), UNIQUE (device_id, command_id), CHECK ((choice = 3) = (replacement_logical_input_id IS NOT NULL)),
  CHECK (replacement_logical_input_id <> logical_input_id),
  FOREIGN KEY (task_id, logical_input_id) REFERENCES logical_input(task_id, logical_input_id),
  FOREIGN KEY (task_id, replacement_logical_input_id) REFERENCES logical_input(task_id, logical_input_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (task_id, logical_input_id, delivery_no) REFERENCES input_delivery_attempt(task_id, logical_input_id, delivery_no)) WITHOUT ROWID;
CREATE TRIGGER input_resolution_current BEFORE INSERT ON input_resolution
  WHEN NOT EXISTS (SELECT 1 FROM logical_input l WHERE l.task_id = NEW.task_id AND l.logical_input_id = NEW.logical_input_id AND l.state = 6)
    OR NEW.delivery_no IS NOT (SELECT max(d.delivery_no) FROM input_delivery_attempt d
      WHERE d.task_id = NEW.task_id AND d.logical_input_id = NEW.logical_input_id)
  BEGIN SELECT RAISE(ABORT, 'input cannot be resolved: not current'); END;
CREATE TABLE effect_v2 (effect_id TEXT PRIMARY KEY, intent_key TEXT NOT NULL UNIQUE, session TEXT NOT NULL, task_id TEXT,
  kind INTEGER NOT NULL, state INTEGER NOT NULL, send_gen INTEGER, last_send_gen INTEGER NOT NULL DEFAULT 0, params_digest BLOB NOT NULL,
  request_object TEXT NOT NULL, diff_object_sha256 TEXT, test_log_object TEXT, receipt TEXT, rev INTEGER NOT NULL,
  CHECK (state BETWEEN 1 AND 7), CHECK ((state IN (1, 2, 6)) = (send_gen IS NULL)),
  CHECK (send_gen IS NULL OR (send_gen >= 1 AND send_gen = last_send_gen))) WITHOUT ROWID;
CREATE TABLE approval_v2 (approval_id TEXT PRIMARY KEY, effect_id TEXT NOT NULL REFERENCES effect_v2(effect_id),
  binding_digest BLOB NOT NULL, policy_generation INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, state INTEGER NOT NULL,
  decided_by TEXT, consumed_send_gen INTEGER, body TEXT NOT NULL,
  CHECK ((state = 4) = (consumed_send_gen IS NOT NULL)), CHECK (consumed_send_gen >= 1)) WITHOUT ROWID;
CREATE UNIQUE INDEX approval_v2_open ON approval_v2 (effect_id) WHERE state IN (1, 2);
CREATE TABLE publish_authorization (effect_id TEXT NOT NULL REFERENCES effect_v2(effect_id), send_gen INTEGER NOT NULL CHECK (send_gen >= 1),
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('graph', 'task')), subject_id TEXT NOT NULL CHECK (subject_id <> ''),
  subject_version INTEGER NOT NULL CHECK (subject_version >= 1), integration_gen INTEGER NOT NULL, repo_id TEXT NOT NULL, publisher_device_id TEXT NOT NULL,
  target_branch TEXT NOT NULL, expected_target_sha TEXT NOT NULL, new_ref TEXT NOT NULL, candidate_sha TEXT NOT NULL,
  candidate_bundle_sha256 TEXT NOT NULL, diff_object_sha256 TEXT NOT NULL, diff_complete INTEGER NOT NULL CHECK (diff_complete = 1),
  test_digest BLOB NOT NULL, test_log_object TEXT NOT NULL, verification_trust INTEGER NOT NULL CHECK (verification_trust IN (1, 2)),
  policy_generation INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, binding_digest BLOB NOT NULL, outcome INTEGER, receipt_json TEXT, PRIMARY KEY (effect_id, send_gen),
  CHECK (subject_kind <> 'task' OR subject_version = 1),
  CHECK (new_ref LIKE 'refs/heads/wovra/%' AND new_ref <> 'refs/heads/' || target_branch)) WITHOUT ROWID;
CREATE UNIQUE INDEX publish_once ON publish_authorization (subject_kind, subject_id, subject_version, integration_gen)
  WHERE outcome IS NULL OR outcome IN (1, 4);
CREATE TRIGGER publish_authorization_ready BEFORE INSERT ON publish_authorization WHEN NOT CASE NEW.subject_kind
  WHEN 'task' THEN EXISTS (SELECT 1 FROM task_publish p JOIN task t ON t.id = p.task_id
      JOIN passed_receipt v ON v.job_kind = 'node_verify' AND v.task_id = p.task_id AND v.trust >= NEW.verification_trust
      JOIN passed_receipt b ON b.job_kind = 'build_candidate' AND b.task_publish_key = p.task_publish_key
        AND b.integration_gen = NEW.integration_gen AND b.candidate_sha = NEW.candidate_sha AND b.trust >= NEW.verification_trust
    WHERE p.task_publish_key = NEW.subject_id AND t.state = 8 AND p.integration_gen = NEW.integration_gen AND p.repo_id = NEW.repo_id
      AND p.publisher_device_id = NEW.publisher_device_id AND p.target_branch = NEW.target_branch AND p.expected_target_sha = NEW.expected_target_sha
      AND NOT EXISTS (SELECT 1 FROM graph_node n WHERE n.task_id = p.task_id OR n.reused_from_task_id = p.task_id))
  ELSE EXISTS (SELECT 1 FROM task_graph g
      JOIN passed_receipt b ON b.job_kind = 'build_candidate' AND b.graph_id = g.graph_id AND b.graph_version = g.graph_version
        AND b.integration_gen = NEW.integration_gen AND b.candidate_sha = NEW.candidate_sha AND b.trust >= NEW.verification_trust
      JOIN passed_receipt i ON i.job_kind = 'integrate_graph' AND i.graph_id = g.graph_id AND i.graph_version = g.graph_version
        AND i.integration_gen = NEW.integration_gen AND i.candidate_sha = NEW.candidate_sha AND i.trust >= NEW.verification_trust
    WHERE g.graph_id = NEW.subject_id AND g.graph_version = NEW.subject_version AND g.state = 5 AND g.integration_gen = NEW.integration_gen
      AND g.trust >= NEW.verification_trust AND g.repo_id = NEW.repo_id AND g.publisher_device_id = NEW.publisher_device_id
      AND g.target_branch = NEW.target_branch AND g.expected_target_sha = NEW.expected_target_sha) END
  BEGIN SELECT RAISE(ABORT, 'subject cannot publish: not verified'); END;
CREATE TRIGGER publish_authorization_identity BEFORE UPDATE OF effect_id, send_gen, subject_kind, subject_id, subject_version, integration_gen, repo_id,
    publisher_device_id, target_branch, expected_target_sha, new_ref, candidate_sha, candidate_bundle_sha256, diff_object_sha256, diff_complete,
    test_digest, test_log_object, verification_trust, policy_generation, expires_at_ms, binding_digest ON publish_authorization
  BEGIN SELECT RAISE(ABORT, 'publish authorization cannot change'); END;
CREATE TABLE memory (memory_id TEXT PRIMARY KEY, scope_kind TEXT NOT NULL CHECK (scope_kind IN ('user', 'project', 'task')),
  scope_id TEXT NOT NULL, dedup_key TEXT NOT NULL, version INTEGER NOT NULL, tombstoned INTEGER NOT NULL DEFAULT 0,
  isolated INTEGER NOT NULL DEFAULT 0 CHECK (isolated IN (0, 1)),
  expires_at_ms INTEGER, scrub_gen INTEGER, body TEXT NOT NULL) WITHOUT ROWID;
CREATE UNIQUE INDEX memory_live ON memory (scope_kind, scope_id, dedup_key) WHERE tombstoned = 0;
CREATE TABLE isolated_memory_scope (scope_kind TEXT NOT NULL CHECK (scope_kind IN ('user', 'project', 'task')),
  scope_id TEXT NOT NULL, restore_instance_id TEXT NOT NULL, reason TEXT NOT NULL, isolated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (scope_kind, scope_id), CHECK ((scope_kind = 'user') = (scope_id = ''))) WITHOUT ROWID;
CREATE TABLE memory_proposal (proposal_id TEXT PRIMARY KEY, scope_kind TEXT NOT NULL CHECK (scope_kind IN ('user', 'project', 'task')),
  scope_id TEXT NOT NULL, state INTEGER NOT NULL, version INTEGER NOT NULL, content_digest BLOB NOT NULL, memory_id TEXT, body TEXT NOT NULL) WITHOUT ROWID;
CREATE VIRTUAL TABLE memory_fts USING fts5(memory_id UNINDEXED, title, content);
INSERT INTO memory_fts (memory_fts, rank) VALUES ('secure-delete', 1);
CREATE TABLE memory_grant (grant_kind TEXT NOT NULL, subject TEXT NOT NULL, object TEXT NOT NULL, granted_by TEXT NOT NULL,
  granted_at_ms INTEGER NOT NULL, PRIMARY KEY (grant_kind, subject, object)) WITHOUT ROWID;
CREATE TABLE memory_scope_state (scope_kind TEXT NOT NULL CHECK (scope_kind IN ('user', 'project', 'task')), scope_id TEXT NOT NULL,
  deletion_watermark INTEGER NOT NULL CHECK (deletion_watermark >= 0), revision INTEGER NOT NULL CHECK (revision >= 1),
  PRIMARY KEY (scope_kind, scope_id), CHECK ((scope_kind = 'user') = (scope_id = ''))) WITHOUT ROWID;
CREATE TRIGGER memory_scope_forward BEFORE UPDATE ON memory_scope_state
  WHEN NEW.deletion_watermark < OLD.deletion_watermark OR NEW.revision < OLD.revision
  BEGIN SELECT RAISE(ABORT, 'scope watermark cannot go back'); END;
CREATE TABLE memory_grant_revocation (grant_kind TEXT NOT NULL, subject TEXT NOT NULL, object TEXT NOT NULL, revoked_by TEXT NOT NULL,
  revoked_at_ms INTEGER NOT NULL, origin TEXT NOT NULL CHECK (origin IN ('home', 'm1')), PRIMARY KEY (grant_kind, subject, object)) WITHOUT ROWID;
CREATE TRIGGER memory_grant_not_revoked BEFORE INSERT ON memory_grant
  WHEN EXISTS (SELECT 1 FROM memory_grant_revocation r WHERE r.grant_kind = NEW.grant_kind AND r.subject = NEW.subject AND r.object = NEW.object)
  BEGIN SELECT RAISE(ABORT, 'grant cannot be restored: revoked'); END;
CREATE TRIGGER memory_no_revive BEFORE UPDATE ON memory WHEN NEW.version < OLD.version OR (OLD.tombstoned = 1 AND NEW.tombstoned = 0)
  BEGIN SELECT RAISE(ABORT, 'memory cannot go back'); END;
CREATE TABLE private_holder (buddy_id TEXT NOT NULL, device_id TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('authorized', 'revoked')),
  policy_generation INTEGER NOT NULL, erase_confirmed_at_ms INTEGER, PRIMARY KEY (buddy_id, device_id)) WITHOUT ROWID;
CREATE TABLE private_derived_mark (mark_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, session TEXT NOT NULL, task_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL, turn_id TEXT NOT NULL, policy_generation INTEGER NOT NULL, marked_at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE buddy (buddy_id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE persona (persona_id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE repo_binding (repo_id TEXT NOT NULL, device_id TEXT NOT NULL, trusted_root_oid TEXT NOT NULL, object_format TEXT NOT NULL,
  canonical_root TEXT NOT NULL CHECK (canonical_root <> ''), baseline_commit TEXT NOT NULL CHECK (length(baseline_commit) IN (40, 64)),
  verified_at_ms INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (repo_id, device_id)) WITHOUT ROWID;
CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, allowed INTEGER NOT NULL, reason TEXT NOT NULL, origin TEXT NOT NULL DEFAULT 'home');
CREATE TABLE feed_snapshot (snapshot_id TEXT PRIMARY KEY, home_id TEXT NOT NULL, home_epoch INTEGER NOT NULL, device_id TEXT NOT NULL,
  feed TEXT NOT NULL, generation INTEGER NOT NULL, subscription INTEGER NOT NULL, watermark_h INTEGER NOT NULL,
  policy_generation INTEGER NOT NULL, expires_at_mono INTEGER NOT NULL, page_count INTEGER NOT NULL CHECK (page_count >= 1),
  total_items INTEGER NOT NULL, snapshot_sha256 BLOB NOT NULL CHECK (length(snapshot_sha256) = 32),
  retained_bytes INTEGER NOT NULL, max_frame_bytes INTEGER NOT NULL DEFAULT 524288 CHECK (max_frame_bytes >= 1024),
  UNIQUE (device_id, feed, max_frame_bytes)) WITHOUT ROWID;
CREATE TRIGGER feed_snapshot_immutable BEFORE UPDATE ON feed_snapshot
  BEGIN SELECT RAISE(ABORT, 'snapshot cannot change'); END;
CREATE TABLE feed_snapshot_page (snapshot_id TEXT NOT NULL REFERENCES feed_snapshot(snapshot_id) ON DELETE CASCADE,
  page_no INTEGER NOT NULL CHECK (page_no >= 1), after_key TEXT NOT NULL, last_key TEXT NOT NULL, page_sha256 BLOB NOT NULL CHECK (length(page_sha256) = 32),
  body BLOB NOT NULL, PRIMARY KEY (snapshot_id, page_no), UNIQUE (snapshot_id, after_key)) WITHOUT ROWID;
CREATE TRIGGER feed_snapshot_page_immutable BEFORE UPDATE ON feed_snapshot_page
  BEGIN SELECT RAISE(ABORT, 'snapshot page cannot change'); END;
CREATE TABLE feed_object_grant (grant_id TEXT PRIMARY KEY, source_kind TEXT NOT NULL CHECK (source_kind IN ('snapshot', 'batch')),
  snapshot_id TEXT REFERENCES feed_snapshot(snapshot_id) ON DELETE CASCADE, device_id TEXT NOT NULL, feed TEXT NOT NULL, generation INTEGER NOT NULL,
  from_seq INTEGER, to_seq INTEGER, projection_digest BLOB NOT NULL CHECK (length(projection_digest) = 32), policy_generation INTEGER NOT NULL,
  home_epoch INTEGER NOT NULL, expires_at_mono INTEGER NOT NULL,
  CHECK ((source_kind = 'snapshot' AND snapshot_id IS NOT NULL AND snapshot_id = grant_id AND from_seq IS NULL AND to_seq IS NULL)
    OR (source_kind = 'batch' AND snapshot_id IS NULL AND from_seq IS NOT NULL AND to_seq IS NOT NULL AND from_seq <= to_seq))) WITHOUT ROWID;
CREATE TABLE feed_object_ref (grant_id TEXT NOT NULL REFERENCES feed_object_grant(grant_id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL CHECK (length(sha256) = 64), kind TEXT NOT NULL CHECK (kind IN ('snapshot_event', 'snapshot_block')),
  item_key TEXT NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY (grant_id, kind, item_key, seq)) WITHOUT ROWID;
CREATE INDEX feed_object_ref_sha ON feed_object_ref (sha256);
CREATE TABLE restore_reconcile_stage (id INTEGER PRIMARY KEY CHECK (id = 1), restore_instance_id TEXT NOT NULL CHECK (restore_instance_id <> ''),
  stage TEXT NOT NULL CHECK (stage IN ('restored_read_only', 'restored_isolated', 'reconciled', 'active')),
  revocations_applied INTEGER NOT NULL DEFAULT 0, invites_cleared INTEGER NOT NULL DEFAULT 0,
  erasure_checked INTEGER NOT NULL DEFAULT 0, closure_checked INTEGER NOT NULL DEFAULT 0,
  stops_rebuilt INTEGER NOT NULL DEFAULT 0, items_scanned INTEGER NOT NULL DEFAULT 0, revocation_watermark INTEGER, erasure_watermark INTEGER,
  committed INTEGER NOT NULL DEFAULT 0 CHECK (committed IN (0, 1)),
  reconciled_instance_id TEXT, reconciled_by TEXT, reconciled_at_ms INTEGER,
  CHECK (committed = 0 OR (reconciled_instance_id IS restore_instance_id AND reconciled_by IS NOT NULL AND reconciled_at_ms IS NOT NULL
    AND revocations_applied = 1 AND invites_cleared = 1 AND erasure_checked = 1 AND closure_checked = 1 AND stops_rebuilt = 1 AND items_scanned = 1
    AND revocation_watermark IS NOT NULL AND erasure_watermark IS NOT NULL)),
  CHECK (stage NOT IN ('reconciled', 'active') OR committed = 1));
CREATE TABLE restore_isolation_proof (restore_instance_id TEXT PRIMARY KEY, old_home_id TEXT NOT NULL, old_home_epoch INTEGER NOT NULL,
  proof_kind TEXT NOT NULL, proof_json TEXT NOT NULL, recorded_at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE restore_item (restore_instance_id TEXT NOT NULL CHECK (restore_instance_id <> ''), item_kind TEXT NOT NULL, item_id TEXT NOT NULL,
  generation_key TEXT NOT NULL CHECK (generation_key <> ''), blocking INTEGER NOT NULL DEFAULT 1 CHECK (blocking IN (0, 1)),
  max_units INTEGER CHECK (max_units >= 0), detail_json TEXT NOT NULL, PRIMARY KEY (restore_instance_id, item_kind, item_id, generation_key),
  CHECK ((item_kind IN ('billing', 'billing_allowance')) = (max_units IS NOT NULL)),
  CHECK (blocking = 1 OR item_kind IN ('draft_command', 'expired_approval', 'feed_snapshot', 'isolated_memory'))) WITHOUT ROWID;
CREATE TABLE restore_resolution (restore_instance_id TEXT NOT NULL, item_kind TEXT NOT NULL, item_id TEXT NOT NULL, generation_key TEXT NOT NULL,
  resolution TEXT NOT NULL CHECK (resolution IN ('happened', 'absent', 'charged_max')), evidence TEXT NOT NULL CHECK (evidence <> ''),
  charged_units INTEGER CHECK (charged_units >= 0), operator_uid TEXT NOT NULL, at_ms INTEGER NOT NULL,
  PRIMARY KEY (restore_instance_id, item_kind, item_id, generation_key),
  CHECK (resolution <> 'charged_max' OR item_kind IN ('billing', 'billing_allowance')),
  CHECK ((item_kind IN ('billing', 'billing_allowance')) = (charged_units IS NOT NULL)), CHECK (resolution <> 'absent' OR coalesce(charged_units, 0) = 0),
  FOREIGN KEY (restore_instance_id, item_kind, item_id, generation_key)
    REFERENCES restore_item(restore_instance_id, item_kind, item_id, generation_key)) WITHOUT ROWID;
CREATE TRIGGER restore_charge_bound BEFORE INSERT ON restore_resolution WHEN NEW.charged_units IS NOT NULL
    AND EXISTS (SELECT 1 FROM restore_item i WHERE i.restore_instance_id = NEW.restore_instance_id AND i.item_kind = NEW.item_kind
      AND i.item_id = NEW.item_id AND i.generation_key = NEW.generation_key
      AND (NEW.charged_units > i.max_units OR (NEW.resolution = 'charged_max' AND NEW.charged_units <> i.max_units)))
  BEGIN SELECT RAISE(ABORT, 'charge cannot exceed the unaccounted units'); END;
CREATE TRIGGER restore_reconcile_ready BEFORE UPDATE ON restore_reconcile_stage WHEN NEW.committed = 1 AND OLD.committed = 0
    AND EXISTS (SELECT 1 FROM restore_item i LEFT JOIN restore_resolution r USING (restore_instance_id, item_kind, item_id, generation_key)
      WHERE i.restore_instance_id = NEW.restore_instance_id AND i.blocking = 1 AND r.resolution IS NULL
      UNION ALL SELECT 1 FROM budget_allowance WHERE state <> 'settled' UNION ALL SELECT 1 FROM budget_request WHERE state <> 'settled')
  BEGIN SELECT RAISE(ABORT, 'reconcile cannot commit: unresolved items'); END;
CREATE TRIGGER restore_scan_ready BEFORE UPDATE ON restore_reconcile_stage WHEN NEW.items_scanned = 1 AND OLD.items_scanned = 0
    AND (EXISTS (SELECT 1 FROM budget_allowance WHERE state = 'open') OR EXISTS (SELECT 1 FROM budget_request WHERE state = 'held')
      OR EXISTS (SELECT 1 FROM budget_remainder b WHERE b.state = 'cost_unknown' AND b.remainder <> 0 AND NOT EXISTS (SELECT 1 FROM restore_item i
        WHERE i.restore_instance_id = NEW.restore_instance_id AND i.item_kind = 'billing_allowance' AND i.item_id = b.sub_allowance_id))
      OR EXISTS (SELECT 1 FROM budget_request r WHERE r.state = 'unknown' AND NOT EXISTS (SELECT 1 FROM restore_item i
        WHERE i.restore_instance_id = NEW.restore_instance_id AND i.item_kind = 'billing' AND i.generation_key = r.sub_allowance_id || ':' || r.request_id)))
  BEGIN SELECT RAISE(ABORT, 'scan cannot commit: allowance not frozen'); END;
CREATE TRIGGER restore_scan_once BEFORE UPDATE ON restore_reconcile_stage
  WHEN OLD.items_scanned = 1 AND NEW.items_scanned = 0 AND NEW.restore_instance_id = OLD.restore_instance_id
  BEGIN SELECT RAISE(ABORT, 'scan cannot be repeated'); END;
CREATE TRIGGER restored_allowance_needs_proof BEFORE UPDATE OF state ON budget_allowance WHEN NEW.state = 'settled' AND OLD.state <> 'settled'
    AND EXISTS (SELECT 1 FROM restore_reconcile_stage s JOIN restore_item i USING (restore_instance_id)
      LEFT JOIN restore_resolution r USING (restore_instance_id, item_kind, item_id, generation_key)
      WHERE s.id = 1 AND i.item_kind IN ('billing', 'billing_allowance') AND i.item_id = NEW.sub_allowance_id AND r.resolution IS NULL)
  BEGIN SELECT RAISE(ABORT, 'allowance cannot settle: unresolved items'); END;
CREATE TABLE import_run (source_binding_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, shared_export_digest BLOB NOT NULL CHECK (length(shared_export_digest) = 32), last_batch_no INTEGER NOT NULL DEFAULT 0,
  stage TEXT NOT NULL CHECK (stage IN ('frozen', 'private_done', 'home_copied', 'verified', 'switched', 'erased')), shared_counts_json TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE import_row (source_binding_id TEXT NOT NULL REFERENCES import_run(source_binding_id),
  source_table TEXT NOT NULL CHECK (source_table IN ('m1_memory', 'm1_memory_proposal', 'm1_policy', 'm1_audit', 'm1_buddy', 'm1_persona', 'm1_binding', 'm1_graph', 'm1_merge_ledger', 'm1_budget_ledger',
    'm1_scrub', 'm1_memory_revision')),
  source_row_id TEXT NOT NULL, source_version INTEGER NOT NULL, entry_digest BLOB NOT NULL, disposition TEXT NOT NULL, target_id TEXT,
  PRIMARY KEY (source_binding_id, source_table, source_row_id, source_version)) WITHOUT ROWID;
CREATE TABLE import_batch (source_binding_id TEXT NOT NULL REFERENCES import_run(source_binding_id), batch_no INTEGER NOT NULL CHECK (batch_no >= 1),
  batch_digest BLOB NOT NULL CHECK (length(batch_digest) = 32), entry_count INTEGER NOT NULL CHECK (entry_count BETWEEN 0 AND 256),
  is_last INTEGER NOT NULL CHECK (is_last IN (0, 1)), receipt_json TEXT NOT NULL, PRIMARY KEY (source_binding_id, batch_no),
  CHECK (entry_count > 0 OR is_last = 1)) WITHOUT ROWID;
CREATE UNIQUE INDEX import_batch_last ON import_batch (source_binding_id) WHERE is_last = 1;
CREATE TABLE import_checkpoint (source_binding_id TEXT PRIMARY KEY REFERENCES import_run(source_binding_id),
  checkpoint_digest BLOB NOT NULL CHECK (length(checkpoint_digest) = 32), entry_count INTEGER NOT NULL CHECK (entry_count >= 0),
  batch_count INTEGER NOT NULL CHECK (batch_count >= 1), policy_snapshot_complete INTEGER NOT NULL CHECK (policy_snapshot_complete = 1),
  totals_json TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE import_checkpoint_scope (source_binding_id TEXT NOT NULL REFERENCES import_checkpoint(source_binding_id),
  scope_kind TEXT NOT NULL CHECK (scope_kind IN ('user', 'project', 'task')), scope_id TEXT NOT NULL,
  live_count INTEGER NOT NULL CHECK (live_count >= 0), tombstone_count INTEGER NOT NULL CHECK (tombstone_count >= 0),
  proposal_count INTEGER NOT NULL CHECK (proposal_count >= 0), deletion_watermark INTEGER NOT NULL CHECK (deletion_watermark >= tombstone_count),
  revision_base INTEGER NOT NULL CHECK (revision_base = 1 + live_count + tombstone_count + proposal_count),
  PRIMARY KEY (source_binding_id, scope_kind, scope_id), CHECK ((scope_kind = 'user') = (scope_id = ''))) WITHOUT ROWID;
CREATE TRIGGER import_run_verified BEFORE UPDATE OF stage ON import_run WHEN NEW.stage IN ('verified', 'switched', 'erased')
    AND NOT EXISTS (SELECT 1 FROM import_checkpoint c WHERE c.source_binding_id = NEW.source_binding_id
      AND c.batch_count = (SELECT count(*) FROM import_batch b WHERE b.source_binding_id = c.source_binding_id)
      AND c.batch_count = (SELECT b.batch_no FROM import_batch b WHERE b.source_binding_id = c.source_binding_id AND b.is_last = 1)
      AND c.entry_count = (SELECT coalesce(sum(b.entry_count), 0) FROM import_batch b WHERE b.source_binding_id = c.source_binding_id)
      AND c.entry_count = (SELECT count(*) FROM import_row r WHERE r.source_binding_id = c.source_binding_id
        AND r.source_table NOT IN ('m1_scrub', 'm1_memory_revision'))
      AND EXISTS (SELECT 1 FROM import_checkpoint_scope s WHERE s.source_binding_id = c.source_binding_id AND s.scope_kind = 'user')
      AND NOT EXISTS (SELECT 1 FROM import_checkpoint_scope s LEFT JOIN memory_scope_state m USING (scope_kind, scope_id)
        WHERE s.source_binding_id = c.source_binding_id
          AND (m.revision IS NULL OR m.revision < s.revision_base OR m.deletion_watermark < s.deletion_watermark)))
  BEGIN SELECT RAISE(ABORT, 'import cannot be verified: checkpoint mismatch'); END;
CREATE TABLE migration_quarantine (item_kind TEXT NOT NULL, source_key TEXT NOT NULL, reason TEXT NOT NULL, payload_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL, resolution TEXT, resolved_by TEXT, resolved_at_ms INTEGER, PRIMARY KEY (item_kind, source_key),
  CHECK ((resolution IS NULL) = (resolved_at_ms IS NULL))) WITHOUT ROWID;
CREATE VIEW verification_job_stop AS SELECT * FROM verification_job_stop_pending;
CREATE VIEW restore_stage AS SELECT s.*, s.committed AS reconcile_stage_committed FROM restore_reconcile_stage s;
CREATE TABLE verification_job_upstream (job_id TEXT NOT NULL REFERENCES verification_job(job_id), device_id TEXT NOT NULL CHECK (device_id <> ''),
  PRIMARY KEY (job_id, device_id)) WITHOUT ROWID;
CREATE TABLE verification_job_scope (job_id TEXT PRIMARY KEY REFERENCES verification_job(job_id), repo_id TEXT NOT NULL CHECK (repo_id <> ''),
  allowed_paths_json TEXT NOT NULL) WITHOUT ROWID;
CREATE TRIGGER verification_job_identity BEFORE UPDATE OF job_id, job_kind, graph_id, graph_version, node_id, task_publish_key, task_id, attempt_id,
    task_rev, manifest_digest, integration_gen, input_digest, input_object ON verification_job
  BEGIN SELECT RAISE(ABORT, 'job identity cannot change'); END;
CREATE TRIGGER verification_job_assignment BEFORE UPDATE OF job_gen, assignment_id, verifier_device_id, home_epoch, workdir_nonce, policy_generation
    ON verification_job WHEN OLD.assignment_id IS NOT NULL AND NEW.assignment_id IS OLD.assignment_id
    AND (NEW.job_gen <> OLD.job_gen OR NEW.verifier_device_id IS NOT OLD.verifier_device_id OR NEW.home_epoch IS NOT OLD.home_epoch
      OR NEW.workdir_nonce IS NOT OLD.workdir_nonce OR NEW.policy_generation <> OLD.policy_generation)
  BEGIN SELECT RAISE(ABORT, 'assignment identity cannot change'); END;
CREATE TRIGGER restored_home_needs_activation BEFORE INSERT ON workspace WHEN json_extract(NEW.body, '$.mode') = 'HOME_MODE_ACTIVE'
    AND EXISTS (SELECT 1 FROM workspace w JOIN restore_reconcile_stage s ON s.id = 1
      WHERE json_extract(w.body, '$.mode') = 'HOME_MODE_RESTORED_READ_ONLY' AND s.stage <> 'active')
  BEGIN SELECT RAISE(ABORT, 'restored Home cannot become active: stages incomplete'); END;
