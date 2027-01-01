-- purgeline schema. Works on PostgreSQL and H2.
-- One row per consent key. A shredded row keeps its tombstone forever so the
-- same key can never come back; the key material itself is set to NULL.
CREATE TABLE IF NOT EXISTS pl_keys (
  handle        VARCHAR(32)  PRIMARY KEY,
  principal_id  VARCHAR(255) NOT NULL,
  purpose_id    VARCHAR(255) NOT NULL,
  wrapped_key   VARCHAR(255),
  state         VARCHAR(16)  NOT NULL,
  created_at    TIMESTAMP WITH TIME ZONE NOT NULL,
  erase_at      TIMESTAMP WITH TIME ZONE,
  shredded_at   TIMESTAMP WITH TIME ZONE,
  shred_reason  VARCHAR(1024)
);
CREATE INDEX IF NOT EXISTS pl_keys_principal ON pl_keys (principal_id, purpose_id);
CREATE INDEX IF NOT EXISTS pl_keys_erase_at ON pl_keys (erase_at);

CREATE TABLE IF NOT EXISTS pl_legal_holds (
  principal_id  VARCHAR(255) PRIMARY KEY,
  reason        VARCHAR(1024) NOT NULL,
  placed_at     TIMESTAMP WITH TIME ZONE NOT NULL
);

-- Hash-chained audit log. Each row's hash covers the previous row's hash, so an
-- edited or deleted row in the middle breaks verification.
CREATE TABLE IF NOT EXISTS pl_audit (
  seq           BIGINT       PRIMARY KEY,
  at            TIMESTAMP WITH TIME ZONE NOT NULL,
  action        VARCHAR(32)  NOT NULL,
  principal_id  VARCHAR(255),
  purpose_id    VARCHAR(255),
  detail        VARCHAR(4000),
  prev_hash     VARCHAR(64)  NOT NULL,
  hash          VARCHAR(64)  NOT NULL
);
