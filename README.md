# purgeline

**Delete a person's data from every stream, table and backup by destroying one key.**

purgeline gives every consent (one person, one purpose) its own encryption key. Personal fields are
encrypted with that key as they flow through Flink, so whatever lands in Kafka, Apache Pinot, Parquet
or a backup is ciphertext. When the person withdraws consent, or the consent expires, the key is
destroyed. Every copy becomes unreadable at the same moment, and nothing has to be found or rewritten.

It's built for India's **Digital Personal Data Protection (DPDP) Rules 2025** and **ABDM** health
consent, and it's meant to sit *behind* a consent management system such as
[TSI DPDP CMS](https://github.com/tsi-coop/tsi-dpdp-cms): the CMS decides and records consent, and
purgeline enforces it in the data.

```
consent system ── GRANTED / WITHDRAWN ──▶ purgeline key store ──▶ key destroyed
                                              │
source ─▶ Flink ─▶ ConsentGate ─▶ PL_ENCRYPT ─┴─▶ Kafka / Pinot / Parquet / backups
                  (drops records                  (only ciphertext; unreadable
                   without consent)                once the key is gone)
```

## Why

Finding and deleting one person's rows is hard in streaming systems. Compacted Kafka topics,
Pinot segments, Parquet files and immutable backups are slow or impossible to edit. Consent systems
can tell you *to* purge, but you still have to do it in every downstream system and prove it.

purgeline takes the crypto-shredding approach and ties it to consent:

- **Key per consent, not per customer.** Withdrawing consent for research erases the research copy
  and leaves the care copy working. An ABDM consent artefact can be its own key, expiring at its
  `dataEraseAt`.
- **Enforced in the stream.** `ConsentGate` drops a person's records the moment their withdrawal
  arrives, not in tonight's batch.
- **Proof.** Every erasure writes a hash-chained audit entry and a signed certificate you can send back
  to the consent system as the purge confirmation.

## What the DPDP Rules ask, and what purgeline does

| DPDP Rules 2025 | purgeline |
|---|---|
| Rule 6: reasonable security safeguards, including encryption, tokenisation, access control and logs | AES-256-GCM field encryption, deterministic tokens for join keys, keys wrapped by a master key |
| Rule 8: erase when the purpose is served, **notify 48 hours before**, keep logs **at least one year** | `expireDue()`, `dueForNotice()` (48-hour window), audit log that refuses to purge anything under a year old |
| Consent withdrawal (Rules 3, 4) | `withdraw()` destroys that purpose's key and returns a signed certificate |
| ABDM: HIU must remove copies when consent is revoked | key per consent artefact; gate and shred on revoke or `dataEraseAt` |

The heavier obligations apply 18 months after the Rules were notified on 13 November 2025.
**purgeline is an engineering control, not legal advice.** Regulators have not ruled on
crypto-shredding as erasure under DPDP; talk to your DPO.

## Modules

- `purgeline-core`: plain Java 17, no Flink. Key store (PostgreSQL), field cipher, shredding, legal
  holds, expiry, audit log, Ed25519 erasure certificates.
- `purgeline-flink`: Flink 2.x `ConsentGate` and the SQL functions `PL_ENCRYPT`, `PL_TOKEN`,
  `PL_DECRYPT`.

## Quick look

```java
ConnectionFactory db = ConnectionFactory.of("jdbc:postgresql://localhost:5432/privacy", "pl", secret);
Purgeline pl = Purgeline.builder(db, MasterKey.fromBase64(masterKeyFromVault), signer).build();

pl.grant("patient-42", "care-coordination", null);                  // consent given
String stored = pl.cipher()
        .encrypt("patient-42", "care-coordination", "diagnosis", "E11.9")
        .orElseThrow();                                             // "pl1:9f2c…:Qm9v…"

ErasureCertificate cert = pl.withdraw("patient-42", "care-coordination",
        "prg_1a2b3c4d", "consent withdrawn");                       // key destroyed, certificate signed

pl.cipher().decrypt("diagnosis", stored);                           // Optional.empty(), in every copy
```

### Flink SQL

```sql
CREATE FUNCTION PL_ENCRYPT AS 'io.github.prajwaljadhav01.purgeline.flink.PlEncrypt';
CREATE FUNCTION PL_TOKEN   AS 'io.github.prajwaljadhav01.purgeline.flink.PlToken';

INSERT INTO pinot_visits
SELECT PL_TOKEN(patient_id, patient_id, 'care', 'patient_id')  AS patient_token,   -- GROUP BY still works
       PL_ENCRYPT(diagnosis, patient_id, 'care', 'diagnosis')   AS diagnosis,       -- NULL if no consent
       department, visit_time
FROM visits;
```

Job parameters: `purgeline.jdbc.url`, `purgeline.jdbc.user`, `purgeline.jdbc.password`,
`purgeline.master-key`, and optionally `purgeline.cache-ttl-seconds` (default 30).

### Flink DataStream

```java
ConsentGate<Visit> gate = new ConsentGate<>(extractor, visits.getType());
SingleOutputStreamOperator<Visit> allowed = ConsentGate.apply(visits, consentEvents, gate);
DataStream<Visit> blocked = allowed.getSideOutput(gate.blocked());   // count, audit or replay
```

Both streams are keyed by person, so consent state scales with the data instead of being broadcast to
every task.

## Limits, said plainly

- **Keystore backups are copies of the keys.** Keep them on a short retention, or a shredded person can
  come back from a restore.
- **Caches.** A running job may keep using a shredded key for up to `cache-ttl-seconds`. Keep it short.
- **Default deny.** The gate blocks records for anyone it hasn't seen a grant for, so the consent stream
  must be replayable from the start (a compacted Kafka topic works).
- **Only encrypted fields are erased.** Aggregates already computed (counts, averages) stay. Decide which
  columns are personal and encrypt or tokenise those.
- **v1 master key lives in memory.** Load it from a secret manager. Vault and cloud KMS providers are on
  the list.
- The SQL functions open connections through `DriverManager`; lookups are cached per person, but put a
  pooled database in front for heavy jobs.

## Build

```bash
mvn verify                       # H2 + a local Flink job
# against a real PostgreSQL too:
docker run -d --name pl-pg -e POSTGRES_PASSWORD=pl -p 5432:5432 postgres:17
PURGELINE_PG_URL=jdbc:postgresql://localhost:5432/postgres PURGELINE_PG_PASSWORD=pl mvn verify
```

## Roadmap

- TSI DPDP CMS webhook receiver: verify the HMAC, shred on `purge_request_created`, report completion.
- ABDM consent-notify adapter.
- Demo: Kafka → Flink → Pinot with synthetic patients, where a patient's rows go dark on a live
  dashboard the moment they revoke consent.
- Vault / KMS master keys.

## Prior art

[fincrypt](https://github.com/vasukoduri/fincrypt) does per-customer crypto-shredding for Python, files
and Kafka serializers, and is worth a look if that's your stack. purgeline is the JVM and Flink side,
keyed by consent.

## License

Apache License 2.0.
