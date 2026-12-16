# Worker State Store (`--state-store`)

Post-quantum secrets keep a little worker state that cannot be re-read from chain: a per-epoch seed and one share per PQ secret. The maintainer stores it in a persistent key/value store chosen with `--state-store <url>`.

**Status.** The flag is optional. If you leave it unset, the worker behaves exactly like v5. With it, the maintainer runs the PQ node: it registers the worker's per-epoch X-Wing key (one transaction per epoch-change attempt that involves a PQ secret, plus a one-time bootstrap key), takes part in PQ DKG/DKR (see [PQ traffic](#pq-traffic-nodes-serve-recipients-fetch)), and hands the epoch decryption key to its handlers over `/secrets`. The PQ contracts (`pq_share_key`, `pq_vss`, `pq_dkg`, `pq_dkr`) must be deployed for that; until they are, the key registration fails and is retried quietly.

**Rollout order.** Upgrade the worker binaries first, then the contracts. This release's binary works on both. While the network contract has no `network::state_view_v1_bcs` (the fullnode answers `could not find view function by …::network::state_view_v1_bcs`), the worker reads `network::state_view_v0_bcs` and runs exactly like v5, and the PQ node stays off even with `--state-store`: it registers no key, deletes nothing and serves no PQ keys or shares (log: `the network contract has no state_view_v1_bcs: reading state_view_v0_bcs, PQ work off`). The worker looks for `state_view_v1_bcs` again every 60 seconds and turns PQ on once the contract upgrade has landed, without a restart (log: `the network contract now has state_view_v1_bcs`).

## What is stored

Entries are grouped by **epoch change**: the address of the epoch-change attempt's `epoch_change` session that the worker's X-Wing key is registered for (`network::state_view_v1_bcs()` names the current, previous and running ones; every attempt has its own, and it is not the epoch number). Keys write it as 64 lowercase hex digits, `<ec>`. The all-zero id holds the seed of the worker's bootstrap key, which is not tied to any epoch change.

| Item | Size | Key |
|---|---|---|
| Epoch seed | 32 B per epoch change | `v1/ec/<ec>/seed` |
| Share | ≈ 550 KB per PQ secret per epoch change | `v1/ec/<ec>/share/<secret_id>` |
| Scratch (received dealings, masked openings, digests during a DKG/DKR) | ≈ 0.55–0.7 MB per received value, short-lived | `v1/ec/<ec>/x/<name>` |
| Attempt scratch kept with an older epoch change: the resharing seed and received old-committee values | 32 B seed, ≈ 0.55–0.7 MB per received value | `v1/ec/<ec>/x/att/<attempt ec>/<name>` |
| Ledger version of the chain snapshot from which the maintainer learned of the epoch change, written once before anything else for it | 8 B (u64, little endian) per epoch change | `v1/ec/<ec>/ledger-version` |
| Pending dealing metadata | small, opaque | `v1/pending/<key>` |
| Manifest (key index) | small | `v1/manifest` |

- **Retention.** Each iteration the maintainer reads one network snapshot (`network::state_view_v1_bcs()`) and decides locally. It keeps the current epoch change (this epoch's key and shares) and the running one unless that one has failed. It keeps the previous epoch change for a 30-second buffer window after it first sees the new current one, then deletes it. It deletes the bootstrap key's seed once the network has completed a PQ epoch change. Anything else the snapshot does not show is no longer needed and is deleted.
- **Stale reads.** A read can be answered by a fullnode that lags behind an earlier one. Every snapshot comes with its ledger version, and the maintainer:
  - skips a snapshot older than the newest one it has already used (log: `snapshot at ledger version … is older than one already used (…): skipped`);
  - before it stores anything for an epoch change, stores the ledger version of the snapshot that showed it (`v1/ec/<ec>/ledger-version`), and deletes that epoch change only on a snapshot at least that new, also after a restart (log: `… older than … where this node learned of it: kept`). The ledger version entry is deleted with the epoch change's other entries. Entries written without one are decided by the next snapshot the maintainer uses; it writes the version for the current and running epoch changes on the first snapshot that shows them.
  - uses a snapshot whose response has no usable `X-Aptos-Ledger-Version` header as usual, except that it deletes nothing on it and writes no ledger version from it (logged once per process: `a state view response has no usable X-Aptos-Ledger-Version header`). The rest of the worker, the BLS work included, does not depend on the header.
- **Failed epoch changes.** When an epoch-change attempt fails (on chain, `epoch_change::failed`), the network stays in the current epoch and later retries as a new epoch change. As soon as the maintainer sees the failure, it deletes everything that belongs to the failed attempt: its own entries and the `att/<attempt ec>/` entries stored under older epoch changes. The current epoch's shares and key are untouched.
- **Sizing.** Plan for roughly `2 × (number of PQ secrets) × 550 KB`, plus a few MB of scratch per PQ secret during an epoch change.
- **Encryption at rest.** Every value is encrypted with XChaCha20-Poly1305 under `k_state = HKDF-SHA256(account_sk, "ace-state-v1")`, with the key name as associated data.
  - Someone who can read the backend but doesn't have the account key learns nothing beyond the key names. Epochs and secret ids are public on chain anyway.
  - A value that was tampered with or moved to another key fails to decrypt.
- **Single writer.** Only the process in `maintainer` or `monolith` mode opens the store. `handler` processes never touch it and keep pulling from the maintainer's `GET /secrets`. If `--state-store` is passed to a handler, it is ignored with a warning.
  - **Never let two maintainers share one store.** For example, a Kubernetes rolling update with `maxSurge > 0` briefly runs two. Use the `Recreate` strategy, as the maintainer's `min/max = 1` rule already requires.

## PQ traffic: nodes serve, recipients fetch

During a PQ DKG or resharing, each node fetches what it needs from the others; nothing is pushed to it.

- **What a node serves.** One route, `POST /pq/v1/fetch`, at the endpoint registered in `worker_config` (the same endpoint clients use). It serves the encrypted shares it dealt (about 0.6–0.7 MB each) and, during a resharing, its masked opening (about 0.55 MB per new committee member). In handler/maintainer deployments the handlers forward the route to the maintainer.
- **Who may fetch.** Only committee members of that session, each only its own item: requests are signed with the requester's account key and checked against the chain. Requests are small (≤ 1 KiB); there are no large uploads to the node. Each requester is rate-limited (120 requests at once, 4 per second); a node serves at most 8 requests at a time and answers 503 beyond that.
- **What a node fetches.** Its own shares from every dealer as soon as their commitments are on chain, and, during a resharing, the masked openings from every old committee member. It retries with backoff (1 s to 30 s) until it has them or the session moves on, and again after a restart.
- **Reachability.** Every committee member must reach every other member's endpoint, as before. A node that peers cannot reach gets no acknowledgements for its shares (its dealing falls back to the slower public reveal) and its masked opening is missing; both are tolerated up to the fault bound `f`.
- **Bandwidth.** Per PQ secret and resharing with 20 nodes, an old committee member serves about 39 MB (40 encrypted shares of its dual dealing and 20 masked openings) and a new member fetches about 21–25 MB (20 masked openings, plus its encrypted share, about 0.7 MB, from every dual dealing it acknowledges: at least the n − f = 14 that the resharing uses, normally all 20); a DKG is about 13 MB each way per node.

## Configuration

Set the URL in one of these places. They are checked in this order:

1. `--state-store <url>`
2. `ACE_STATE_STORE=<url>`
3. `"stateStore": "<url>"` in `ACE_CONFIG_JSON`

The URL may contain a database password, so prefer the env or JSON form over a command-line flag. Logs show the URL with the password and query string redacted.

### Backends and build features

`file://` is always compiled in. The other backends are cargo features of `network-node`, so default builds don't pull database or cloud drivers:

| Feature | Backend | Crate |
|---|---|---|
| (none) | `file://` | std |
| `state-store-sqlite` | `sqlite://` | `sqlx` (bundled SQLite) |
| `state-store-postgres` | `postgres://`, `postgresql://` | `sqlx` (rustls) |
| `state-store-redis` | `redis://`, `rediss://` | `redis` (rustls for `rediss`) |
| `state-store-s3` | `s3://` | `object_store` (AWS) |
| `state-store-all` | all of the above | |

```sh
cargo build --release -p network-node --features state-store-postgres
docker build -f worker-components/network-node/Dockerfile \
  --build-arg NETWORK_NODE_FEATURES=state-store-all -t network-node .
```

If a URL names a backend that wasn't compiled in, the worker refuses to start and names the feature you need.

### URL formats

| Scheme | Example | Notes |
|---|---|---|
| `file://` | `file:///var/lib/ace` | Absolute directory, created if missing (mode `0700`). One file per key (mode `0600`), written by temp file → fsync → rename. |
| `sqlite://` | `sqlite:///data/ace.db` | Three slashes for an absolute path. File created if missing. WAL mode, `synchronous=FULL`. |
| `redis://` / `rediss://` | `redis://:PASSWORD@host:6379/0` | Path is the DB index. Keys are prefixed with `ace-state/`. `rediss://` uses TLS. |
| `postgres://` | `postgres://ace:PASSWORD@db.internal:5432/ace?sslmode=require` | Standard libpq-style URL. Creates table `ace_state` if missing. |
| `s3://` | `s3://BUCKET[/PREFIX][?endpoint=URL&region=R&virtual_hosted=true]` | Credentials come from the environment, never the URL (see below). |

`s3://` query parameters:

- `endpoint`: needed for anything other than AWS. An `http://` endpoint enables plain HTTP; use that only for local MinIO.
- `region`: the SigV4 signing region.
- `virtual_hosted`: `true` uses `BUCKET.endpoint` addressing. The default is path style, which works on AWS, MinIO, and GCS.

`s3://` examples:

| Target | URL |
|---|---|
| AWS | `s3://my-ace-state/node-1?region=us-east-1` |
| MinIO | `s3://ace/node-1?endpoint=https://minio.internal:9000&region=us-east-1` |
| GCS (S3 interop) | `s3://my-ace-state/node-1?endpoint=https://storage.googleapis.com&region=auto` |

S3 credentials are resolved like the AWS SDKs do:

- `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`;
- web identity / IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN`);
- ECS task role;
- EC2 instance metadata.

For GCS, create an [HMAC key](https://cloud.google.com/storage/docs/authentication/hmackeys) for a service account. Put its access ID in `AWS_ACCESS_KEY_ID` and its secret in `AWS_SECRET_ACCESS_KEY`.

## Required permissions

Grant the worker access to its own store only. Use one store, or one prefix, per node.

**`file://`.** The worker's user needs read, write, and execute access on the directory.
- Use a persistent volume.
- Don't use `tmpfs` or a Kubernetes `emptyDir`. Losing the volume on reschedule counts as state loss.

**`sqlite://`.** The worker needs read and write access to the database file and to its directory, because SQLite creates `-wal` and `-shm` files next to it. The same volume rules as `file://` apply.

**`redis://`.**
- Commands: `GET`, `SET`, `DEL` on keys `ace-state/*`, plus connection setup (`AUTH`/`HELLO`, `SELECT`, `PING`, `CLIENT SETINFO`). Example ACL:
  ```
  ACL SETUSER ace on >PASSWORD ~ace-state/* +get +set +del +ping +select +hello +auth +client|setinfo
  ```
- Redis keeps data in memory. Turn on AOF persistence (`appendonly yes`, `appendfsync everysec` or `always`), otherwise a Redis restart counts as state loss.
- Managed Redis "backups" or exports must follow the no-backup rule below.

**`postgres://`.** The worker needs `CONNECT` on the database.
- On first start it also needs `CREATE` on the schema to create `ace_state`.
- Alternatively, create the table yourself and grant only DML:
  ```sql
  CREATE TABLE ace_state (k TEXT PRIMARY KEY NOT NULL, v BYTEA NOT NULL);
  GRANT SELECT, INSERT, UPDATE, DELETE ON ace_state TO ace;
  ```

**`s3://`.**
- Object actions on the prefix: `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`.
- Also grant `s3:ListBucket` on the bucket, limited to the prefix. Without it, AWS answers a read of a missing object with `403` instead of `404`, and the worker can't start on an empty store. It never lists objects.

Example AWS policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::my-ace-state/node-1/*" },
    { "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::my-ace-state",
      "Condition": { "StringLike": { "s3:prefix": "node-1/*" } } }
  ]
}
```

- MinIO uses the same policy language.
- On GCS, give the HMAC key's service account `roles/storage.objectUser` on the bucket. Use an IAM condition on the object-name prefix if the bucket is shared.

## Operational rule: no backups

Forward security of PQ secrets depends on old shares actually going away. Someone who holds both a retained old copy of the store and, later, a leaked account key can decrypt old shares.

**Don't back up the state store.** If your platform forces backups, keep them **no longer than one epoch**.

The store doesn't need backups. Losing it is tolerated (see below), and restarts don't lose it.

Check every mechanism that quietly keeps old copies:

| Backend | Turn off, or limit retention to ≤ one epoch |
|---|---|
| `file://`, `sqlite://` | Volume / disk snapshots (EBS, PD, Velero, ZFS), host backup agents |
| `redis://` | Managed snapshots / exports, RDB files copied off-host, long-lived replicas outside your control |
| `postgres://` | Automated backups and PITR (RDS / Cloud SQL default to 7 days), WAL archiving, logical dumps |
| `s3://` | **Bucket versioning** (keep it off, or expire noncurrent versions within one epoch), **GCS soft delete** (on by default with 7-day retention, so turn it off for this bucket), replication, AWS Backup, object lock |

Deleting a key is a real delete in every backend. The worker always writes new state before it deletes old state.

## What happens on state loss

"State loss" covers anything that makes the store unreadable: a deleted volume, a wiped database, a new empty bucket. It also covers **changing the worker's account key**, because the store can only be decrypted with the key that wrote it.

| Lost | When | Effect |
|---|---|---|
| anything | routine restart | None. The store is persistent. |
| epoch seed | during an epoch change | This node's own dealings fail and its incoming shares aren't acknowledged. The protocol tolerates both (`n ≥ t + 2f`). Its key can't be replaced within the same attempt, so it sits out until the next one. |
| epoch seed | otherwise | This epoch's key can't be replaced (clients use the key for the current epoch change), so the node can't open PQ request envelopes until the next epoch change. It generates a fresh seed and registers a new key at the next epoch-change attempt. |
| share | after resharing | The node **sits out until the next resharing**. It stays in the committee, receives a fresh share at the next epoch change, and counts as one of the `f` tolerated faults until then. Operators may trigger an early epoch change to shorten the gap. |
| whole store, on more than `n − (t + f)` nodes in the same epoch | — | The PQ secret is lost. (v5 has the same property if every PKE key is lost.) |

There is no share-recovery protocol by design. Recovering from peers or from on-chain backups would weaken forward security.

v5 secrets are unaffected: they are still recovered from chain ciphertexts with the PKE key.

If the worker can't decrypt the store at startup, it refuses to start. This happens after an account-key change or if the store was tampered with. To recover, point `--state-store` at an empty location, or wipe the old one, and accept the sit-out above.

## Upgrading an existing network

Upgrade the worker binaries before the contracts (see **Rollout order** above): the new binary runs like v5 until the network contract has `state_view_v1_bcs`.

A network upgraded from an earlier release needs one admin transaction before its first proposal that involves a PQ secret: `network::init_pq_retention_guard`, signed by the account the ACE contracts are published at (`@ace`, the same account that calls `start_initial_epoch`). It creates the record of which worker keys must not be pruned (those of the current, previous and running epoch changes) and the capability the network contract updates it with. The `pq_share_key` module can't read the network's state, so the network contract has to push that record, and both live at `@ace`, so only that account can create them. Until it runs, such proposals are rejected with `E_PQ_RETENTION_GUARD_MISSING`. A network started with this release's `start_initial_epoch` already has it; running it twice is harmless.
