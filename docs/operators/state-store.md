# Worker State Store (`--state-store`)

Post-quantum secrets keep worker state that cannot be re-read from chain: the seed of each epoch key, one share per PQ secret, and what the protocols that produce the shares received and dealt. The maintainer stores it in a persistent key/value store chosen with `--state-store <url>`.

**Without it,** the node holds no secrets: every iteration it still reads the network, activates a new ACE contract after a handover and touches the network in its rotating slot ([`deployment.md`](./deployment.md#5-what-node-operators-see)), but it registers neither its endpoints nor a key, takes no part in PQ DKG/DKR and cannot answer requests. A committee member therefore needs a state store.

**With it,** the maintainer runs the PQ node: at startup it registers the node's endpoints if they changed; it registers a fresh X-Wing key for every epoch-change attempt the node is a holder of (a member of the next committee, or of the current one when the attempt reshares a secret; one transaction each), and takes part in PQ DKG/DKR (see [PQ traffic](#pq-traffic-nodes-serve-recipients-fetch)). The request path reads the epoch keys and shares straight from the store, in the same process or in a handler process that opens the same URL.

## What is stored

Session material is addressed by the **role** that keeps it and the **session** it is about (`<S>`: the session's address as 64 lowercase hex digits). Epoch-level entries (the X-Wing key's seed, the ledger version) are grouped by **epoch change** `<ec>`: the address of the epoch-change attempt's `epoch_change` session that the worker's X-Wing key is registered for (`network::state_view_bcs()` of the ACE contract that runs the network names the current, previous and running ones; every attempt has its own, and it is not the epoch number). No session key says which epoch it belongs to: every directory has a `tag` item, which says it.

| Item | Size | Key |
|---|---|---|
| Epoch seed | 32 B per epoch change | `v1/ec/<ec>/seed` |
| Output share of a DKG or DKR (`0x02 ‖ producing session ‖ usage ‖ share`) | ≈ 550 KB per PQ secret per epoch | `v1/shares/<S>/my-result` |
| Verified VSS share at a position | ≈ 0.55 MB per received share | `v1/vss-holders/<S>/vss/<p>` (single), `v1/dvss-1st-holders/<S>/vss/<p>` (old segment), `v1/dvss-2nd-holders/<S>/vss/<p>` (new segment) |
| Dealing seed | 32 B | `v1/vss-dealers/<S>/dealing-seed`, `v1/dvss-dealers/<S>/dealing-seed` |
| A reconstruction's value (a DKR's public masked secret $x$) | ≈ 0.55 MB | `v1/recon-players/<S>/result` |
| Tag of a session directory, written before its first item | ≤ 128 B | `v1/<role>/<S>/tag` |
| Ledger version of the chain snapshot from which the maintainer learned of the epoch change, written once before anything else for it | 8 B (u64, little endian) per epoch change | `v1/ec/<ec>/ledger-version` |
| Epoch index: for epoch `N`, the epoch change that set it up and the session behind this node's share of each secret | 36 B + 64 B per secret, per served epoch (current, and previous in its buffer window) | `v1/epoch/<N>` |

- **Retention.** Each iteration the maintainer reads one network snapshot (`network::state_view_bcs()`) and decides locally. It keeps the current epoch change (this epoch's key and shares) and the running one unless that one has failed. It keeps the previous epoch change for a 30-second buffer window after it first sees the new current one, then deletes it. Anything else the snapshot does not show is no longer needed and is deleted. The maintainer also keeps the epoch index (`v1/epoch/<N>`) listing the current epoch and, in the window, the previous one; the request path finds its key and shares through it. **Session material is erased by tag.** The maintainer gives every protocol it starts a tag, the hex of the epoch change it belongs to, and erases every directory tagged with an epoch change it no longer needs, then that epoch change's seed. The first segment of a DKR's dual sessions (what an old holder deals and holds) carries the tag of the epoch change it reshares from, so it dies with the old share. A directory without a tag (a protocol started by hand with no `--tag`) is never erased this way. No protocol erases anything.
- **Stale reads.** A read can be answered by a fullnode that lags behind an earlier one. Every snapshot comes with its ledger version, and the maintainer:
  - skips a snapshot older than the newest one it has already used (log: `snapshot at ledger version … is older than one already used (…): skipped`);
  - before it stores anything for an epoch change, stores the ledger version of the snapshot that showed it (`v1/ec/<ec>/ledger-version`), and deletes that epoch change only on a snapshot at least that new, also after a restart (log: `… older than … where this node learned of it: kept`). The ledger version entry is deleted with the epoch change's other entries. Entries written without one are decided by the next snapshot the maintainer uses; it writes the version for the current and running epoch changes on the first snapshot that shows them.
  - uses a snapshot whose response has no usable `X-Aptos-Ledger-Version` header as usual, except that it deletes nothing on it and writes no ledger version from it (logged once per process: `a state view response has no usable X-Aptos-Ledger-Version header`). The rest of the worker does not depend on the header.
- **Failed epoch changes.** When an epoch-change attempt fails (on chain, `epoch_change::failed`), the network stays in the current epoch and later retries as a new epoch change. As soon as the maintainer sees the failure, it deletes the attempt's seed and everything tagged with it. What an old holder kept of the failed attempt's dual sessions carries the tag of the current epoch change and stays until that is erased. The current epoch's shares and key are untouched.
- **Sizing.** What a node keeps for an epoch change stays until the maintainer erases that epoch change. Per PQ secret that is its output share and every VSS share it verified for the secret (about 0.55 MB each: one per dealer and position it holds, so about n for a DKG and up to 2n for a node in both committees of a DKR), plus a DKR's reconstructed value. With n = 20, plan for roughly 25 MB per PQ secret per epoch change, and up to three epoch changes at once (the previous one in its buffer window, the current one, a running one), plus about 0.55 MB per old position and per dual session for each failed DKR attempt in the epoch.
- **No encryption at rest.** Values are stored exactly as the node writes them: epoch seeds, dealing seeds and shares are readable by anyone who can read the backend, and nothing detects a value that was changed there. Treat the store like the account key. The `file://` backend creates its directory with mode `0700` and its files with `0600`. For every other backend, let only the node's own identity read and write it.
- **Many processes, one URL.** Every process of the node opens the same URL: the maintainer (or monolith) and the protocol commands (`network-node pq-…`) write it, `handler` processes read it (`--state-store` is required in handler mode). The store keeps no state of its own: every query reads the backend. One key is read and written atomically; nothing spans two keys and there is no compare-and-swap, so no process writes a value under a key that another writes a different value under. The backend decides where the processes may run: `redis://`, `postgres://` and `s3://` serve processes on different machines; `file://` and `sqlite://` only processes on one host (several processes share a SQLite file; a writer that finds it locked waits up to 30 s). A handler reads what the protocols wrote at most 1 s late.
  - **Never let two maintainers share one store.** For example, a Kubernetes rolling update with `maxSurge > 0` briefly runs two. Use the `Recreate` strategy, as the maintainer's `min/max = 1` rule already requires. A Cloud Run redeploy also briefly runs two ([Cloud Run and GCS](#cloud-run-and-gcs)).

## PQ traffic: nodes serve, recipients fetch

During a PQ DKG or resharing, each node fetches what it needs from the others; nothing is pushed to it.

- **What a node serves.** `GET` paths at the peer endpoint its account registered (`--peer-endpoint`, the maintainer's peer port; clients use the user endpoint, a different server). It serves the encrypted shares it dealt (about 0.6–0.7 MB each) and, during a resharing, as an old committee member, its signed aggregate share (about 0.55 MB, to the other old members) and the reconstructed value (about 0.55 MB, to the new members).
- **Who may fetch.** Anyone: requests are unsigned, small (≤ 1 KiB) and name only the item. What a response holds is encrypted to its holder, signed by its sender or public, so asking for it gains nothing. There are no large uploads to the node, and no per-requester limit.
- **What a node fetches.** Its own shares from every dealer as soon as their commitments are on chain, and, during a resharing, the aggregate shares from every other old committee member (old members) or the reconstructed value from an old member (new members). It retries with backoff (1 s to 30 s) until it has them or the session moves on, and again after a restart.
- **Reachability.** Every committee member must reach every other member's peer endpoint. A node that peers cannot reach gets no acknowledgements for its shares (its dealing falls back to the slower public reveal) and its aggregate share is missing from the reconstruction; both are tolerated up to the fault bound `f`.
- **Bandwidth.** Per PQ secret and resharing with 20 nodes in each committee, an old committee member serves about 37 MB: 40 encrypted shares of its dual dealing (about 26 MB), its aggregate share to the 19 other old members (about 10 MB), and the reconstructed value to the new members that fetch it there (about 0.55 MB each; a new member fetches it from one old member at a time). It fetches about 24 MB: its encrypted share from every dual dealing (about 14 MB) and the 19 other aggregate shares. A new member fetches about 10–15 MB: its encrypted share, about 0.7 MB, from every dual dealing it acknowledges (at least the n − f = 14 that the resharing uses, normally all 20), and the reconstructed value once. A DKG is about 13 MB each way per node.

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

Published images (`aptoslabs/ace-node`) are built with `state-store-all`. A local build by `ace node new` compiles in the feature its store needs.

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
- Commands: `GET`, `SET`, `DEL` on keys `ace-state/*`, `SCAN` (to list them), plus connection setup (`AUTH`/`HELLO`, `SELECT`, `PING`, `CLIENT SETINFO`). Example ACL:
  ```
  ACL SETUSER ace on >PASSWORD ~ace-state/* +get +set +del +scan +ping +select +hello +auth +client|setinfo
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
- `s3:ListBucket` on the bucket, limited to the prefix: the worker lists the objects under its prefix. Without it, AWS also answers a read of a missing object with `403` instead of `404`.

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

## Cloud Run and GCS

A node on Cloud Run (`ace node new --platform gcp`) is a Handler and a Maintainer on different machines, so its store must be `redis://`, `postgres://` or `s3://`. GCS through its S3 API needs no server of its own. Without `--state-store`, `ace node new` prints these commands and creates nothing:

```sh
gcloud storage buckets create gs://BUCKET --project PROJECT --location REGION --soft-delete-duration=0
gcloud storage buckets add-iam-policy-binding gs://BUCKET --member serviceAccount:SA_EMAIL --role roles/storage.objectUser
gcloud storage hmac create SA_EMAIL --project PROJECT     # prints the access ID and secret
```

- `SA_EMAIL` is the service account the Cloud Run services run as, `PROJECT_NUMBER-compute@developer.gserviceaccount.com`. The node reaches the bucket with the HMAC key, so the key's service account is the one that needs the role.
- `--soft-delete-duration=0` turns off soft delete, which would otherwise keep deleted shares for 7 days ([no backups](#operational-rule-no-backups)). Keep object versioning off (the default) for the same reason.
- Then pass the bucket and the key to `ace node new`:
  ```sh
  --state-store "s3://BUCKET/node-1?endpoint=https://storage.googleapis.com&region=auto" \
  --s3-access-key-id <access ID> --s3-secret-access-key <secret>
  ```
  The CLI keeps the URL and the key in Secret Manager; the services read the key as `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`.
- Memorystore (`redis://`) and Cloud SQL (`postgres://`) work too. On a private IP they are reachable only through the VPC: the deploy script then gives both services Direct VPC egress (`private-ranges-only`).
- Every redeploy of the Maintainer briefly runs two Maintainers on the store ([`deployment.md`](./deployment.md#runtimes)).

## Operational rule: no backups

Forward security of PQ secrets depends on old shares actually going away. Anyone who holds a retained old copy of the store can read the old shares.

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

"State loss" covers anything that makes the store unreadable: a deleted volume, a wiped database, a new empty bucket.

| Lost | When | Effect |
|---|---|---|
| anything | routine restart | None. The store is persistent. |
| epoch seed | during an epoch change | The node can no longer decrypt the shares dealt to it, so it acknowledges none and receives no share in this attempt. Its own dealings (from their own seeds) are unaffected. The protocol tolerates this (`n ≥ t + 2f`). Its key can't be replaced within the same attempt, so it sits out until the next one. |
| epoch seed | otherwise | This epoch's key can't be replaced (clients use the key for the current epoch change), so the node can't open PQ request envelopes until the next epoch change. It generates a fresh seed and registers a new key at the next epoch-change attempt. |
| share | after resharing | The node **sits out until the next resharing**. It stays in the committee, receives a fresh share at the next epoch change, and counts as one of the `f` tolerated faults until then. Operators may trigger an early epoch change to shorten the gap. |
| whole store, on more than `n − (t + f)` nodes in the same epoch | — | The PQ secret is lost. |

There is no share-recovery protocol by design. Recovering from peers or from on-chain backups would weaken forward security.

If the worker can't open the store at startup (a malformed URL, a backend that wasn't compiled in, an unreachable server), it refuses to start. An entry it can't parse fails the requests and protocol steps that read it, and is logged. To recover from a corrupt store, point `--state-store` at an empty location, or wipe the old one, and accept the sit-out above.
