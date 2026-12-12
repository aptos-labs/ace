#!/usr/bin/env bash
# Run the ace-state-store integration tests (Redis, Postgres, S3 via MinIO)
# against throwaway docker containers. Containers are removed on exit.
#
#   scripts/state-store-it.sh
#
# Requires docker. Uses host ports 56379 (redis), 55432 (postgres), 59000 (minio).
set -euo pipefail

cd "$(dirname "$0")/.."

PREFIX="ace-state-it-$$"
REDIS="$PREFIX-redis"
PG="$PREFIX-pg"
MINIO="$PREFIX-minio"

cleanup() { docker rm -f "$REDIS" "$PG" "$MINIO" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --rm --name "$REDIS" -p 56379:6379 redis:7-alpine \
    redis-server --appendonly yes >/dev/null
docker run -d --rm --name "$PG" -p 55432:5432 \
    -e POSTGRES_PASSWORD=postgres postgres:16-alpine >/dev/null
# MinIO treats each top-level directory under /data as a bucket.
docker run -d --rm --name "$MINIO" -p 59000:9000 \
    -e MINIO_ROOT_USER=minioadmin -e MINIO_ROOT_PASSWORD=minioadmin \
    --entrypoint sh minio/minio -c 'mkdir -p /data/ace-test && exec minio server /data' >/dev/null

echo "waiting for servers..."
for _ in $(seq 1 60); do
    if docker exec "$REDIS" redis-cli ping >/dev/null 2>&1 \
        && docker exec "$PG" pg_isready -U postgres >/dev/null 2>&1 \
        && curl -fsS http://127.0.0.1:59000/minio/health/ready >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

export ACE_TEST_REDIS_URL="redis://127.0.0.1:56379/0"
export ACE_TEST_POSTGRES_URL="postgres://postgres:postgres@127.0.0.1:55432/postgres"
export ACE_TEST_S3_URL="s3://ace-test/it?endpoint=http://127.0.0.1:59000&region=us-east-1"
export AWS_ACCESS_KEY_ID=minioadmin
export AWS_SECRET_ACCESS_KEY=minioadmin

cargo test -p ace-state-store --all-features --test backends -- --ignored "$@"
