#!/bin/sh
set -e

echo 'Waiting for database and running migrations...'
attempt=1
max_attempts=30
until python /app/migrate.py; do
    if [ "$attempt" -ge "$max_attempts" ]; then
        echo "Migrations failed after $max_attempts attempts" >&2
        exit 1
    fi
    echo "Database not ready (attempt $attempt/$max_attempts), retrying in 5s..."
    sleep 5
    attempt=$((attempt + 1))
done

exec "$@"
