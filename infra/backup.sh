#!/bin/sh
# Back up or restore the database and the stored archives, on the server itself:
#
#   infra/backup.sh save    /var/backups/supplyguard/2026-12-25
#   infra/backup.sh restore /var/backups/supplyguard/2026-12-25
#
# Set COMPOSE_FILE and COMPOSE_PROJECT_NAME as for docker compose itself. Restoring replaces
# all current data. Backups contain the uploaded source code: store them accordingly.
set -eu

action=${1:-}
folder=${2:-}
if [ -z "$folder" ]; then
  echo "usage: $0 save|restore FOLDER" >&2
  exit 2
fi

case $action in
  save)
    umask 077
    mkdir -p "$folder"
    docker compose exec -T postgres pg_dump -U supplyguard -d supplyguard -Fc > "$folder/database.dump"
    docker compose exec -T api tar -C /data/storage --exclude=./incoming -cf - . > "$folder/storage.tar"
    echo "Saved to $folder"
    ;;
  restore)
    for file in database.dump storage.tar; do
      [ -s "$folder/$file" ] || { echo "$folder/$file is missing" >&2; exit 1; }
    done
    docker compose stop worker web
    docker compose exec -T api tar -C /data/storage -xf - < "$folder/storage.tar"
    docker compose stop api
    docker compose exec -T postgres pg_restore -U supplyguard -d supplyguard \
      --clean --if-exists --no-owner --single-transaction < "$folder/database.dump"
    docker compose up -d
    echo "Restored from $folder"
    ;;
  *)
    echo "usage: $0 save|restore FOLDER" >&2
    exit 2
    ;;
esac
