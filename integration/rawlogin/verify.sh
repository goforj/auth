#!/bin/sh
# Exercise the two real PostgreSQL adapters and the existing GORM MySQL path.
set -eu
cd "$(dirname "$0")/../.."
export GOWORK=off
./integration/rawlogin/check-core.sh
pg=
mysql=
# cleanup stops only the disposable servers created for this run.
cleanup() {
    if [ -n "$pg" ]; then docker stop "$pg" >/dev/null; fi
    if [ -n "$mysql" ]; then docker stop "$mysql" >/dev/null; fi
}
trap cleanup EXIT
password=$(openssl rand -hex 20)
export POSTGRES_PASSWORD="$password" MYSQL_ROOT_PASSWORD="$password"
pg=$(docker run -d --rm -p 127.0.0.1::5432 -e POSTGRES_USER=auth -e POSTGRES_PASSWORD -e POSTGRES_DB=auth_sessions_test postgres:16)
mysql=$(docker run -d --rm -p 127.0.0.1::3306 -e MYSQL_ROOT_PASSWORD -e MYSQL_DATABASE=auth_sessions_test mysql:8.4)
tries=0
until docker exec "$pg" pg_isready -h 127.0.0.1 -U auth -d auth_sessions_test >/dev/null 2>&1 &&
    docker exec "$mysql" sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysqladmin ping -h 127.0.0.1' >/dev/null 2>&1; do
    tries=$((tries+1))
    if [ "$tries" -ge 75 ]; then echo "database startup timeout" >&2; exit 1; fi
    sleep 1
done
export SQLSESSIONS_POSTGRES_DSN="host=127.0.0.1 port=$(docker port "$pg" 5432/tcp | cut -d: -f2) user=auth password=$password dbname=auth_sessions_test sslmode=disable TimeZone=Asia/Kolkata"
export SQLSESSIONS_MYSQL_DSN="root:$password@tcp(127.0.0.1:$(docker port "$mysql" 3306/tcp | cut -d: -f2))/auth_sessions_test?parseTime=true&loc=UTC&time_zone=%27%2B00%3A00%27"
for module in integration/rawlogin integration/sqlsessions; do
    go -C "$module" vet ./...
    go -C "$module" test -race -count=1 ./...
done
