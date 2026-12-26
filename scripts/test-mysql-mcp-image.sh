#!/usr/bin/env bash
# Tests a mysql-mcp image (docker/mysql-mcp/Dockerfile): first-start setup of
# component_mcp_guard, the mysql_mcp tool pack and the MYSQL_MCP_* account and settings,
# and that they survive a restart; on an image with component_mcp (26.10), the MCP endpoint
# enabled with MYSQL_MCP_HTTP_TOKEN.
#
# Usage: scripts/test-mysql-mcp-image.sh <image>
#   e.g. scripts/test-mysql-mcp-image.sh mysql-mcp-smoke:9.7
#   READY_TIMEOUT=<seconds> (default 240): how long a container may take to accept connections.
# Requires Docker. bash 3.2+.
set -u

IMAGE=${1:?image, e.g. mysql-mcp-smoke:9.7}
CNAME=mysql-mcp-image-test-$$
CNAME_PLAIN=$CNAME-plain
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s  -- %s\n' "$1" "$2"; }
TMPF=$(mktemp)
chmod 644 "$TMPF" # copied into containers, where mysqld (user mysql) must read it
CNAME_HTTP=$CNAME-http
cleanup() { docker rm -f -v "$CNAME" "$CNAME_PLAIN" "$CNAME_PLAIN-2" "$CNAME_HTTP" >/dev/null 2>&1; rm -f "$TMPF"; }
trap cleanup EXIT
expect() {
	if printf '%s\n' "$2" | grep -Eq -- "$3"; then ok "$1"; else bad "$1" "got: $(printf '%s' "$2" | head -c 300)"; fi
}

# as CONTAINER USER PASS SQL
# PORT: the server's port (default 3306).
as() { docker exec -i "$1" mysql --default-character-set=utf8mb4 -h127.0.0.1 -P"${PORT:-3306}" -u"$2" -p"$3" -N --batch -e "$4" 2>&1 | grep -v "Using a password"; }
health() { docker exec "$1" /usr/local/bin/mysql-mcp-healthcheck >/dev/null 2>&1; echo "rc=$?"; }
READY_TIMEOUT=${READY_TIMEOUT:-240}
case $READY_TIMEOUT in '' | *[!0-9]* | 0*) echo "READY_TIMEOUT must be a positive number of seconds" >&2; exit 1 ;; esac
wait_ready() {
	local end=$((SECONDS + READY_TIMEOUT))
	while [ "$SECONDS" -lt "$end" ]; do
		docker exec "$1" mysql -h127.0.0.1 -P"${PORT:-3306}" -uroot -p"$2" -e 'select 1' >/dev/null 2>&1 && return 0
		# A container that has stopped will not become ready: report it now, not at the timeout.
		[ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ] || return 1
		sleep 2
	done
	return 1
}
# not_ready CONTAINER: why a container did not become ready, for a FAIL line: its state, exit
# code and the end of its log (the log is kept in the output, as the container is removed).
not_ready() {
	local state
	state=$(docker inspect -f '{{.State.Status}}, exit code {{.State.ExitCode}}' "$1" 2>/dev/null || echo "no such container")
	printf 'not ready (waited up to %ss; container %s); last log lines:\n%s' "$READY_TIMEOUT" "$state" \
		"$(docker logs --tail 15 "$1" 2>&1 | sed 's/^/        /')"
}

echo "== $IMAGE"
# A database name with _ and a password with quotes check the init script's quoting.
docker run -d --name "$CNAME" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_DATABASE=app_db \
	-e MYSQL_MCP_USER=mcp -e "MYSQL_MCP_PASSWORD=it's\"a\\pass" \
	-e MYSQL_MCP_ALLOWED_SCHEMAS=app_db -e MYSQL_MCP_MAX_EXECUTION_TIME_MS=5000 "$IMAGE" >/dev/null || exit 1
wait_ready "$CNAME" testpass || { echo "server did not start: $(not_ready "$CNAME")"; exit 1; }
root() { as "$CNAME" root testpass "$1"; }
mcp() { as "$CNAME" mcp "it's\"a\\pass" "$1"; }
echo "   server: $(root 'select version()')"

expect "init script ran without errors" "$(docker logs "$CNAME" 2>&1 | grep -E 'mysql-mcp:|ERROR' | tr '\n' ' ')" "mysql-mcp: creating MCP account mcp"
expect "no init errors" "$(docker logs "$CNAME" 2>&1 | grep -c '\[ERROR\] \[Entrypoint\]')" "^0$"
expect "component_mcp_guard installed" "$(root "SELECT component_urn FROM mysql.component")" "component_mcp_guard"
expect "mysql_mcp tool pack installed" "$(root "CALL mysql_mcp.version()")" "^[0-9]+\.[0-9]+\.[0-9]+$"
expect "root has MCP_ADMIN" "$(root "SHOW GRANTS FOR root@'%'")" "MCP_ADMIN"
expect "settings persisted" "$(root "SELECT CONCAT_WS(',', @@mcp.allowed_schemas, @@mcp.max_execution_time_ms, @@mcp.read_only)")" "^app_db,5000,1$"
expect "MCP account grants" "$(root "SHOW GRANTS FOR mcp@'%'" | tr '\n' ' ')" "MCP_USER.*SELECT, SHOW VIEW ON \`app[\\]+_db\`.*EXECUTE ON \`mysql_mcp\`" # --batch doubles the backslash
root "CREATE TABLE app_db.t (i INT); INSERT INTO app_db.t VALUES (1), (2)" >/dev/null
expect "MCP account reads its database" "$(mcp "SELECT COUNT(*) FROM app_db.t")" "^2$"
expect "MCP account uses the tool pack" "$(mcp "CALL mysql_mcp.list_tables('app_db')")" "^t"
expect "MCP account gets the time limit" "$(mcp "SELECT @@max_execution_time")" "^5000$"
expect "guard applies to the MCP account" "$(mcp "SELECT * FROM app_db.t FOR UPDATE")" "ERROR 1290 .*mcp.read_only"
expect "root can change mcp.* settings" "$(root "SET GLOBAL mcp.read_only = ON")" "^$"

docker restart "$CNAME" >/dev/null && wait_ready "$CNAME" testpass
expect "after restart: guard loaded, settings kept" "$(root "SELECT CONCAT_WS(',', @@mcp.allowed_schemas, @@mcp.max_execution_time_ms)")" "^app_db,5000$"
expect "after restart: setup not run again" "$(docker logs "$CNAME" 2>&1 | grep -c 'mysql-mcp: installing component_mcp_guard')" "^1$"

expect "healthy once setup is done" "$(health "$CNAME")" "rc=0"
# With failed-login locking on root, probes must not lock it (they do not log in as root).
root "ALTER USER root@'%' FAILED_LOGIN_ATTEMPTS 2 PASSWORD_LOCK_TIME 1" >/dev/null
health "$CNAME" >/dev/null; health "$CNAME" >/dev/null; health "$CNAME" >/dev/null
expect "health probes do not lock root" "$(root "SELECT 1")" "^1$"
root "ALTER USER root@'%' FAILED_LOGIN_ATTEMPTS 0 PASSWORD_LOCK_TIME 0" >/dev/null

# Without MYSQL_MCP_* settings: component and tool pack only. This server's port comes from
# the [server] group of an option file (as with a mounted my.cnf), which the health check
# must apply as mysqld does.
PORT=3308
docker create --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass "$IMAGE" >/dev/null
printf '[server]\nport=3308\n' >"$TMPF"
docker cp "$TMPF" "$CNAME_PLAIN:/etc/mysql/conf.d/port.cnf" >/dev/null
docker start "$CNAME_PLAIN" >/dev/null
if wait_ready "$CNAME_PLAIN" testpass; then
	expect "health check reads the port from an option file" "$(health "$CNAME_PLAIN")" "rc=0"
	expect "plain: component and tool pack" "$(as "$CNAME_PLAIN" root testpass "SELECT COUNT(*) FROM mysql.component WHERE component_urn LIKE '%mcp_guard'; CALL mysql_mcp.version()" | tr '\n' ' ')" "^1 [0-9]+\.[0-9]+\.[0-9]+ $"
	expect "plain: default settings" "$(as "$CNAME_PLAIN" root testpass "SELECT CONCAT_WS(',', @@mcp.enabled, @@mcp.read_only, IFNULL(@@mcp.allowed_schemas, ''))")" "^1,1,$"
	expect "plain: no MCP account" "$(as "$CNAME_PLAIN" root testpass "SELECT COUNT(*) FROM mysql.user WHERE user = 'mcp'")" "^0$"
	PLAIN_READY=1
else
	bad "plain container" "$(not_ready "$CNAME_PLAIN")"
	PLAIN_READY=0
fi
unset PORT
# The MYSQL_MCP_* checks apply only before initialization: an initialized volume starts with
# settings the checks would refuse (an earlier image accepted more names).
docker stop "$CNAME_PLAIN" >/dev/null
if [ "$PLAIN_READY" = 0 ]; then
	# Its volume was never initialized, so this check cannot run (it would fail the first-start checks).
	bad "initialized volume starts with settings the first-start checks would refuse" "not run: needs the plain container's initialized volume"
else
	docker run -d --name "$CNAME_PLAIN-2" --volumes-from "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass \
		-e "MYSQL_MCP_USER=mcp account" -e MYSQL_MCP_PASSWORD=x "$IMAGE" >/dev/null
	if wait_ready "$CNAME_PLAIN-2" testpass; then
		ok "initialized volume starts with settings the first-start checks would refuse"
	else
		bad "initialized volume starts with settings the first-start checks would refuse" "$(not_ready "$CNAME_PLAIN-2")"
	fi
fi
docker rm -f -v "$CNAME_PLAIN-2" "$CNAME_PLAIN" >/dev/null 2>&1

# MYSQL_MCP_USER = MYSQL_USER (or the user in MYSQL_USER_FILE) is refused before the data
# directory is initialized (the official entrypoint would create that account with all
# privileges on MYSQL_DATABASE).
# exit_code CONTAINER: its exit code once it stops, or "timeout" after 60 s.
exit_code() {
	for _ in $(seq 1 60); do
		case "$(docker inspect -f '{{.State.Status}}' "$1" 2>/dev/null)" in
		running | restarting | created | paused) sleep 1 ;;
		'') break ;;
		*) docker inspect -f '{{.State.ExitCode}}' "$1"; return ;;
		esac
	done
	echo timeout
}
refused() { # LABEL [MESSAGE]: CNAME_PLAIN must have stopped with MESSAGE, uninitialized
	expect "$1 is refused at start" "rc=$(exit_code "$CNAME_PLAIN") $(docker logs "$CNAME_PLAIN" 2>&1 | grep -cF "${2:-MYSQL_MCP_USER must differ from MYSQL_USER}")" "^rc=[1-9][0-9]* 1$"
	expect "$1: nothing initialized" "$(docker logs "$CNAME_PLAIN" 2>&1 | grep -c 'Initializing database files')" "^0$"
	docker rm -f -v "$CNAME_PLAIN" >/dev/null 2>&1
}
docker run -d --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_DATABASE=app \
	-e MYSQL_USER=app -e MYSQL_PASSWORD=apppass -e MYSQL_MCP_USER=app -e MYSQL_MCP_PASSWORD=x "$IMAGE" >/dev/null
refused "MYSQL_MCP_USER = MYSQL_USER"
docker create --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_DATABASE=app \
	-e MYSQL_USER_FILE=/run/app-user -e MYSQL_PASSWORD=apppass -e MYSQL_MCP_USER=app -e MYSQL_MCP_PASSWORD=x "$IMAGE" >/dev/null
printf 'app' >"$TMPF"
docker cp "$TMPF" "$CNAME_PLAIN:/run/app-user" >/dev/null
docker start "$CNAME_PLAIN" >/dev/null
refused "MYSQL_MCP_USER = the user in MYSQL_USER_FILE"
# The official entrypoint puts MYSQL_USER into SQL unescaped: app\q would create appq.
docker run -d --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_DATABASE=app \
	-e 'MYSQL_USER=app\q' -e MYSQL_PASSWORD=apppass -e MYSQL_MCP_USER=appq -e MYSQL_MCP_PASSWORD=x "$IMAGE" >/dev/null
refused "MYSQL_USER with a backslash" "MYSQL_USER contains a backslash or quote"
docker run -d --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_DATABASE=app \
	-e 'MYSQL_USER= app ' -e MYSQL_PASSWORD=apppass -e MYSQL_MCP_USER=app -e MYSQL_MCP_PASSWORD=x "$IMAGE" >/dev/null
refused "MYSQL_USER with surrounding spaces" "MYSQL_USER starts or ends with whitespace"
docker run -d --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass -e "MYSQL_MCP_USER=mcp'x" -e MYSQL_MCP_PASSWORD=x "$IMAGE" >/dev/null
refused "MYSQL_MCP_USER that is not a plain name" "MYSQL_MCP_USER must be 1-32 characters"

# NO_BACKSLASH_ESCAPES: the password with a backslash still works as configured. This
# server also runs on another port, which the health check must follow.
PORT=3307
docker run -d --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_MCP_USER=mcp \
	-e 'MYSQL_MCP_PASSWORD=a\b'"'"'c' -e 'MYSQL_MCP_ALLOWED_SCHEMAS=x\y' "$IMAGE" --sql-mode=NO_BACKSLASH_ESCAPES --port=3307 >/dev/null
if wait_ready "$CNAME_PLAIN" testpass; then
	expect "health check follows --port" "$(health "$CNAME_PLAIN")" "rc=0"
	expect "NO_BACKSLASH_ESCAPES: MCP account logs in with its password" "$(as "$CNAME_PLAIN" mcp 'a\b'"'"'c' "SELECT CURRENT_USER()")" "^mcp@%$"
	expect "NO_BACKSLASH_ESCAPES: settings keep the backslash" "$(as "$CNAME_PLAIN" root testpass "SELECT @@mcp.allowed_schemas")" '^x\\?\\y$'
else
	bad "NO_BACKSLASH_ESCAPES container" "$(not_ready "$CNAME_PLAIN")"
fi
unset PORT
docker rm -f -v "$CNAME_PLAIN" >/dev/null 2>&1

# component_mcp: MYSQL_MCP_HTTP_TOKEN enables the MCP endpoint (26.10 image), on 0.0.0.0 with
# TLS from the server's own certificate, the token mapped to MYSQL_MCP_USER.
TOKEN=mysql-mcp-image-test-token-0123456789abcdef
CALL='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_query","arguments":{"sql":"SELECT CURRENT_USER() AS u"}}}'
# https_call URL TOKEN [docker run args]: one call; prints the body, then the HTTP status.
https_call() { docker run --rm ${3:-} curlimages/curl:8.11.1 -sk -m 20 -w '\n%{http_code}' -X POST "$1" \
	-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
	-H "Authorization: Bearer $2" -d "$CALL"; }
if docker run --rm --entrypoint test "$IMAGE" -f /usr/lib64/mysql/plugin/component_mcp.so; then
	docker run -d --name "$CNAME_HTTP" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_MCP_USER=mcp \
		-e MYSQL_MCP_PASSWORD=pw -e MYSQL_MCP_HTTP_TOKEN="$TOKEN" "$IMAGE" >/dev/null
	if wait_ready "$CNAME_HTTP" testpass; then
		http_root() { as "$CNAME_HTTP" root testpass "$1"; }
		LOCAL=https://127.0.0.1:33480/mcp
		expect "endpoint: component_mcp installed" "$(http_root "SELECT component_urn FROM mysql.component" | tr '\n' ' ')" "component_mcp_guard file://component_mcp "
		expect "endpoint: only the token's SHA-256 is stored" "$(http_root "SELECT token_sha256 = SHA2('$TOKEN', 256), account FROM mysql.mcp_tokens" | tr '\t' ' ')" "^1 mcp@%$"
		expect "endpoint: settings persisted" "$(http_root "SELECT CONCAT_WS(',', @@mcp_http.port, @@mcp_http.bind_address, @@mcp_http.ssl_cert)")" "^33480,0.0.0.0,/var/lib/mysql/server-cert.pem$"
		expect "endpoint: an HTTPS call runs as MYSQL_MCP_USER" "$(https_call "$LOCAL" "$TOKEN" "--network container:$CNAME_HTTP" | tr -d '\n')" 'u\\":\\"mcp@%\\".*"isError":false.*200$'
		expect "endpoint: a wrong token gets 401" "$(https_call "$LOCAL" "wrong-$TOKEN" "--network container:$CNAME_HTTP" | tail -1)" "^401$"
		IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CNAME_HTTP")
		expect "endpoint: reachable from another container" "$(https_call "https://$IP:33480/mcp" "$TOKEN" | tail -1)" "^200$"
		expect "endpoint: no plain HTTP on the TLS port" "$(docker run --rm --network "container:$CNAME_HTTP" curlimages/curl:8.11.1 -s -m 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:33480/mcp -d '{}' || true)" "^(000|400)$"
		docker restart "$CNAME_HTTP" >/dev/null && wait_ready "$CNAME_HTTP" testpass
		expect "endpoint: serves again after a restart" "$(https_call "$LOCAL" "$TOKEN" "--network container:$CNAME_HTTP" | tail -1)" "^200$"
		expect "endpoint: setup not run again" "$(docker logs "$CNAME_HTTP" 2>&1 | grep -c 'installing component_mcp (MCP endpoint)')" "^1$"
	else
		bad "endpoint container" "$(not_ready "$CNAME_HTTP")"
	fi
	docker rm -f -v "$CNAME_HTTP" >/dev/null 2>&1
	docker run -d --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_MCP_USER=mcp -e MYSQL_MCP_PASSWORD=x \
		-e MYSQL_MCP_HTTP_TOKEN=short "$IMAGE" >/dev/null
	refused "a short MYSQL_MCP_HTTP_TOKEN" "MYSQL_MCP_HTTP_TOKEN must be at least 32 characters"
	docker run -d --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_MCP_HTTP_TOKEN="$TOKEN" "$IMAGE" >/dev/null
	refused "MYSQL_MCP_HTTP_TOKEN without MYSQL_MCP_USER" "MYSQL_MCP_HTTP_TOKEN needs MYSQL_MCP_USER"
	docker run -d --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_MCP_USER=mcp -e MYSQL_MCP_PASSWORD=x \
		-e MYSQL_MCP_HTTP_TOKEN="$TOKEN" -e MYSQL_MCP_HTTP_SSL_CERT=/certs/missing.pem \
		-e MYSQL_MCP_HTTP_SSL_KEY=/certs/missing-key.pem "$IMAGE" >/dev/null
	refused "a certificate file that does not exist" "/certs/missing.pem is not a file mysqld (user mysql) can read"
	docker run -d --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_MCP_USER=mcp -e MYSQL_MCP_PASSWORD=x \
		-e MYSQL_MCP_HTTP_TOKEN="$TOKEN" -e MYSQL_MCP_HTTP_SSL_CERT=/etc -e MYSQL_MCP_HTTP_SSL_KEY=/etc "$IMAGE" >/dev/null
	refused "a certificate path that is a directory" "/etc is not a file mysqld (user mysql) can read"
else
	docker run -d --name "$CNAME_PLAIN" -e MYSQL_ROOT_PASSWORD=testpass -e MYSQL_MCP_USER=mcp -e MYSQL_MCP_PASSWORD=x \
		-e MYSQL_MCP_HTTP_TOKEN="$TOKEN" "$IMAGE" >/dev/null
	refused "MYSQL_MCP_HTTP_TOKEN on an image without component_mcp" "this image has no component_mcp"
fi

echo "== $IMAGE: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
