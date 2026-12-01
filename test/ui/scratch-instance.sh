#!/bin/bash
# Creates and starts a throwaway ngmym with its own nginx, without root, for
# the browser walkthroughs. Several can run side by side (the cluster
# walkthrough uses two).
#
#   scratch-instance.sh start <dir> <index>   fresh instance in <dir>, ports from <index>
#   scratch-instance.sh stop  <dir>           stop it (data stays)
#   scratch-instance.sh run   <dir>           start it again with its data
#
# Ports of instance <index> (0, 1, ...): ngmym 28081+100i, nginx probe 28082+100i,
# HTTP 28080+100i, HTTPS 28043+100i. The setup token is in <dir>/ngmym.log.
set -eu
NGMYM="${NGMYM:-$(cd "$(dirname "$0")/../.." && pwd)/bin/ngmym}"
NGINX="${NGINX:-/usr/sbin/nginx}"
cmd="$1"; dir="$2"

stop() {
  if [ -f "$dir/pid" ]; then
    kill "$(cat "$dir/pid")" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$(cat "$dir/pid")" 2>/dev/null || break; sleep 0.2; done
    rm -f "$dir/pid"
  fi
}
run() {
  port=$(sed -n 's/^listen: 127.0.0.1://p' "$dir/ngmym.yaml")
  # exec, so that the recorded pid is ngmym itself and "stop" reaches it.
  (cd "$dir" && exec "$NGMYM" serve --config "$dir/ngmym.yaml") >> "$dir/ngmym.log" 2>&1 &
  echo $! > "$dir/pid"
  for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$port/healthz" >/dev/null && return 0; sleep 0.5; done
  echo "ngmym in $dir did not start; see $dir/ngmym.log" >&2; exit 1
}

case "$cmd" in
stop) stop ;;
run) stop; run ;;
start)
  i="$3"; base=$((28000 + 100 * i))
  stop
  rm -rf "$dir"; mkdir -p "$dir/tmp" "$dir/run"
  dir="$(cd "$dir" && pwd)"
  mod=""; stream=""
  if [ -f /usr/lib/nginx/modules/ngx_stream_module.so ]; then
    mod="load_module /usr/lib/nginx/modules/ngx_stream_module.so;"
    stream="stream { include $dir/ngmym/live/stream.conf; }"
  fi
  cat > "$dir/nginx.conf" <<CONF
$mod
daemon off;
pid $dir/nginx.pid;
error_log $dir/error.log info;
events {}
http {
    access_log off;
    client_body_temp_path $dir/tmp/body;
    proxy_temp_path $dir/tmp/proxy;
    fastcgi_temp_path $dir/tmp/fcgi;
    uwsgi_temp_path $dir/tmp/uwsgi;
    scgi_temp_path $dir/tmp/scgi;
    include $dir/ngmym/live/http.conf;
}
$stream
CONF
  ng="[$NGINX, -c, $dir/nginx.conf, -p, $dir, -e, $dir/error.log]"
  cat > "$dir/ngmym.yaml" <<CONF
data_dir: $dir/data
run_dir: $dir/run
listen: 127.0.0.1:$((base + 81))
nginx:
  bin: $NGINX
  conf_dir: $dir/ngmym
  probe_addr: 127.0.0.1:$((base + 82))
  http_port: $((base + 80))
  https_port: $((base + 43))
  error_log: $dir/error.log
  log_dir: $dir
  cache_dir: $dir/tmp/cache
  supervise: true
  streams: $([ -n "$stream" ] && echo true || echo false)
  start_cmd: $ng
  test_cmd: [$NGINX, -t, -c, $dir/nginx.conf, -p, $dir, -e, $dir/error.log]
  reload_cmd: [$NGINX, -s, reload, -c, $dir/nginx.conf, -p, $dir, -e, $dir/error.log]
CONF
  : > "$dir/ngmym.log"
  run
  echo "ngmym at http://127.0.0.1:$((base + 81)), nginx HTTP on $((base + 80)), token in $dir/ngmym.log"
  ;;
*) echo "usage: $0 start <dir> <index> | stop <dir> | run <dir>" >&2; exit 2 ;;
esac
