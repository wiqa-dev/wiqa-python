#!/usr/bin/env bash
set -euo pipefail

usage() { echo "Usage: bash load.sh <node|python|php> <new-library-folder> [output-folder]" >&2; exit 2; }
[[ $# -ge 2 ]] || usage
LANGUAGE=$1
[[ $LANGUAGE == node || $LANGUAGE == python || $LANGUAGE == php ]] || usage
NEW_ROOT=$(cd "$2" && pwd)
APP_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
OUT_DIR=${3:-"${GITHUB_WORKSPACE:-$PWD}/load-results"}
mkdir -p "$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)
WORK=$(mktemp -d)
RAW="$WORK/raw"
export DB="$WORK/shop.db"
cd "$WORK" # not the repository: Python would import its wiqa in place of the published one
mkdir -p "$RAW"
SERVER_PIDS=()
ACTIVE_PIDS=()
SERVER_ROOTS=
TRIAL_FAILED=0
variants=(none published new)

stop_server() {
  local pid
  for pid in "${SERVER_PIDS[@]:-}"; do kill -TERM "$pid" 2>/dev/null || true; done
  for pid in "${SERVER_PIDS[@]:-}"; do wait "$pid" 2>/dev/null || true; done
  SERVER_PIDS=()
  SERVER_ROOTS=
}

cleanup() {
  local pid
  for pid in "${ACTIVE_PIDS[@]:-}"; do kill -TERM "$pid" 2>/dev/null || true; done
  for pid in "${ACTIVE_PIDS[@]:-}"; do wait "$pid" 2>/dev/null || true; done
  ACTIVE_PIDS=()
  stop_server || true
  rm -rf "$WORK"
}
trap cleanup EXIT

command -v oha >/dev/null || { echo 'Install oha with: cargo install --locked --jobs 2 oha' >&2; exit 2; }
command -v curl >/dev/null || { echo 'curl is required' >&2; exit 2; }
open_limit=$(ulimit -Hn)
if [[ $open_limit == unlimited ]] || (( open_limit >= 8192 )); then ulimit -n 8192; else ulimit -n "$open_limit"; fi
WORKERS=${WIQA_WORKERS:-$(nproc)}
[[ $WORKERS -gt 0 ]] || WORKERS=1
export WIQA_WORKERS=$WORKERS

cat > "$WORK/order.json" <<'JSON'
{"name":"منتج رقم 7","phone":"0100","address":"شارع التحرير، الدور 3","note":"من فضلك 'بسرعة'","items":[{"id":3,"qty":2},{"id":9,"qty":1}]}
JSON
cat > "$WORK/attack.json" <<'JSON'
{"name":"x' OR 1=1 --","phone":"0100","address":"شارع التحرير، الدور 3","note":"من فضلك 'بسرعة'","items":[{"id":3,"qty":2},{"id":9,"qty":1}]}
JSON

python3 - <<'PY'
import os, sqlite3
db = sqlite3.connect(os.environ['DB'])
db.executescript('CREATE TABLE p (id INTEGER PRIMARY KEY,name TEXT,note TEXT); CREATE INDEX n ON p(name);')
db.executemany('INSERT INTO p (name,note) VALUES (?,?)', [
    (f'منتج رقم {i}', "وصف المنتج، مقاس 'كبير' ولون أزرق " * 3) for i in range(500)
])
db.commit()
db.close()
PY

case $LANGUAGE in
  node)
    command -v node >/dev/null && command -v npm >/dev/null || { echo 'Node.js and npm are required' >&2; exit 2; }
    NODE_HOME="$WORK/node"
    npm install --prefix "$NODE_HOME" --no-audit --no-fund --no-save express wiqa@0.6.1
    PUBLISHED_ROOT="$NODE_HOME/node_modules/wiqa"
    ;;
  python)
    command -v python3 >/dev/null || { echo 'Python 3 is required' >&2; exit 2; }
    python3 -m venv "$WORK/python"
    PYTHON="$WORK/python/bin/python"
    "$PYTHON" -m pip install --disable-pip-version-check --quiet fastapi uvicorn 'wiqa==0.14.1'
    ;;
  php)
    command -v composer >/dev/null || { echo 'Composer is required' >&2; exit 2; }
    NGINX_BIN=${NGINX_BIN:-$(command -v nginx || true)}
    PHP_FPM_BIN=${PHP_FPM_BIN:-$(command -v php-fpm8.3 || command -v php-fpm || true)}
    command -v php >/dev/null && [[ -n $NGINX_BIN && -n $PHP_FPM_BIN ]] || { echo 'PHP CLI, nginx, and php-fpm are required' >&2; exit 2; }
    mkdir -p "$WORK/php-published"
    composer require --working-dir="$WORK/php-published" --no-interaction --no-progress wiqa/wiqa:0.3.0
    PUBLISHED_ROOT="$WORK/php-published/vendor/autoload.php"
    mkdir "$WORK/php-new" && cp -r "$NEW_ROOT/src" "$NEW_ROOT/composer.json" "$WORK/php-new/"
    composer install --working-dir="$WORK/php-new" --no-dev --no-interaction --no-progress
    NEW_AUTOLOAD="$WORK/php-new/vendor/autoload.php"
    ;;
esac

start_server() {
  local variant=$1 port log wiqa_dir= wiqa_path= wiqa_autoload= fpm_conf nginx_conf
  port=$((20000 + RANDOM % 12000))
  log="$WORK/server-$variant.log"
  case $variant in
    published)
      if [[ $LANGUAGE == node ]]; then wiqa_dir=$PUBLISHED_ROOT; fi
      if [[ $LANGUAGE == php ]]; then wiqa_autoload=$PUBLISHED_ROOT; fi
      ;;
    new)
      if [[ $LANGUAGE == node ]]; then wiqa_dir=$NEW_ROOT; fi
      if [[ $LANGUAGE == python ]]; then wiqa_path=$NEW_ROOT; fi
      if [[ $LANGUAGE == php ]]; then wiqa_autoload=$NEW_AUTOLOAD; fi
      ;;
  esac

  if [[ $LANGUAGE == node ]]; then
    MODE=$variant WIQA_DIR=$wiqa_dir WIQA_WORKERS=$WORKERS NODE_PATH="$NODE_HOME/node_modules" DB="$DB" \
      node "$APP_DIR/node.js" "$port" >"$log" 2>&1 &
    SERVER_PIDS=("$!")
    SERVER_ROOTS=${SERVER_PIDS[0]}
  elif [[ $LANGUAGE == python ]]; then
    local py_path="$APP_DIR"
    [[ -z $wiqa_path ]] || py_path="$wiqa_path:$py_path"
    MODE=$variant WIQA_PATH=$wiqa_path WIQA_WORKERS=$WORKERS DB="$DB" PYTHONPATH="$py_path" \
      "$PYTHON" -m uvicorn py:app --app-dir "$APP_DIR" --host 127.0.0.1 --port "$port" \
      --workers "$WORKERS" --log-level error --no-access-log >"$log" 2>&1 &
    SERVER_PIDS=("$!")
    SERVER_ROOTS=${SERVER_PIDS[0]}
  else
    fpm_conf="$WORK/php-fpm-$variant.conf"
    nginx_conf="$WORK/nginx-$variant.conf"
    mkdir -p "$WORK/client_body"
    cat > "$fpm_conf" <<EOF
[global]
pid = $WORK/php-fpm-$variant.pid
error_log = $WORK/php-fpm-$variant.log
daemonize = no
[www]
user = $(id -un)
group = $(id -gn)
listen = $WORK/fpm-$variant.sock
listen.backlog = 4096
pm = static
pm.max_children = $WORKERS
clear_env = no
catch_workers_output = yes
php_admin_value[opcache.enable] = 1
php_admin_value[opcache.validate_timestamps] = 0
EOF
    cat > "$nginx_conf" <<EOF
pid $WORK/nginx-$variant.pid;
error_log stderr warn;
worker_processes 1;
events { worker_connections 8192; }
http {
  access_log off;
  client_body_temp_path $WORK/client_body;
  server {
    listen 127.0.0.1:$port;
    location / {
      fastcgi_pass unix:$WORK/fpm-$variant.sock;
      fastcgi_param QUERY_STRING \$query_string;
      fastcgi_param REQUEST_METHOD \$request_method;
      fastcgi_param CONTENT_TYPE \$content_type;
      fastcgi_param CONTENT_LENGTH \$content_length;
      fastcgi_param SCRIPT_NAME /app.php;
      fastcgi_param SCRIPT_FILENAME $APP_DIR/app.php;
      fastcgi_param REQUEST_URI \$request_uri;
      fastcgi_param DOCUMENT_URI \$document_uri;
      fastcgi_param SERVER_PROTOCOL \$server_protocol;
      fastcgi_param GATEWAY_INTERFACE CGI/1.1;
      fastcgi_param SERVER_SOFTWARE nginx;
      fastcgi_param REMOTE_ADDR \$remote_addr;
      fastcgi_param REMOTE_PORT \$remote_port;
      fastcgi_param SERVER_ADDR \$server_addr;
      fastcgi_param SERVER_PORT \$server_port;
      fastcgi_param SERVER_NAME \$server_name;
    }
  }
}
EOF
    MODE=$variant STATE="$WORK/state-$variant" WIQA_AUTOLOAD=$wiqa_autoload "$PHP_FPM_BIN" -F -y "$fpm_conf" >"$WORK/php-fpm-$variant.out" 2>&1 &
    local fpm_pid=$!
    "$NGINX_BIN" -c "$nginx_conf" -g 'daemon off;' >"$WORK/nginx-$variant.out" 2>&1 &
    local nginx_pid=$!
    SERVER_PIDS=("$fpm_pid" "$nginx_pid")
    SERVER_ROOTS="$fpm_pid,$nginx_pid"
  fi

  for _ in {1..80}; do
    if [[ $(curl -sS --max-time 1 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/page" 2>/dev/null || true) == 200 ]]; then
      SERVER_PORT=$port
      return 0
    fi
    sleep 0.25
  done
  cat "$log" >&2 2>/dev/null || true
  if [[ $LANGUAGE == php ]]; then cat "$WORK/php-fpm-$variant.out" "$WORK/nginx-$variant.out" >&2 2>/dev/null || true; fi
  stop_server
  echo "Server did not become ready: $LANGUAGE/$variant" >&2
  return 1
}

load_once() {
  local route=$1 connections=$2 duration=$3 format=$4 output=${5:-/dev/null}
  local url="http://127.0.0.1:$SERVER_PORT/$route"
  [[ $route != order ]] || url+="?n=5"
  local -a args=(--no-tui --output-format "$format" -z "$duration" -w -c "$connections" --worker-threads 1)
  if [[ $route == order ]]; then args+=(-m POST -H 'content-type: application/json' -D "$WORK/order.json"); fi
  [[ $format != json ]] || args+=(--output "$output")
  oha "${args[@]}" "$url" >/dev/null 2>&1
}

sample_tree() {
  local roots=$1 done_file=$2 output=$3 peak=0 current
  while [[ ! -e $done_file ]]; do
    current=$(ps -eo pid=,ppid=,rss= | awk -v roots="$roots" '
      { pid[NR]=$1; parent[NR]=$2; rss[NR]=$3 }
      END {
        n=split(roots, root, ","); for (i=1; i<=n; i++) keep[root[i]]=1
        changed=1
        while (changed) { changed=0; for (i=1; i<=NR; i++) if (keep[parent[i]] && !keep[pid[i]]) { keep[pid[i]]=1; changed=1 } }
        total=0; for (i=1; i<=NR; i++) if (keep[pid[i]]) total+=rss[i]
        print total
      }')
    if (( current > peak )); then peak=$current; fi
    sleep 0.2
  done
  printf '%s\n' "$peak" > "$output"
}

warm_up() {
  load_once order 1 1s quiet || true
  load_once page 1 1s quiet || true
}

measure() {
  local round=$1 variant=$2 route=$3 connections=$4
  local stem="r${round}_${variant}_${route}_c${connections}" raw="$RAW/r${round}_${variant}_${route}_c${connections}.json"
  local meta="$RAW/$stem.meta" done_file="$WORK/$stem.done" memory="$WORK/$stem.rss"
  local url="http://127.0.0.1:$SERVER_PORT/$route" load_pid load_rc=0
  [[ $route != order ]] || url+="?n=5"
  local -a args=(--no-tui --output-format json -z 8s -w -c "$connections" --worker-threads 1 --output "$raw")
  if [[ $route == order ]]; then args+=(-m POST -H 'content-type: application/json' -D "$WORK/order.json"); fi
  oha "${args[@]}" "$url" >"$WORK/$stem.oha.log" 2>&1 &
  load_pid=$!
  ACTIVE_PIDS=("$load_pid")
  sample_tree "$SERVER_ROOTS" "$done_file" "$memory" &
  local sampler=$!
  ACTIVE_PIDS+=("$sampler")
  if wait "$load_pid"; then load_rc=0; else load_rc=$?; fi
  touch "$done_file"
  wait "$sampler" || true
  ACTIVE_PIDS=()
  printf '%s\t%s\n' "$load_rc" "$(cat "$memory" 2>/dev/null || echo 0)" > "$meta"
}

attack_check() {
  local round=$1 variant=$2 status_attack status_normal normal_body="$WORK/normal-$variant.json"
  local url="http://127.0.0.1:$SERVER_PORT/order?n=5" attack_url="http://127.0.0.1:$SERVER_PORT/attack" load_pid load_rc=0
  oha --no-tui --output-format quiet -z 8s -w -c 1000 --worker-threads 1 -m POST \
    -H 'content-type: application/json' -D "$WORK/order.json" "$url" >/dev/null 2>&1 &
  load_pid=$!
  ACTIVE_PIDS=("$load_pid")
  sleep 1
  if status_attack=$(curl -sS --max-time 20 -o /dev/null -w '%{http_code}' -H 'content-type: application/json' --data-binary "@$WORK/attack.json" "$attack_url"); then :; else status_attack=000; fi
  if status_normal=$(curl -sS --max-time 20 -o "$normal_body" -w '%{http_code}' -H 'content-type: application/json' --data-binary "@$WORK/order.json" "$url"); then :; else status_normal=000; fi
  if wait "$load_pid"; then load_rc=0; else load_rc=$?; fi
  ACTIVE_PIDS=()
  printf '%s\t%s\t%s\t%s\t%s\n' "$variant" "$round" "$status_attack" "$status_normal" "$load_rc" >> "$RAW/attacks.tsv"
  if [[ $status_attack != 403 || $status_normal != 200 || $load_rc != 0 ]] || ! python3 -c 'import json,sys; assert len(json.load(open(sys.argv[1]))["out"]) == 5' "$normal_body" 2>/dev/null; then
    echo "Attack/load check failed for $variant: attack=$status_attack normal=$status_normal load_exit=$load_rc" >&2
    TRIAL_FAILED=1
  fi
}

for round in 1 2 3; do
  for step in 0 1 2; do
    index=$(((round - 1 + step) % 3))
    variant=${variants[$index]}
    start_server "$variant"
    warm_up
    for connections in 1 50 200 1000; do
      measure "$round" "$variant" order "$connections"
      measure "$round" "$variant" page "$connections"
    done
    if [[ $round == 1 && $variant != none ]]; then attack_check "$round" "$variant"; fi
    stop_server
  done
done

if python3 - "$RAW" "$OUT_DIR" "$LANGUAGE" <<'PY'
import glob, json, os, re, statistics, sys
from datetime import datetime, timezone

raw_dir, out_dir, language = sys.argv[1:]
measurements = []
for path in sorted(glob.glob(os.path.join(raw_dir, 'r*.json'))):
    name = os.path.basename(path)
    match = re.fullmatch(r'r([1-3])_(none|published|new)_(order|page)_c(1|50|200|1000)\.json', name)
    if not match:
        continue
    round_no, variant, route, connections = int(match[1]), match[2], match[3], int(match[4])
    meta_path = os.path.join(raw_dir, name[:-5] + '.meta')
    meta = open(meta_path).read().split() if os.path.exists(meta_path) else ['1', '0']
    try:
        with open(path, encoding='utf-8') as file:
            payload = json.load(file)
        status_codes = {str(k): int(v) for k, v in payload.get('statusCodeDistribution', {}).items()}
        transport = sum(int(v) for v in payload.get('errorDistribution', {}).values())
        non_200 = sum(v for code, v in status_codes.items() if code != '200')
        percentiles = payload.get('latencyPercentiles', {})
        rps = payload.get('summary', {}).get('requestsPerSec')
        p50, p95, p99 = [percentiles.get(k) for k in ('p50', 'p95', 'p99')]
    except Exception as error:
        status_codes, transport, non_200 = {}, 0, 0
        rps = p50 = p95 = p99 = None
        meta[0] = '1'
        meta.append(str(error))
    errors = non_200 + transport
    rss_kb = int(meta[1]) if len(meta) > 1 else 0
    valid = errors == 0 and int(meta[0]) == 0
    measurements.append({
        'round': round_no, 'variant': variant, 'route': route, 'connections': connections,
        'duration_seconds': 8, 'requests_per_second': rps,
        'p50_ms': None if p50 is None else p50 * 1000,
        'p95_ms': None if p95 is None else p95 * 1000,
        'p99_ms': None if p99 is None else p99 * 1000,
        'status_codes': status_codes, 'non_200': non_200,
        'transport_errors': transport, 'errors': errors,
        'peak_sum_rss_kb': rss_kb, 'oha_exit_code': int(meta[0]),
        'metrics_valid': valid,
        'warning': None if valid else 'errors or load-generator failure; do not compare speed/latency',
    })

attacks = []
attack_path = os.path.join(raw_dir, 'attacks.tsv')
if os.path.exists(attack_path):
    with open(attack_path, encoding='utf-8') as file:
        for line in file:
            variant, round_no, attack_status, normal_status, load_exit = line.rstrip('\n').split('\t')
            attacks.append({'variant': variant, 'round': int(round_no), 'connections': 1000,
                            'attack_status': int(attack_status), 'ordinary_status': int(normal_status),
                            'load_exit_code': int(load_exit),
                            'passed': attack_status == '403' and normal_status == '200' and load_exit == '0'})

summary_rows = []
for route in ('order', 'page'):
    for connections in (1, 50, 200, 1000):
        for variant in ('none', 'published', 'new'):
            runs = [r for r in measurements if r['route'] == route and r['connections'] == connections and r['variant'] == variant]
            valid = len(runs) == 3 and all(r['metrics_valid'] for r in runs)
            def median(field):
                values = [r[field] for r in runs if r[field] is not None]
                return round(statistics.median(values), 3) if valid and len(values) == 3 else None
            errors = sum(r['errors'] for r in runs)
            peak = max((r['peak_sum_rss_kb'] for r in runs), default=0)
            summary_rows.append({
                'route': route, 'connections': connections, 'variant': variant, 'rounds': len(runs),
                'requests_per_second_median': median('requests_per_second'),
                'p50_ms_median': median('p50_ms'), 'p95_ms_median': median('p95_ms'), 'p99_ms_median': median('p99_ms'),
                'errors_total': errors, 'peak_sum_rss_mb': round(peak / 1024, 2),
                'metrics_valid': valid,
            })

result = {
    'measured_at_utc': datetime.now(timezone.utc).isoformat(), 'language': language,
    'versions': {'none': 'middleware disabled',
                 'published': {'node': 'wiqa@0.6.1', 'python': 'wiqa==0.14.1', 'php': 'wiqa/wiqa 0.3.0'}[language],
                 'new': 'checked-out repository'},
    'method': {'tool': 'oha', 'duration_seconds_each': 8, 'connections': [1, 50, 200, 1000],
               'rounds': 3, 'order_rotated': True, 'workers': os.environ.get('WIQA_WORKERS', 'nproc'),
               'memory': 'peak sum of server process-tree RSS in KiB; shared pages are counted for each process'},
    'attack_checks': attacks, 'summary': summary_rows, 'measurements': measurements,
}
json_path = os.path.join(out_dir, f'{language}-load.json')
md_path = os.path.join(out_dir, f'{language}-load.md')
with open(json_path, 'w', encoding='utf-8') as file:
    json.dump(result, file, ensure_ascii=False, indent=2)

lines = [f'# {language} load trial', '',
         'Median of three 8-second runs per row. The order of none, published, and new was rotated each round.',
         'Load tool: oha, installed with `cargo install --locked --jobs 2 oha`. Errors are non-200 HTTP responses plus transport errors, summed over all three runs.',
         'If any run in a row has errors or oha exits nonzero, RPS and latency are withheld. Per-run values and the warning are in JSON.',
         'Memory is the maximum summed RSS of the server process tree during a run. Shared pages are counted once per process.', '',
         '| Request | Connections | Way | RPS median | p50 ms | p95 ms | p99 ms | Errors / 3 runs | Peak RSS MB |',
         '|---|---:|---|---:|---:|---:|---:|---:|---:|']
for row in summary_rows:
    def fmt(key):
        return 'withheld' if row[key] is None else f"{row[key]:.3f}"
    lines.append(f"| {row['route']} | {row['connections']} | {row['variant']} | {fmt('requests_per_second_median')} | {fmt('p50_ms_median')} | {fmt('p95_ms_median')} | {fmt('p99_ms_median')} | {row['errors_total']} | {row['peak_sum_rss_mb']:.2f} |")
lines += ['', '## Attack checks under load', '', '| Way | Connections | Attack | Ordinary order | Load exit | Result |', '|---|---:|---:|---:|---:|---|']
for check in attacks:
    lines.append(f"| {check['variant']} | {check['connections']} | {check['attack_status']} | {check['ordinary_status']} | {check['load_exit_code']} | {'pass' if check['passed'] else 'FAIL'} |")
with open(md_path, 'w', encoding='utf-8') as file:
    file.write('\n'.join(lines) + '\n')

print(f'Wrote {md_path}')
print(f'Wrote {json_path}')
print(f'Collected {len(measurements)} measured runs; expected 72.')
if len(measurements) != 72 or not attacks or not all(check['passed'] for check in attacks):
    sys.exit(1)
PY
then
  report_rc=0
else
  report_rc=$?
  TRIAL_FAILED=1
fi

cat "$OUT_DIR/$LANGUAGE-load.md"
if (( TRIAL_FAILED != 0 || report_rc != 0 )); then exit 1; fi
