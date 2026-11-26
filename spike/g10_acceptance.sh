#!/usr/bin/env bash
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/gate_lib.sh"

GATE_NAME=G10
readonly LOOPBACK=127.0.0.1
readonly RATE_SLOW=1r/m
readonly RATE_FAST=1r/s
readonly T5_FILL_KEYS=400
readonly T5_MIN_ACCEPTED=256
readonly T5_EVICTION_MAX_S=50
readonly T5_REQUEST_TIMEOUT_S=3
readonly T7_REQUESTS=500
readonly T7_MAX_ERRORS=0
readonly T7_REQUEST_TIMEOUT_S=5
MODULE=
UPSTREAM=

g10_wait_up() {
  local i
  for ((i = 0; i < READY_ATTEMPTS; i++)); do
    kill -0 "$NGINX_PID" 2>/dev/null || return 1
    port_in_use "$1" && return 0
    sleep "$READY_STEP"
  done
  return 1
}

g10_start() {
  local dir=$1 port=$2
  wait_free_port "$port"
  "$NGINX" -c "$dir/nginx.conf" -p "$dir" -e "$dir/nginx.error.log" &
  NGINX_PID=$!
  g10_wait_up "$port" || gate_fail "Nginx do G10 não subiu em $LOOPBACK:$port"
}

g10_stop() {
  [[ -z ${NGINX_PID:-} ]] && return 0
  kill -TERM "$NGINX_PID" 2>/dev/null
  wait "$NGINX_PID" 2>/dev/null
  NGINX_PID=
}

g10_code() {
  curl -s -o /dev/null -w '%{http_code}' "$@"
}

g10_wait_code() {
  local deadline=$((SECONDS + $3)) code
  while (( SECONDS < deadline )); do
    code=$(g10_code "$1")
    [[ $code == "$2" ]] && return 0
    sleep 0.2
  done
  return 1
}

g10_js_module() {
  local path
  path=$("$NGINX" -V 2>&1 | tr ' ' '\n' | sed -n 's|^--modules-path=||p')
  [[ -n $path && -f $path/ngx_http_js_module.so ]] && printf '%s\n' "$path/ngx_http_js_module.so"
}

t1() {
  local dir port upstream=$UPSTREAM mapfile="$GATE_ROOT/nginx/maps/k2_prefix.conf" codes want
  dir=$GATE_TMP/t1
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    set_real_ip_from 127.0.0.1;
    real_ip_header X-Forwarded-For;
    include $mapfile;
    limit_req_zone \$k2key_safe zone=k2:1m rate=$RATE_SLOW;
    upstream app { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name k2;
        listen $LOOPBACK:$port;
        location / {
            limit_req zone=k2 nodelay;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF
  g10_start "$dir" "$port"
  codes=(
    "$(g10_code -H 'X-Forwarded-For: 10.0.10.5' "http://$LOOPBACK:$port/api")"
    "$(g10_code -H 'X-Forwarded-For: 10.0.10.5' "http://$LOOPBACK:$port/api")"
    "$(g10_code -H 'X-Forwarded-For: 10.0.10.6' "http://$LOOPBACK:$port/api")"
    "$(g10_code -H 'X-Forwarded-For: 10.0.10.7' "http://$LOOPBACK:$port/api")"
    "$(g10_code -H 'X-Forwarded-For: 10.0.11.5' "http://$LOOPBACK:$port/api")"
    "$(g10_code -H 'X-Forwarded-For: fd12:3456:789a:1::5' "http://$LOOPBACK:$port/api")"
    "$(g10_code -H 'X-Forwarded-For: fd12:3456:789a:1::9' "http://$LOOPBACK:$port/api")"
    "$(g10_code -H 'X-Forwarded-For: fd12:3456:789a:2::5' "http://$LOOPBACK:$port/api")"
    "$(g10_code -H 'X-Forwarded-For: ::1' "http://$LOOPBACK:$port/api")"
    "$(g10_code -H 'X-Forwarded-For: ::1' "http://$LOOPBACK:$port/api")"
  )
  g10_stop
  want="200 429 429 429 200 200 429 200 200 429"
  if [[ "${codes[*]}" == "$want" ]]; then
    T_RESULT="T1 PASS: K2 por mapa (\$k2key_safe): origens ${codes[*]} (esperado $want)"
    return 0
  fi
  T_RESULT="T1 FAIL: K2 por mapa: ${codes[*]} != esperado $want"
  return 1
}

t2() {
  local dir port upstream=$UPSTREAM code1 code2 code3
  dir=$GATE_TMP/t2
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    limit_req_zone \$cid zone=zc:1m rate=$RATE_SLOW;
    upstream app { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name fases;
        listen $LOOPBACK:$port;
        location = /auth {
            add_header X-Cid c1;
            return 200;
        }
        location / {
            auth_request /auth;
            auth_request_set \$cid \$upstream_http_x_cid;
            limit_req zone=zc nodelay;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF
  g10_start "$dir" "$port"
  code1=$(g10_code "http://$LOOPBACK:$port/api")
  code2=$(g10_code "http://$LOOPBACK:$port/api")
  code3=$(g10_code "http://$LOOPBACK:$port/api")
  g10_stop

  dir=$GATE_TMP/t2b
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    limit_req_zone \$arg_cid zone=zc:1m rate=$RATE_SLOW;
    upstream app { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name eager;
        listen $LOOPBACK:$port;
        location / {
            limit_req zone=zc nodelay;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF
  g10_start "$dir" "$port"
  e1=$(g10_code "http://$LOOPBACK:$port/api?cid=x")
  e2=$(g10_code "http://$LOOPBACK:$port/api?cid=x")
  g10_stop

  if [[ $code1 == 200 && $code2 == 200 && $code3 == 200 && $e1 == 200 && $e2 == 429 ]]; then
    T_RESULT="T2 PASS: auth_request_set vazio no PREACCESS (3x200, sem 429); chave ávida \$arg_cid limita ($e1→$e2)"
    return 0
  fi
  T_RESULT="T2 FAIL: auth_request_set $code1/$code2/$code3, chave ávida $e1/$e2 (esperado 200/200/200 e 200/429)"
  return 1
}

t3() {
  local dir port upstream=$UPSTREAM code1 code2 code3 za zb
  dir=$GATE_TMP/t3
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    limit_req_zone \$arg_a zone=A:1m rate=$RATE_SLOW;
    limit_req_zone \$arg_b zone=B:1m rate=$RATE_FAST;
    upstream app { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name e;
        listen $LOOPBACK:$port;
        location / {
            limit_req zone=A nodelay;
            limit_req zone=B nodelay;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF
  g10_start "$dir" "$port"
  code1=$(g10_code "http://$LOOPBACK:$port/api?a=x&b=x")
  code2=$(g10_code "http://$LOOPBACK:$port/api?a=x&b=y")
  code3=$(g10_code "http://$LOOPBACK:$port/api?a=y&b=x")
  za=$(grep -c 'by zone "A"' "$dir/nginx.error.log")
  zb=$(grep -c 'by zone "B"' "$dir/nginx.error.log")
  g10_stop

  if [[ $code1 == 200 && $code2 == 429 && $code3 == 429 && $za -ge 1 && $zb -ge 1 ]]; then
    T_RESULT="T3 PASS: E entre zonas (200/429/429), error.log nomeia A($za) e B($zb) recusando"
    return 0
  fi
  T_RESULT="T3 FAIL: $code1/$code2/$code3, error.log A=$za B=$zb (esperado 200/429/429 e A,B >=1)"
  return 1
}

t4() {
  local dir port upstream=$UPSTREAM p1 p2 c1 c2
  dir=$GATE_TMP/t4
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    limit_req_zone \$arg_k zone=z:1m rate=$RATE_SLOW;
    upstream app { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name ret;
        listen $LOOPBACK:$port;
        location / {
            return 200 "ok";
            limit_req zone=z nodelay;
        }
    }
}
EOF
  g10_start "$dir" "$port"
  r1=$(g10_code "http://$LOOPBACK:$port/api?k=x")
  r2=$(g10_code "http://$LOOPBACK:$port/api?k=x")
  g10_stop

  dir=$GATE_TMP/t4b
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    limit_req_zone \$arg_k zone=z:1m rate=$RATE_SLOW;
    upstream app { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name proxy;
        listen $LOOPBACK:$port;
        location / {
            limit_req zone=z nodelay;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF
  g10_start "$dir" "$port"
  p1=$(g10_code "http://$LOOPBACK:$port/api?k=x")
  p2=$(g10_code "http://$LOOPBACK:$port/api?k=x")
  g10_stop

  dir=$GATE_TMP/t4c
  mkdir -p "$dir"
  port=$(free_port)
  upstream2=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    limit_req_zone \$arg_k zone=front:1m rate=100000r/s;
    limit_req_zone \$arg_k zone=up:1m rate=$RATE_SLOW;
    upstream back { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name upstream;
        listen $LOOPBACK:$upstream2;
        location / {
            limit_req zone=up nodelay;
            proxy_pass http://back;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
    server {
        server_name front;
        listen $LOOPBACK:$port;
        location / {
            limit_req zone=front nodelay;
            proxy_pass http://$LOOPBACK:$upstream2;
        }
    }
}
EOF
  g10_start "$dir" "$port"
  c1=$(g10_code "http://$LOOPBACK:$port/api?k=x")
  c2=$(g10_code "http://$LOOPBACK:$port/api?k=x")
  zup=$(grep -c 'by zone "up"' "$dir/nginx.error.log")
  g10_stop

  if [[ $r1 == 200 && $r2 == 200 && $p1 == 200 && $p2 == 429 && $c1 == 200 && $c2 == 429 && $zup -ge 1 ]]; then
    T_RESULT="T4 PASS: return sem limite (200/200), proxy_pass limita (200/429), upstream próprio recusa ($zup por zona up)"
    return 0
  fi
  T_RESULT="T4 FAIL: return $r1/$r2, proxy $p1/$p2, upstream $c1/$c2 (up=$zup)"
  return 1
}

t5() {
  local dir port upstream=$UPSTREAM leg1 leg2 leg3 nodenum nodenum_delay burst c18 c64 c1m
  local fill_ok started finished elapsed eviction
  local probe=(g10_code --max-time "$T5_REQUEST_TIMEOUT_S")
  dir=$GATE_TMP/t5
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    limit_req_zone \$arg_k zone=z:32k rate=$RATE_SLOW;
    upstream app { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name cheia;
        listen $LOOPBACK:$port;
        location / {
            limit_req zone=z nodelay;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF
  g10_start "$dir" "$port"
  read -r started _ </proc/uptime
  leg1=$("${probe[@]}" "http://$LOOPBACK:$port/api?k=legit") || leg1=000
  leg2=$("${probe[@]}" "http://$LOOPBACK:$port/api?k=legit") || leg2=000
  fill_ok=$(timeout "$T5_EVICTION_MAX_S" "$PYTHON" - "$port" "$T5_FILL_KEYS" "$T5_REQUEST_TIMEOUT_S" <<'PY'
import http.client, sys, urllib.request

port, keys, timeout = map(int, sys.argv[1:])
accepted = 0
for i in range(keys):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api?k=fill{i}", timeout=timeout) as response:
            response.read()
            accepted += response.status == 200
    except (OSError, http.client.HTTPException):
        continue
print(accepted)
PY
  ) || fill_ok=0
  nodenum=$(grep -c 'could not allocate node' "$dir/nginx.error.log")
  leg3=$("${probe[@]}" "http://$LOOPBACK:$port/api?k=legit") || leg3=000
  read -r finished _ </proc/uptime
  elapsed=$(( ${finished%%.*} - ${started%%.*} ))
  eviction="balde $leg1→$leg2→$leg3; $fill_ok/$T5_FILL_KEYS chaves aceitas (mínimo $T5_MIN_ACCEPTED) em ${elapsed}s (<${T5_EVICTION_MAX_S}s)"
  g10_stop

  dir=$GATE_TMP/t5a
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_zone \$arg_k zone=z:32k rate=$RATE_FAST;
    upstream app { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name estouro;
        listen $LOOPBACK:$port;
        location / {
            limit_req zone=z burst=1;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF
  g10_start "$dir" "$port"
  burst=$("$PYTHON" - "$port" <<'PY'
import sys, concurrent.futures, urllib.request, urllib.error
from collections import Counter
port = int(sys.argv[1])
def pair(i):
    out = []
    for _ in range(2):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api?k=b{i}", timeout=8) as r:
                out.append(r.status)
        except urllib.error.HTTPError as e:
            out.append(e.code)
        except Exception:
            out.append(0)
    return out
with concurrent.futures.ThreadPoolExecutor(max_workers=300) as ex:
    rows = list(ex.map(pair, range(300)))
codes = [c for row in rows for c in row]
print(" ".join(f"{k}={v}" for k, v in sorted(Counter(codes).items())))
PY
)
  nodenum_delay=$(grep -c 'could not allocate node' "$dir/nginx.error.log")
  g10_stop

  c18=$(g10_capacity 300 "short0123456789" 32k)
  c64=$(g10_capacity 300 "longLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL" 32k)
  c1m=$(g10_capacity 10000 "short0123456789" 1m)

  if [[ $leg1 == 200 && $leg2 == 429 && $leg3 == 200 \
        && $fill_ok -ge $T5_MIN_ACCEPTED && $elapsed -lt $T5_EVICTION_MAX_S \
        && $nodenum -eq 0 && $nodenum_delay -eq 0 \
        && $c18 -gt $((c64 * 3 / 2)) \
        && $c1m -ge 7000 && $c1m -le 9200 ]]; then
    T_RESULT="T5 PASS: $eviction; alerta nó=0 rotação e 0 atraso ($burst); estados 18B=$c18 vs 64B=$c64; 1MiB=$c1m (~8,1 mil)"
    return 0
  fi
  T_RESULT="T5 FAIL: $eviction; alerta rotação=$nodenum atraso=$nodenum_delay ($burst); estados 18B=$c18 vs 64B=$c64; 1MiB=$c1m"
  return 1
}

g10_capacity() {
  local n=$1 prefix=$2 zone=$3 dir port
  dir=$GATE_TMP/cap_$(printf '%s' "$prefix" | cksum | cut -d' ' -f1)
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    limit_req_zone \$arg_k zone=z:$zone rate=$RATE_SLOW;
    upstream app { server 127.0.0.1:$UPSTREAM; keepalive 64; }
    keepalive_requests 20000;
    server {
        server_name cap;
        listen $LOOPBACK:$port;
        location / {
            limit_req zone=z nodelay;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF
  g10_start "$dir" "$port"
  "$PYTHON" - "$port" "$n" "$prefix" <<'PY'
import sys, http.client
port = int(sys.argv[1]); n = int(sys.argv[2]); prefix = sys.argv[3]

class Client:
    def __init__(self):
        self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    def code(self, i):
        for _ in range(3):
            try:
                self.conn.request("GET", "/api?k=%s%d" % (prefix, i))
                r = self.conn.getresponse()
                r.read()
                return r.status
            except Exception:
                try:
                    self.conn.close()
                except Exception:
                    pass
                self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        return 0

c = Client()
for i in range(n):
    c.code(i)
count = 0
for i in range(n - 1, -1, -1):
    if c.code(i) == 429:
        count += 1
    else:
        break
print(count)
PY
  g10_stop
}

t6() {
  local dir port upstream=$UPSTREAM code1 code2 code3
  dir=$GATE_TMP/t6
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    limit_req_zone \$arg_k zone=z:1m rate=$RATE_SLOW;
    upstream app { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name reload;
        listen $LOOPBACK:$port;
        location / {
            limit_req zone=z nodelay;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF
  g10_start "$dir" "$port"
  code1=$(g10_code "http://$LOOPBACK:$port/api?k=x")
  code2=$(g10_code "http://$LOOPBACK:$port/api?k=x")
  sed -i "s|rate=$RATE_SLOW|rate=$RATE_FAST|" "$dir/nginx.conf"
  "$NGINX" -c "$dir/nginx.conf" -p "$dir" -s reload
  code3=$(g10_code "http://$LOOPBACK:$port/api?k=x")
  g10_wait_code "http://$LOOPBACK:$port/api?k=x" 200 5 && refilled=1 || refilled=0
  g10_stop

  if [[ $code1 == 200 && $code2 == 429 && $code3 == 429 && $refilled == 1 ]]; then
    T_RESULT="T6 PASS: balde persiste no reload ($code1→$code2→$code3) e a nova taxa 1r/s volta a aceitar"
    return 0
  fi
  T_RESULT="T6 FAIL: $code1/$code2/$code3, refilled=$refilled (esperado 200/429/429 e refill)"
  return 1
}

t7() {
  local dir port upstream=$UPSTREAM pure js pure_rc=0 js_rc=0
  local pure_p95 pure_cpu pure_ok pure_errors js_p95 js_cpu js_ok js_errors metrics ratios
  dir=$GATE_TMP/t7
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    limit_req_zone \$binary_remote_addr zone=k1:1m rate=100000r/s;
    upstream app { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name puro;
        listen $LOOPBACK:$port;
        location / {
            limit_req zone=k1 burst=$T7_REQUESTS nodelay;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF
  g10_start "$dir" "$port"
  pure=$(g10_latency "$port") || pure_rc=$?
  g10_stop

  dir=$GATE_TMP/t7b
  mkdir -p "$dir"
  port=$(free_port)
  cat > "$dir/nginx.conf" <<EOF
load_module $MODULE;
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    js_import k from $GATE_TMP/trivial.js;
    js_set \$trivial k.trivial;
    limit_req_zone \$binary_remote_addr zone=k1:1m rate=100000r/s;
    upstream app { server 127.0.0.1:$upstream; keepalive 64; }
    server {
        server_name comnjs;
        listen $LOOPBACK:$port;
        location / {
            set \$testbed_key \$trivial;
            limit_req zone=k1 burst=$T7_REQUESTS nodelay;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF
  g10_start "$dir" "$port"
  js=$(g10_latency "$port") || js_rc=$?
  g10_stop

  read -r pure_p95 pure_cpu pure_ok pure_errors <<<"$pure"
  read -r js_p95 js_cpu js_ok js_errors <<<"$js"
  metrics="K1 puro [p95_ms=$pure_p95 cpu_worker_ms=$pure_cpu 200=$pure_ok erros=$pure_errors]; K1+njs [p95_ms=$js_p95 cpu_worker_ms=$js_cpu 200=$js_ok erros=$js_errors]"
  if (( pure_rc == 0 && js_rc == 0 )); then
    ratios=$(LC_ALL=C awk -v p1="$pure_p95" -v p2="$js_p95" -v c1="$pure_cpu" -v c2="$js_cpu" \
      'BEGIN { printf "p95=%.3fx CPU=%.3fx", p2 / p1, c2 / c1 }')
    T_RESULT="T7 PASS: $metrics; razões njs/puro (informativas): $ratios"
    return 0
  fi
  T_RESULT="T7 FAIL: medição inválida (máximo de erros: $T7_MAX_ERRORS por variante); $metrics"
  return 1
}

g10_latency() {
  local worker
  worker=$(pgrep -P "$NGINX_PID") || return 1
  "$PYTHON" - "$1" "$worker" "$T7_REQUESTS" "$T7_MAX_ERRORS" "$T7_REQUEST_TIMEOUT_S" <<'PY'
import http.client, math, sys, time, urllib.request

port, worker, requests, max_errors, timeout = map(int, sys.argv[1:])
url = f"http://127.0.0.1:{port}/api"

def cpu_ns():
    with open(f"/proc/{worker}/schedstat", encoding="ascii") as f:
        return int(f.read().split()[0])

start_cpu = cpu_ns()
lat = []
for _ in range(requests):
    start = time.perf_counter_ns()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            response.read()
            if response.status == 200:
                lat.append(time.perf_counter_ns() - start)
    except (OSError, http.client.HTTPException):
        continue

cpu_ms = (cpu_ns() - start_cpu) / 1e6
lat.sort()
ok = len(lat)
errors = requests - ok
p95_ms = lat[math.ceil(ok * 0.95) - 1] / 1e6 if ok else 0
print(f"{p95_ms:.6f} {cpu_ms:.6f} {ok} {errors}")
sys.exit(not (errors <= max_errors and p95_ms > 0 and cpu_ms > 0))
PY
}

main() {
  local upstream problems=() numbers=()
  trap gate_shutdown EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  gate_need go curl pgrep timeout "$NGINX" "$PYTHON"
  MODULE=$(g10_js_module)
  [[ -n $MODULE ]] || gate_fail "módulo njs (ngx_http_js_module.so) não encontrado"
  gate_build

  UPSTREAM=$(free_port) || gate_fail "sem porta livre para o alvo"
  "$GATE_TMP/bin/target" -addr "127.0.0.1:$UPSTREAM" >"$GATE_TMP/target.log" 2>&1 &
  TARGET_PID=$!
  for ((i = 0; i < READY_ATTEMPTS; i++)); do
    port_in_use "$UPSTREAM" && break
    sleep "$READY_STEP"
  done
  port_in_use "$UPSTREAM" || gate_fail "alvo Go não subiu em $LOOPBACK:$UPSTREAM"

  cat > "$GATE_TMP/trivial.js" <<'EOF'
function trivial(r) {
    return 'x';
}
export default { trivial };
EOF

  t1; [[ $? == 0 ]] || problems+=("$T_RESULT"); numbers+=("$T_RESULT")
  t2; [[ $? == 0 ]] || problems+=("$T_RESULT"); numbers+=("$T_RESULT")
  t3; [[ $? == 0 ]] || problems+=("$T_RESULT"); numbers+=("$T_RESULT")
  t4; [[ $? == 0 ]] || problems+=("$T_RESULT"); numbers+=("$T_RESULT")
  t5; [[ $? == 0 ]] || problems+=("$T_RESULT"); numbers+=("$T_RESULT")
  t6; [[ $? == 0 ]] || problems+=("$T_RESULT"); numbers+=("$T_RESULT")
  t7; [[ $? == 0 ]] || problems+=("$T_RESULT"); numbers+=("$T_RESULT")

  if (( ${#problems[@]} == 0 )); then gate_pass "$(gate_join "${numbers[@]}")"; fi
  gate_fail "$(gate_join "${problems[@]}")"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main
fi
