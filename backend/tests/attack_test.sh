#!/usr/bin/env bash
# Serangan nyata ke backend (tanpa mengetik manual). Pemakaian: bash tests/attack_test.sh [http://127.0.0.1:8000]
B=${1:-http://127.0.0.1:8000}/api; O='Origin: http://localhost:5173'; J='Content-Type: application/json'
req(){ printf '%-46s -> ' "$1"; curl -s -w ' [HTTP %{http_code}]\n' -H "$J" -H "$O" -d "$3" "$B/$2"; }
echo "== A. Login normal & false-positive =="
req "password salah biasa"                  login.php '{"username":"admin","password":"salah"}'
req "password berisi kutip (bukan serangan)" login.php '{"username":"admin","password":"'"' OR 1=1 --"'"}'
echo "== B. SQL Injection =="
req "tautologi di username"  login.php "{\"username\":\"admin' OR '1'='1\",\"password\":\"x\"}"
req "komentar --"            login.php "{\"username\":\"admin'--\",\"password\":\"x\"}"
req "UNION SELECT"           login.php '{"username":"x","password":"x","id":"1 UNION SELECT user,pass FROM users"}'
req "time-based"             login.php '{"username":"x","password":"x","id":"1; SELECT SLEEP(5)"}'
echo "== C. Brute force (akun operator) =="
for i in 1 2 3 4 5 6 7; do req "tebakan #$i" login.php '{"username":"operator","password":"tebak'$i'"}'; done
req "password BENAR setelah terkunci" login.php '{"username":"operator","password":"oper12345"}'
