"""
Live HTTP DAST & Penetration Testing Probe Runner for Aegis Palace.
Boots an isolated live Django WSGI server on 127.0.0.1:8765 and executes real HTTP
requests covering all 5 DAST scenarios & 4 PenTest scenarios, writing HTML + JSON reports.
"""
from __future__ import annotations

from datetime import datetime, timezone
import http.cookiejar
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, Request, build_opener


BASE_DIR = Path(__file__).resolve().parent.parent
HOST = "127.0.0.1"
PORT = 8765
BASE_URL = f"http://{HOST}:{PORT}"


def wait_for_port(host: str, port: int, timeout: float = 15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.25)
    return False


def make_client():
    cj = http.cookiejar.CookieJar()
    return build_opener(HTTPCookieProcessor(cj)), cj


def get_csrf(opener, url: str) -> tuple[str, int, dict[str, str], str]:
    req = Request(url, method="GET")
    with opener.open(req, timeout=5) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        headers = {k: v for k, v in resp.headers.items()}
        m = re.search(r'name="csrfmiddlewaretoken"\s+value="([^"]+)"', body)
        return (m.group(1) if m else ""), resp.status, headers, body


def post_form(opener, url: str, data: dict[str, str], referer: str | None = None) -> tuple[int, str, dict[str, str]]:
    encoded = urlencode(data).encode("utf-8")
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if referer:
        headers["Referer"] = referer
    req = Request(url, data=encoded, headers=headers, method="POST")
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace"), dict(resp.headers)
    except HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace"), dict(err.headers)


def http_json(url: str, payload: dict | None = None, token: str | None = None, method: str = "GET") -> tuple[int, str]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with build_opener().open(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def run_probes() -> list[dict]:
    results: list[dict] = []

    def record(test_id: str, category: str, target: str, expected: str, actual: str, passed: bool):
        results.append(
            {
                "id": test_id,
                "category": category,
                "target": target,
                "expected": expected,
                "actual": actual,
                "status": "PASS" if passed else "FAIL",
            }
        )

    # 1. Security Headers & CSP on Home
    op, _ = make_client()
    _, st, hdrs, _ = get_csrf(op, f"{BASE_URL}/")
    has_csp = "Content-Security-Policy" in hdrs and hdrs.get("X-Frame-Options") == "DENY" and hdrs.get("X-Content-Type-Options") == "nosniff"
    record("DAST-01", "Security Headers & CSP", "GET /", "HTTP 200 + CSP + DENY + nosniff", f"HTTP {st}, CSP={'Content-Security-Policy' in hdrs}", st == 200 and has_csp)

    # 2. SQL Injection Probe on Login
    op_sqli, _ = make_client()
    csrf, _, _, _ = get_csrf(op_sqli, f"{BASE_URL}/auth/login/")
    st_sqli, body_sqli, _ = post_form(
        op_sqli,
        f"{BASE_URL}/auth/login/",
        {"csrfmiddlewaretoken": csrf, "username": "' OR '1'='1", "password": "' OR '1'='1"},
        referer=f"{BASE_URL}/auth/login/",
    )
    sqli_blocked = st_sqli == 200 and "تسجيل الدخول" in body_sqli
    record("DAST-02", "SQL Injection (Auth)", "POST /auth/login/", "Rejected login, no auth session", f"HTTP {st_sqli}, AuthBypass={not sqli_blocked}", sqli_blocked)

    # 3. CSRF Protection Enforcement
    op_csrf, _ = make_client()
    st_csrf, _, _ = post_form(op_csrf, f"{BASE_URL}/auth/login/", {"username": "admin_aegis", "password": "wrong"})
    record("DAST-03", "CSRF Protection", "POST /auth/login/ (no token)", "HTTP 403 Forbidden", f"HTTP {st_csrf}", st_csrf == 403)

    # 4. Broken Access Control / Privilege Escalation (Receptionist -> /soc/)
    op_rec, _ = make_client()
    csrf_rec, _, _, _ = get_csrf(op_rec, f"{BASE_URL}/auth/login/")
    post_form(
        op_rec,
        f"{BASE_URL}/auth/login/",
        {"csrfmiddlewaretoken": csrf_rec, "username": "reception_1", "password": "Aegis@Rec2026!"},
        referer=f"{BASE_URL}/auth/login/",
    )
    try:
        with op_rec.open(Request(f"{BASE_URL}/soc/"), timeout=5) as r:
            soc_st = r.status
    except HTTPError as err:
        soc_st = err.code
    record("DAST-04", "Broken Access Control (RBAC)", "GET /soc/ as reception_1", "HTTP 403 Forbidden", f"HTTP {soc_st}", soc_st == 403)

    # 5. JWT Issuance & Token Manipulation Detection
    st_tok, body_tok = http_json(
        f"{BASE_URL}/api/v1/auth/token/",
        {"username": "guest_vip", "password": "Guest@Pass2026!"},
        method="POST",
    )
    access = json.loads(body_tok).get("access", "") if st_tok == 200 else ""
    tampered = access[:-5] + "ZZZZZ" if access else "invalid.jwt.token"
    st_tamp, _ = http_json(f"{BASE_URL}/api/v1/rooms/", token=tampered, method="GET")
    record("DAST-05", "JWT Token Manipulation", "GET /api/v1/rooms/ (tampered JWT)", "HTTP 401 Unauthorized", f"HTTP {st_tamp}", st_tok == 200 and st_tamp == 401)

    # 6. IDOR Protection (guest_vip accessing guest_2's profile/bookings)
    st_idor, _ = http_json(f"{BASE_URL}/api/v1/users/1/profile/", token=access, method="GET")
    record("PENTEST-01", "IDOR Protection (Proxy)", "GET /api/v1/users/1/profile/ as guest_vip", "HTTP 403 Forbidden", f"HTTP {st_idor}", st_idor == 403)

    # 7. Payment Tampering (Client price=1.00)
    st_pay_tamp, body_pt = http_json(
        f"{BASE_URL}/api/v1/bookings/",
        {"room_id": 1, "check_in_date": "2026-12-10", "check_out_date": "2026-12-12", "price": "1.00"},
        token=access,
        method="POST",
    )
    record("PENTEST-02", "Payment Price Tampering", "POST /api/v1/bookings/ (price=1.00)", "HTTP 400 Blocked + Alert", f"HTTP {st_pay_tamp}", st_pay_tamp == 400 and "tampering" in body_pt.lower())

    # 8. SSRF Whitelist Guard (Admin/SOC token -> 169.254.169.254)
    _, sec_tok_body = http_json(
        f"{BASE_URL}/api/v1/auth/token/",
        {"username": "sec_officer", "password": "Aegis@Sec2026!"},
        method="POST",
    )
    sec_access = json.loads(sec_tok_body).get("access", "")
    st_ssrf, body_ssrf = http_json(
        f"{BASE_URL}/api/v1/security/ssrf-check/",
        {"url": "http://169.254.169.254/latest/meta-data/"},
        token=sec_access,
        method="POST",
    )
    record("PENTEST-03", "SSRF Metadata Guard", "POST /api/v1/security/ssrf-check/", "HTTP 400 Blocked", f"HTTP {st_ssrf}", st_ssrf == 400 and "blocked" in body_ssrf.lower())

    # 9. Fail-Secure SQLi/Fuzzing on Frontdesk Check-In (fetch post-login CSRF token)
    csrf_fd, _, _, _ = get_csrf(op_rec, f"{BASE_URL}/frontdesk/")
    st_fuzz, _, _ = post_form(
        op_rec,
        f"{BASE_URL}/frontdesk/",
        {"csrfmiddlewaretoken": csrf_fd, "action": "check_in", "booking_id": "1 OR 1=1"},
        referer=f"{BASE_URL}/frontdesk/",
    )
    record("PENTEST-04", "Fail-Secure Input Fuzzing", "POST /frontdesk/ (booking_id='1 OR 1=1')", "Handled safely (no HTTP 500)", f"HTTP {st_fuzz}", st_fuzz in (200, 302))

    return results


def write_reports(results: list[dict]) -> None:
    out_dir = BASE_DIR / "docs" / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).isoformat()
    passed = sum(1 for r in results if r["status"] == "PASS")
    summary = {"generated_at": ts, "target": BASE_URL, "total": len(results), "passed": passed, "results": results}

    (out_dir / "live_dast_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    rows = "\n".join(
        f"<tr><td>{r['id']}</td><td>{r['category']}</td><td><code>{r['target']}</code></td>"
        f"<td>{r['expected']}</td><td>{r['actual']}</td>"
        f"<td style='font-weight:bold;color:{'#10b981' if r['status']=='PASS' else '#ef4444'}'>{r['status']}</td></tr>"
        for r in results
    )
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Aegis Palace — Live HTTP DAST &amp; PenTest Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 36px; color: #0f172a; }}
  h1 {{ color: #0f172a; border-bottom: 3px solid #d4af37; padding-bottom: 8px; }}
  .meta {{ background: #f8fafc; border: 1px solid #cbd5e1; padding: 14px; border-radius: 8px; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 10px; text-align: left; }}
  th {{ background: #0f172a; color: #f8fafc; }}
  tr:nth-child(even) {{ background: #f8fafc; }}
</style>
</head>
<body>
  <h1>Aegis Palace — Live HTTP DAST &amp; Penetration Testing Report</h1>
  <div class="meta">
    <strong>Generated At (UTC):</strong> {ts}<br>
    <strong>Target Live Server:</strong> {BASE_URL}<br>
    <strong>Summary:</strong> {passed} / {len(results)} Live HTTP Security Probes Passed
  </div>
  <table>
    <thead>
      <tr><th>ID</th><th>Category</th><th>Target Endpoint</th><th>Expected Defense</th><th>Observed Output</th><th>Result</th></tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</body>
</html>"""
    (out_dir / "live_dast_report.html").write_text(html, encoding="utf-8")
    print(f"Live DAST report written: {passed}/{len(results)} PASSED -> {out_dir / 'live_dast_report.html'}")


def main() -> int:
    py = sys.executable
    proc = subprocess.Popen(
        [py, "manage.py", "runserver", f"{HOST}:{PORT}", "--noreload"],
        cwd=str(BASE_DIR),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        if not wait_for_port(HOST, PORT):
            print("Failed to start live Django server for DAST probes.")
            return 1
        results = run_probes()
        write_reports(results)
        return 0 if all(r["status"] == "PASS" for r in results) else 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
