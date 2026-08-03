"""
VULN-PYTHON-APP
Ứng dụng Flask CỐ Ý chứa lỗ hổng để test công cụ scan (SAST/DAST/SCA).
KHÔNG deploy ra môi trường thật / internet công cộng.

Mỗi lỗi được đánh dấu: [OWASP-xxx] / [CWE-xxx]
"""

import os
import sqlite3
import hashlib
import pickle
import base64

import yaml
import requests
from flask import Flask, request, render_template_string, jsonify, redirect
from lxml import etree

app = Flask(__name__)

# [OWASP-A02:2021 Cryptographic Failures] - secret key hardcode trong source
app.config['SECRET_KEY'] = 'hardcoded-flask-secret-key-2024'

# [OWASP-A05:2021 Security Misconfiguration] - chạy debug=True ở production
# Flask debug mode bật Werkzeug interactive debugger -> RCE nếu attacker kích hoạt được lỗi 500
DEBUG_MODE = True

DB_PATH = "vuln.db"


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
    # [CWE-798] Hardcoded credential dùng để seed dữ liệu
    hashed = hashlib.md5("admin123".encode()).hexdigest()  # [OWASP-A02] MD5 - thuật toán băm yếu
    conn.execute("INSERT OR IGNORE INTO users (id, username, password, role) VALUES (1, 'admin', ?, 'admin')", (hashed,))
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# [OWASP-A03:2021 Injection] - SQL Injection (dùng % string formatting thay vì parameterized query)
# ---------------------------------------------------------------------------
@app.route("/api/user")
def get_user():
    username = request.args.get("username", "")
    conn = sqlite3.connect(DB_PATH)
    # VULNERABLE: ghép chuỗi trực tiếp, không dùng "?" placeholder
    query = "SELECT id, username, role FROM users WHERE username = '%s'" % username
    cur = conn.execute(query)
    rows = cur.fetchall()
    conn.close()
    return jsonify(rows)


# ---------------------------------------------------------------------------
# [OWASP-A03:2021 Injection] - Command Injection
# ---------------------------------------------------------------------------
@app.route("/api/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULNERABLE: os.system với input người dùng chưa sanitize
    result = os.system("ping -c 1 %s" % host)
    return jsonify({"exit_code": result})


# ---------------------------------------------------------------------------
# [CWE-1336 / OWASP-A03:2021] Server-Side Template Injection (SSTI)
# Lỗi kinh điển của Flask/Jinja2 khi render_template_string() với input người dùng
# ---------------------------------------------------------------------------
@app.route("/api/greet")
def greet():
    name = request.args.get("name", "guest")
    # VULNERABLE: input người dùng được đưa thẳng vào template string rồi render
    # -> attacker có thể gửi {{7*7}} hoặc payload SSTI để RCE
    template = "<h1>Hello, " + name + "!</h1>"
    return render_template_string(template)


# ---------------------------------------------------------------------------
# [OWASP-A03:2021 Injection] - Code Injection (eval)
# ---------------------------------------------------------------------------
@app.route("/api/eval")
def eval_route():
    expr = request.args.get("expr", "1+1")
    try:
        # VULNERABLE: eval() trên input người dùng cho phép thực thi code Python bất kỳ
        result = eval(expr, {"__builtins__": __import__("builtins")})
        return jsonify({"result": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


# ---------------------------------------------------------------------------
# [OWASP-A08:2021 Software and Data Integrity Failures] - Insecure Deserialization
# pickle.loads() trên dữ liệu không tin cậy cho phép thực thi mã tuỳ ý (RCE)
# ---------------------------------------------------------------------------
@app.route("/api/preferences", methods=["POST"])
def preferences():
    data = request.form.get("data", "")
    try:
        decoded = base64.b64decode(data)
        prefs = pickle.loads(decoded)  # VULNERABLE SINK: RCE nếu payload chứa __reduce__ độc hại
        return jsonify({"ok": True, "prefs": str(prefs)})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


# ---------------------------------------------------------------------------
# [CVE-2020-14343 class] Insecure YAML deserialization
# yaml.load() không dùng SafeLoader cho phép thực thi mã Python tuỳ ý qua tag !!python/object
# ---------------------------------------------------------------------------
@app.route("/api/config", methods=["POST"])
def load_config():
    yaml_data = request.data.decode("utf-8")
    try:
        config = yaml.load(yaml_data, Loader=yaml.Loader)  # VULNERABLE: nên dùng yaml.safe_load()
        return jsonify({"config": str(config)})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


# ---------------------------------------------------------------------------
# [CWE-611] XXE - lxml parser không tắt resolve_entities
# ---------------------------------------------------------------------------
@app.route("/api/xxe", methods=["POST"])
def xxe():
    xml_data = request.data
    try:
        # VULNERABLE: resolve_entities=True (mặc định một số version) cho phép external entity
        parser = etree.XMLParser(resolve_entities=True, no_network=False)
        tree = etree.fromstring(xml_data, parser=parser)
        result = etree.tostring(tree).decode()
        return jsonify({"parsed": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


# ---------------------------------------------------------------------------
# [OWASP-A10:2021] SSRF
# ---------------------------------------------------------------------------
@app.route("/api/fetch-url")
def fetch_url():
    url = request.args.get("url")
    try:
        # VULNERABLE: gọi thẳng URL người dùng nhập, không allowlist domain đích
        resp = requests.get(url, timeout=5)
        return resp.text
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# [OWASP-A01:2021 Broken Access Control] + Path Traversal (CWE-22)
# ---------------------------------------------------------------------------
@app.route("/api/download")
def download():
    filename = request.args.get("file", "readme.txt")
    # VULNERABLE: không kiểm tra path traversal (../../etc/passwd)
    filepath = os.path.join("files", filename)
    try:
        with open(filepath, "r") as f:
            return f.read()
    except Exception as e:
        return jsonify({"error": str(e)}), 400


# ---------------------------------------------------------------------------
# [OWASP-A01:2021 Broken Access Control] - route admin không kiểm tra quyền
# ---------------------------------------------------------------------------
@app.route("/api/admin/users")
def admin_users():
    conn = sqlite3.connect(DB_PATH)
    # Thiếu kiểm tra role admin trước khi trả toàn bộ dữ liệu (kể cả password hash)
    rows = conn.execute("SELECT * FROM users").fetchall()
    conn.close()
    return jsonify(rows)


# ---------------------------------------------------------------------------
# [OWASP-A05:2021 Security Misconfiguration] - lộ thông tin debug/env
# ---------------------------------------------------------------------------
@app.route("/api/debug")
def debug_info():
    return jsonify({
        "env": dict(os.environ),   # leaks toàn bộ biến môi trường (secrets, keys...)
        "cwd": os.getcwd(),
        "secret_key": app.config['SECRET_KEY'],
    })


# Open redirect - [CWE-601]
@app.route("/api/redirect")
def open_redirect():
    target = request.args.get("url", "/")
    # VULNERABLE: redirect thẳng theo tham số người dùng, không kiểm tra whitelist domain
    return redirect(target)


if __name__ == "__main__":
    init_db()
    # [OWASP-A05] host='0.0.0.0' + debug=True trong production - Werkzeug debugger có thể bị RCE
    app.run(host="0.0.0.0", port=5000, debug=DEBUG_MODE)
