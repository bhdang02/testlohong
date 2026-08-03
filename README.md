# Vuln Python App (Flask)

Ứng dụng Python **cố ý chứa lỗ hổng** — bổ sung thêm hệ sinh thái pip/PyPI để
đa dạng hoá bộ test so với vuln-test-app (Node.js), vuln-java-app (Java),
vuln-k8s-manifests (K8s YAML) đã có trước đó.

> ⚠️ CẢNH BÁO: Chỉ chạy trong môi trường cô lập. Không deploy production / public internet.

## 1. Build & chạy

```bash
cd vuln-python-app
docker build -t vuln-python-app:latest .
docker run --rm -p 5000:5000 vuln-python-app:latest
```

Hoặc chạy trực tiếp (không Docker):
```bash
pip install -r requirements.txt --break-system-packages
python app.py
```

## 2. Danh sách lỗ hổng

### CVE trong dependency (SCA) — `requirements.txt`

| Package | Version | CVE / vấn đề |
|---|---|---|
| Flask | 0.12.2 | CVE-2018-1000656 — DoS qua JSON không giới hạn kích thước |
| Jinja2 | 2.10 | CVE-2019-10906 và các lớp lỗi liên quan SSTI |
| PyYAML | 5.1 | CVE-2020-1747 / CVE-2020-14343 — `yaml.load()` không an toàn |
| requests | 2.19.1 | CVE-2018-18074 — lộ Authorization header khi redirect cross-domain |
| Werkzeug | 0.14.1 | CVE-2019-14806 và liên quan tới debug console |
| Pillow | 6.2.0 | CVE-2020-11538, CVE-2020-5313 — DoS/RCE khi xử lý ảnh |
| lxml | 4.2.5 | Liên quan CVE-2021-43818, XXE nếu cấu hình sai |
| pycrypto | 2.6.1 | CVE-2013-7459 — dự án ngừng phát triển, không còn được vá |
| urllib3 | 1.24.1 | CVE-2019-11324 — verify certificate không đúng trong 1 số trường hợp |

### Lỗi trong code (`app.py`)

| Lỗ hổng | Endpoint | Danh mục |
|---|---|---|
| SQL Injection | `GET /api/user?username=` | A03:2021 |
| Command Injection | `GET /api/ping?host=` | A03:2021 |
| Code Injection via `eval()` | `GET /api/eval?expr=` | A03:2021 |
| **SSTI (Server-Side Template Injection)** | `GET /api/greet?name=` | CWE-1336 / A03:2021 |
| Insecure Deserialization (`pickle.loads`) | `POST /api/preferences` | A08:2021 |
| Insecure YAML load (`yaml.load` không SafeLoader) | `POST /api/config` | A08:2021 |
| XXE (lxml) | `POST /api/xxe` | CWE-611 |
| SSRF | `GET /api/fetch-url?url=` | A10:2021 |
| Path Traversal | `GET /api/download?file=` | CWE-22 / A01:2021 |
| Broken Access Control | `GET /api/admin/users` | A01:2021 |
| Info Disclosure (env, secret key) | `GET /api/debug` | A05:2021 |
| Open Redirect | `GET /api/redirect?url=` | CWE-601 |
| Flask debug=True + host 0.0.0.0 | `app.py` cuối file | A05:2021 |
| Hardcoded secret key + MD5 password | `app.py` đầu file | A02:2021 / CWE-798 |

## 3. Ví dụ test nhanh (sau khi chạy container)

```bash
# SQL Injection
curl "http://localhost:5000/api/user?username=admin' OR '1'='1"

# SSTI — payload kinh điển 7*7
curl "http://localhost:5000/api/greet?name={{7*7}}"

# Path Traversal
curl "http://localhost:5000/api/download?file=../../../../etc/passwd"

# Command Injection
curl "http://localhost:5000/api/ping?host=127.0.0.1;whoami"
```

## 4. Đẩy lên Git để scan qua link

```bash
cd vuln-python-app
git init
git add .
git commit -m "Intentionally vulnerable Python/Flask app for scanner validation"
git branch -M main
git remote add origin https://github.com/<your-username>/<repo-name>.git
git push -u origin main
```

Sau đó trỏ phần mềm scan của bạn tới URL repo (scan qua git link) — công cụ dạng
SAST/SCA thường hỗ trợ trỏ trực tiếp tới repo Git (vd Semgrep, Snyk, Trivy repo mode):

```bash
trivy repo https://github.com/<your-username>/<repo-name>.git
```
