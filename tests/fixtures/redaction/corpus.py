"""Synthetic secret corpus and benign corpus. No value here is real.

Provider-style keys are assembled from pieces so that repository secret scanners
do not report this file.
"""

C = "CANARY"  # every secret contains this, so leaks are easy to detect
B64 = "Q0FOQVJZc2VjcmV0MTIzNDU2"  # base64 of a synthetic value
_J = "".join

# (category, text, secret fragment that must not survive)
SINGLE_LINE: list[tuple[str, str, str]] = [
    ("connection-string", f"Server=db;Database=x;Password={C}pw1;", f"{C}pw1"),
    ("connection-string", f"Server=db;Pwd={{{C};x}};Encrypt=true", C),
    ("connection-string", f"Password={C} two words;Server=db", "two words"),
    ("connection-string", f"DefaultEndpointsProtocol=https;AccountName=a;AccountKey={C}abc+/==;x=1", C),
    ("connection-string", f"Endpoint=sb://n.example.invalid/;SharedAccessKey={C}k9=", C),
    ("connection-string", f"connection_string: Server=db User=a {C}tail", C),
    ("auth-header", f"Authorization: Basic {B64}", B64),
    ("auth-header", f"Authorization: Bearer {C}0123456789abcdef", C),
    ("auth-header", f'{{"Authorization": "Token {C}xyz"}}', C),
    ("auth-header", f"> proxy-authorization: {C}rawvalue99", C),
    ("auth-header", f"Cookie: session={C}; theme=dark", C),
    ("auth-header", f"sending bearer {C}12345678 to upstream", C),
    ("auth-header", f"x-api-key={C}k", C),
    ("jwt", "token eyJ" + f"hbGciOiJIUzI1NiJ9.eyJzdWIiOiJ{C}In0.sig{C}nature", C),
    ("jwt-bare", _J(["got ey", "JhbGciOiJub25lIn0.", "eyJ", C, ".x"]), C),
    ("cloud-key", _J(["key id AK", "IA", "CANARY0123456789"]), "CANARY0123456789"),
    ("cloud-key", f"aws_secret_access_key = {C}/7MDENG/bPxRfi", C),
    ("cloud-key", _J(["google AI", "za", "SyCANARY0123456789abcdefghijklmnop"]), "CANARY"),
    ("sas", f"https://a.blob.example.invalid/c?sv=2024&sig={C}%3D&se=1", C),
    ("sas", f"SharedAccessSignature sr=x&sig={C}abc&se=2", C),
    ("sas", f"GET /api/run?code={C}fnkey== 200", C),
    ("api-key", _J(["using s", "k-", "CANARYabcdefghij0123456789"]), "CANARY"),
    ("api-key", _J(["gh", "p_", "CANARYabcdefghijklmnopqrstuv0123"]), "CANARY"),
    ("api-key", _J(["gl", "pat-", "CANARYabcdefghij0123"]), "CANARY"),
    ("api-key", _J(["xo", "xb-", "1234567890-CANARYabcdef"]), "CANARY"),
    ("api-key", _J(["sk_", "live_", "CANARYabcdefghij0123"]), "CANARY"),
    ("json-field", f'{{"password": "{C}json"}}', C),
    ("json-field", f'{{"clientSecret":"{C}a b c","user":"u"}}', C),
    ("json-field", f'body={{\\"password\\": \\"{C}escaped\\"}}', C),
    ("json-field", f'{{"secret": {{"value": "{C}nested"}}}}', C),
    ("json-field", f"{{'api_key': '{C}pyrepr'}}", C),
    ("yaml-field", f"  password: {C}yaml", C),
    ("yaml-field", f"DB_PASSWORD: '{C} quoted spaces'", "quoted spaces"),
    ("quoted-spaces", f'password="two words {C}"', C),
    ("key-value", f"client_secret={C}&grant_type=x", C),
    ("key-value", f"ACCESS_TOKEN={C}env", C),
    ("key-value", f"passwd => {C}ruby", C),
    ("key-value", f"<Password>{C}xml</Password>", C),
    ("url-credentials", f"redis://user:{C}pw@host:6379/0", C),
    ("url-credentials", f"postgres://app:{C}p@ss@db:5432/x", C),
    ("url-credentials", f"mongodb://app:pa/{C}@db/x", C),
    ("url-credentials", f"git clone https://{C}tok@git.example.invalid/r", C),
    ("pem-body-alone", f"MIIE{C}9base64base64", C),
    ("command-args", f"helm upgrade web ./c --set db.password={C}set,replicas=2", f"{C}set"),
    ("command-args", f"app --password {C}flag --port 80", C),
    ("command-args", f"--set-string=auth.token={C}tok", C),
    ("event-message", f'Readiness probe failed: {{"error":"bad","token":"{C}evt"}}', C),
    ("obfuscation-ansi", f"pass\x1b[31mword={C}ansi", C),
    ("obfuscation-ansi", f"password=\x1b[1m{C}bold\x1b[0m", C),
    ("obfuscation-zero-width", f"pass\u200bword={C}zw", C),
    ("obfuscation-control", f"pass\x08word={C}bs", C),
    ("obfuscation-osc", f"pass\x1b]0;title\x07word={C}osc", C),
    # found by adversarial probing after the first corpus passed
    ("json-field", f'{{"Authorization": "Token abc", "password": "{C}after"}}', C),
    ("key-value", f"secret: token: {C}chained", C),
    ("key-value", f"password=abc&{C}ampersand", C),
    ("json-field", f'"pass": "{C}pass"', C),
    ("key-value", f"DB_PASS={C}dbpass", C),
    ("json-field", f'{{"auths":{{"r.example.invalid":{{"auth":"{C}dockerauth"}}}}}}', C),
]

_PEM_BODY = [f"MIIE{C}AAKCAQEA0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL", f"{C}shortlastline=="]
_BEGIN = "-----BEGIN RSA " + "PRIVATE KEY-----"
_END = "-----END RSA " + "PRIVATE KEY-----"

# (category, lines, secret fragment)
MULTI_LINE: list[tuple[str, list[str], str]] = [
    ("pem", [_BEGIN, *_PEM_BODY, _END], C),
    ("pem-encrypted", [_BEGIN, "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,AB", "", *_PEM_BODY, _END], C),
    ("pem-log-prefixed", [f"INFO {_BEGIN}", f"INFO {C}abcdefghijklmnopqrstuvwxyz", f"INFO {C}end=", f"INFO {_END}"], C),
    ("pem-one-line-escaped", [f"key={_BEGIN}\\n{_PEM_BODY[0]}\\n{_END}"], C),
    ("pem-never-closed", [_BEGIN, *_PEM_BODY], C),
    ("yaml-block", ["password: |", f"  {C}line1", f"  {C}line2", "next: 1"], C),
    ("json-next-line", ['  "password":', f'    "{C}nextline",'], C),
]

# must come out exactly as they went in
BENIGN: list[str] = [
    "ERROR SqlException: Login failed for user 'svc_synthetic'. (error 18456)",
    'FATAL: password authentication failed for user "app"',
    "TokenExpiredError: jwt expired",
    "Invalid token: expired",
    "access token is missing",
    "password: required",
    'secrets "db-creds" not found',
    'MountVolume.SetUp failed for volume "v" : secret "my-secret" not found',
    "secretName: db-creds",
    "token_url=https://login.example.invalid/oauth2/token",
    "max_tokens=4096 prompt_tokens: 12",
    "Bearer authentication is required",
    "Basic authentication failed",
    "Readiness probe failed: HTTP probe failed with statuscode: 404",
    "dial tcp [::1]:8080: connect: connection refused",
    "terminate called after throwing an instance of 'std::bad_alloc'",
    "  at com.example.Foo.bar(Foo.java:42)",
    "Unhandled exception at Synthetic.Data.Pool.Open()",
    "image sha256:9b1c5e0f2f4a7c3d8e6b1a0f5c2d9e8b7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e",
    "request 3f2b8a1e-9c4d-4e6f-8a2b-1c3d5e7f9a0b took 120ms",
    "commit 5caf0044d4ef3d62a955440272999e139aafbbed",
    "Back-off restarting failed container api in pod web-api-77c44644b9-k7cnt",
    "user=admin host=db port=5432 sslmode=require",
    "GET https://example.invalid/path?id=42&page=2 500",
    "connect to http://host:8080/notify?email=a@example.invalid failed",
    "KeyError: 'PAYMENTS_URL'",
    "FATAL ConfigError: required setting PAYMENTS_URL is not set",
    "OOMKilled exit code 137",
    "Traceback (most recent call last):",
    "see secret.yaml:12 for details",
    "email ops@example.invalid for access",
    "auth: failed",
    "tests pass: yes",
]

# A line after a prompt must not be swallowed.
BENIGN_SEQUENCES: list[list[str]] = [
    ["Enter password:", "ERROR connection to db refused on port 5432"],
    ["Missing token:", "  at com.example.Auth.check(Auth.java:10)"],
]

# KNOWN MISSES. These leak today; tests assert it so the documentation stays true.
SINGLE_LINE += [
    ("prose-quoted", f"the password is '{C}prose'", C),
    ("prose-quoted", f'API key was: "{C} two words"', "two words"),
    ("url-encoded", f"GET /login?user=a&password%3D{C}enc%26x=1", C),
]
BENIGN += ["the password is 'expired'", 'token is "missing" from the request', "secret was not found"]

KNOWN_MISSES: list[str] = [
    f"password is {C}",
    f"the value was {C}",
    f"mysql -u root -p{C}",
    f"password    {C}",
    f"key={C}",
    f"system/{C}@db:1521",
    f"Password: first {C}",
]
