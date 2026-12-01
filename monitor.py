import ast
import io
import json
import os
import re
import tarfile
import urllib.request
from datetime import datetime

import feedparser  # pip install feedparser

# PyPI 신규 패키지 피드 및 상세 정보 API 기본 URL
PYPI_RSS_URL = "https://pypi.org/rss/packages.xml"
PYPI_JSON_API = "https://pypi.org/pypi/{package_name}/json"
RESULT_FILE = "data/detected_evidence.json"

# ---------------------------------------------------------------------------
# 탐지 규칙
#
# 예전 방식: 문자열 6개를 단순 포함(substring) 비교 → `model.eval(`, `cmd_eval(`,
#           `asyncio.create_subprocess_exec(`, 타입 힌트 `subprocess.Popen[bytes]`,
#           tests/ 폴더 코드까지 전부 탐지되어 오탐이 폭증했다.
# 새 방식: AST로 "실제 호출"만 보고, 신호마다 가중치를 매겨 합산 점수가
#           SCORE_THRESHOLD 이상인 패키지만 SUSPICIOUS로 기록한다.
#           base64 디코딩·socket·subprocess 같은 흔한 API는 단독으로는 기록하지 않는다.
# ---------------------------------------------------------------------------
SCORE_THRESHOLD = 8

RULES = {
    # 규칙 ID: (가중치, 설명)
    "DECODE_EXEC":     (10, "디코딩/압축해제한 데이터를 exec/eval/compile로 즉시 실행"),
    "REVERSE_SHELL":   (10, "socket 연결 + os.dup2 또는 셸 실행 (리버스 셸 패턴)"),
    "EXFIL_ENDPOINT":  (8,  "데이터 유출용 엔드포인트 (Discord/Telegram 웹훅, webhook.site 등)"),
    "DOWNLOAD_EXEC":   (8,  "원격 파일을 받아 바로 실행하는 셸 명령 (curl|sh, powershell -enc 등)"),
    "INSTALL_HOOK":    (6,  "setup.py에서 설치 시점에 명령 실행/네트워크 접근"),
    "SENSITIVE_PATH":  (5,  "자격증명/브라우저/지갑 등 민감 파일 경로 접근"),
    "LONG_ENCODED":    (3,  "200자 이상의 base64/hex 인코딩 문자열 상수"),
    "DYNAMIC_EXEC":    (2,  "리터럴이 아닌 값을 exec/eval로 실행"),
    "SHELL_COMMAND":   (1,  "shell=True 또는 os.system/os.popen 사용"),
}

# 분석 제외 디렉터리 (테스트/문서/예제 코드는 설치되어 실행되지 않음)
EXCLUDED_DIRS = {"test", "tests", "testing", "docs", "doc", "examples", "example",
                 "benchmarks", "benchmark", "samples"}

DECODE_FUNCS = {"b64decode", "b32decode", "b16decode", "b85decode", "a85decode",
                "urlsafe_b64decode", "decodebytes", "decompress", "unhexlify",
                "fromhex", "loads", "decode"}
EXEC_FUNCS = {"exec", "eval", "compile"}
NETWORK_FUNCS = {"urlopen", "urlretrieve", "get", "post", "request", "socket", "create_connection"}
COMMAND_FUNCS = {"system", "popen", "Popen", "run", "call", "check_call", "check_output",
                 "spawnl", "spawnv", "execv", "execve"}

EXFIL_PATTERN = re.compile(
    r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|"
    r"pipedream\.net|requestbin|interact\.sh|oast\.(?:fun|me|pro|live|site|online)|"
    r"burpcollaborator|transfer\.sh|pastebin\.com/raw|ngrok(?:-free)?\.(?:io|app)",
    re.I)
DOWNLOAD_EXEC_PATTERN = re.compile(
    r"(?:curl|wget)\s[^|;]*\|\s*(?:ba|z)?sh|"
    r"powershell[^\"']*-(?:e|enc|encodedcommand)\s|"
    r"invoke-webrequest|iwr\s|iex\s*\(|downloadstring|certutil\s.*-urlcache|"
    r"mshta\s+http|bitsadmin\s.*/transfer",
    re.I)
SENSITIVE_PATTERN = re.compile(
    r"Login Data|Local State|\\Cookies|discord[/\\]Local Storage|leveldb|"
    r"\.ssh[/\\]id_|\.aws[/\\]credentials|\.kube[/\\]config|\.git-credentials|"
    r"/etc/shadow|wallet\.dat|Exodus|Electrum|metamask|nkbihfbeogaeaoehlefnkodbefgpgknn",
    re.I)
SHELL_BIN_PATTERN = re.compile(r"^(?:/bin/(?:ba|z)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)$", re.I)
LONG_ENCODED_PATTERN = re.compile(r"^(?:[A-Za-z0-9+/=_-]{200,}|[0-9a-fA-F]{200,})$")


def _call_name(node):
    """호출 대상의 마지막 이름을 반환 (예: base64.b64decode → 'b64decode')."""
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _is_builtin_call(node, names):
    """exec/eval처럼 속성 접근이 아닌 '맨 이름' 호출인지 확인 (model.eval() 제외)."""
    return isinstance(node.func, ast.Name) and node.func.id in names


def _contains_decode(node):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            name = _call_name(sub)
            if name in DECODE_FUNCS:
                return True
            # ''.join(chr(x) for x in [...]) 형태의 문자 조합 난독화
            if name == "join" and any(isinstance(s, ast.Call) and _call_name(s) == "chr"
                                      for s in ast.walk(sub)):
                return True
    return False


def _string_constants(node):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            yield sub


def _is_excluded(path):
    parts = path.split("/")
    # 최상위 폴더(패키지명-버전)는 무시하고 하위 경로만 검사
    return any(p.lower() in EXCLUDED_DIRS or p.lower().startswith("test_") and p.endswith(".py")
               for p in parts[1:])


def analyze_source(path, content):
    """한 개 .py 파일을 AST로 분석해 (규칙ID, 라인, 스니펫) 근거 리스트를 반환한다."""
    lines = content.splitlines()
    hits = []

    def add(rule, lineno):
        snippet = lines[lineno - 1].strip()[:300] if 0 < lineno <= len(lines) else ""
        hits.append({"file": path, "line": lineno, "rule": rule,
                     "description": RULES[rule][1], "code_snippet": snippet})

    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return hits  # 파싱 불가(py2 코드 등)는 판단하지 않음

    is_setup = path.count("/") == 1 and path.endswith("/setup.py")
    has_socket = has_dup2 = False
    socket_line = 0
    shell_exec_line = 0

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node)

            if _is_builtin_call(node, EXEC_FUNCS):
                if node.args and _contains_decode(node.args[0]):
                    add("DECODE_EXEC", node.lineno)
                elif node.args and not isinstance(node.args[0], ast.Constant):
                    add("DYNAMIC_EXEC", node.lineno)

            if name == "socket" and isinstance(node.func, ast.Attribute):
                has_socket, socket_line = True, node.lineno
            if name == "dup2":
                has_dup2 = True

            if name in COMMAND_FUNCS:
                if any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                       for kw in node.keywords) or name in ("system", "popen"):
                    add("SHELL_COMMAND", node.lineno)
                if any(SHELL_BIN_PATTERN.match(s.value) for s in _string_constants(node)):
                    shell_exec_line = node.lineno

            if is_setup and (name in COMMAND_FUNCS or name in NETWORK_FUNCS
                             or _is_builtin_call(node, EXEC_FUNCS)):
                add("INSTALL_HOOK", node.lineno)

    for const in _string_constants(tree):
        value = const.value
        if EXFIL_PATTERN.search(value):
            add("EXFIL_ENDPOINT", const.lineno)
        if DOWNLOAD_EXEC_PATTERN.search(value):
            add("DOWNLOAD_EXEC", const.lineno)
        if SENSITIVE_PATTERN.search(value):
            add("SENSITIVE_PATH", const.lineno)
        if LONG_ENCODED_PATTERN.match(value):
            add("LONG_ENCODED", const.lineno)

    if has_socket and (has_dup2 or shell_exec_line):
        add("REVERSE_SHELL", shell_exec_line or socket_line)

    return hits


def score_evidences(evidences):
    """규칙별로 한 번씩만 가중치를 더한다 (같은 패턴 반복으로 점수가 부풀지 않도록)."""
    rules = {e["rule"] for e in evidences}
    return sum(RULES[r][0] for r in rules), sorted(rules)


def get_download_url(package_name):
    """PyPI API를 통해 설치하지 않고 소스 코드 압축파일(.tar.gz) 주소만 가져온다."""
    try:
        url = PYPI_JSON_API.format(package_name=package_name)
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=30) as response:
            data = json.loads(response.read().decode())
            for file_info in data.get("urls", []):
                if file_info.get("packagetype") == "sdist" and file_info.get("url").endswith(".tar.gz"):
                    return file_info.get("url")
    except Exception as e:
        print(f"{package_name} API 조회 실패: {e}")
    return None


def analyze_package_code(download_url):
    """압축 파일을 메모리에 받아서 .py 파일들을 정적 분석한다."""
    evidences = []
    try:
        req = urllib.request.Request(download_url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=60) as response:
            file_like_object = io.BytesIO(response.read())
            with tarfile.open(fileobj=file_like_object, mode="r:gz") as tar:
                for member in tar.getmembers():
                    if not (member.isfile() and member.name.endswith(".py")):
                        continue
                    if _is_excluded(member.name):
                        continue
                    f = tar.extractfile(member)
                    if f:
                        content = f.read().decode("utf-8", errors="ignore")
                        evidences.extend(analyze_source(member.name, content))
    except Exception as e:
        print(f"소스 코드 다운로드/분석 중 에러: {e}")
    return evidences


def load_existing():
    if os.path.exists(RESULT_FILE):
        try:
            with open(RESULT_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return []


def check_pypi_new_packages():
    feed = feedparser.parse(PYPI_RSS_URL)
    existing_data = load_existing()
    # 10분 주기 실행이라 같은 패키지가 피드에 반복 등장 → 이미 기록된 릴리스는 건너뜀
    seen_urls = {item.get("download_url") for item in existing_data}
    detected_list = []

    for entry in feed.entries[:10]:  # 최근 등록된 10개 패키지 순회
        package_name = entry.title.split()[0]
        print(f"검사 시작: {package_name}")

        download_url = get_download_url(package_name)
        if not download_url:
            print(f"소스 코드가 없는 패키지이므로 스킵: {package_name}")
            continue
        if download_url in seen_urls:
            print(f"이미 기록된 릴리스이므로 스킵: {package_name}")
            continue

        evidences = analyze_package_code(download_url)
        score, rules = score_evidences(evidences)

        if score >= SCORE_THRESHOLD:
            print(f"[위험] 의심스러운 패키지 감지됨: {package_name} (score={score}, {rules})")
            detected_list.append({
                "package_name": package_name,
                "checked_at": datetime.now().isoformat(),
                "download_url": download_url,
                "decision": "SUSPICIOUS",
                "score": score,
                "matched_rules": rules,
                "evidences": evidences[:50],
            })
            seen_urls.add(download_url)
        else:
            print(f"[안전] {package_name} 특이사항 없음 (score={score})")

    if detected_list:
        os.makedirs("data", exist_ok=True)
        existing_data.extend(detected_list)
        with open(RESULT_FILE, "w", encoding="utf-8") as f:
            json.dump(existing_data, f, indent=2, ensure_ascii=False)
        print(f"\n총 {len(detected_list)}개의 악성 의심 근거가 '{RESULT_FILE}'에 누적 저장되었습니다")


if __name__ == "__main__":
    check_pypi_new_packages()
