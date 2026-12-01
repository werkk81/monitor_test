# monitor_test

# PyPI Anti-Malware Monitor & Evidence Collector

> **공급망 공격(Supply Chain Attack) 대응을 위한 오픈소스 패키지 실시간 정찰 및 악성 의심 근거(Evidence) 자동 수집 시스템**

본 모듈은 PyPI(Python Package Index) 저장소를 24시간 모니터링하여, 신규 등록되는 패키지 중 공급망 공격 의심 사례를 실시간으로 탐지하고 정적 분석 근거를 안전한 데이터셋(JSON) 형태로 구축하는 의존성 보안 정찰대입니다.

---

## 주요 기능 (Key Features)

1. **실시간 신규 패키지 정찰 (Real-time Feed Surveillance)**
   - PyPI RSS 피드를 지속적으로 모니터링하여 삭제(Takedown)되기 직전의 최신 배포 패키지 정보를 실시간 확보합니다.
2. **샌드박스 프리 안전 분석 (Safe Static Analysis)**
   - 의심스러운 패키지를 가상 환경에 직접 설치(`pip install`)하지 않습니다. 오직 소스 배포판(`sdist`)의 `.tar.gz` 압축파일만을 메모리 상에서 해제한 후 정적 텍스트 기반 코드를 정밀 검사하므로 감염 위험이 0%입니다.
3. **위험 행동 징후 포착 (Threat Indicator Detection)**
   - 단순 문자열 비교가 아니라 파이썬 AST(구문 트리)를 분석해 **실제 함수 호출**만 봅니다. `model.eval()`, `cmd_eval()`, `asyncio.create_subprocess_exec()`, 타입 힌트처럼 이름만 비슷한 코드는 탐지하지 않습니다.
   - 규칙마다 가중치를 매겨 **합산 점수가 8점 이상인 패키지만** 악성 의심으로 기록합니다. `base64`, `socket`, `subprocess`를 단순히 사용하는 것만으로는 탐지되지 않습니다. (아래 [탐지 규칙](#탐지-규칙-detection-rules) 참고)
   - `tests/`, `docs/`, `examples/` 등 설치 후 실행되지 않는 폴더는 검사에서 제외합니다.
4. **증거 기반 데이터셋 구축 (Evidence Generation & Automation)**
   - 탐지 시 "악성/정상"의 이진 분류를 넘어, **어느 파일의 몇 번째 라인에서 어떤 규칙에 걸려 탐지되었는지 구체적인 근거(Evidence)**와 점수를 JSON 형태로 구조화합니다.
   - 이미 기록된 릴리스(같은 다운로드 URL)는 다시 기록하지 않아 중복이 쌓이지 않습니다.
   - GitHub Actions와 연동되어 매일 지정된 시간마다 자동 수집 및 안전한 데이터 커밋&푸시(GitHub 계정 제재 우회)를 수행합니다.

---

## 시스템 아키텍처 (System Architecture)

```text
[ GitHub Actions Cron 스케줄러 ] (KST 새벽 3시~8시, 10분 주기 구동)
             │
             ▼
[ PyPI 신규 패키지 RSS 감시 ] ➔ 최신 패키지 10개 추출
             │
             ▼
[ sdist 소스 아카이브 수집 ] ➔ 설치 없이 메모리 단에서 .tar.gz 다운로드
             │
             ▼
[ 정적 분석 엔진 ] ➔ 테스트/문서 폴더 제외 후 .py 파일 AST 분석
             │         규칙별 가중치 합산 (규칙당 1회만 계산)
             │
             ├── 🟢 8점 미만: 즉시 메모리 파기 (저장 안 함)
             └── 🔴 8점 이상: 탐지 근거(Evidence) + 점수 + 규칙 목록 추출
                                     │
                                     ▼
                      [ data/detected_evidence.json ] 에 기록 누적 (중복 릴리스 제외)
                                     │
                                     ▼
                      [ GitHub 저장소에 자동 Push 및 데이터셋 박제 ]
```

---

## 탐지 규칙 (Detection Rules)

같은 규칙이 여러 번 걸려도 점수는 한 번만 더해집니다. 합산 점수가 `SCORE_THRESHOLD`(기본 8점) 이상이면 `SUSPICIOUS`로 기록합니다.

| 규칙 | 점수 | 설명 |
|---|---|---|
| `DECODE_EXEC` | 10 | 디코딩/압축 해제한 데이터를 `exec`/`eval`/`compile`로 즉시 실행 |
| `REVERSE_SHELL` | 10 | `socket` 연결 + `os.dup2` 또는 셸(`/bin/sh`, `cmd.exe` 등) 실행 |
| `EXFIL_ENDPOINT` | 8 | Discord/Telegram 웹훅, webhook.site, ngrok 등 데이터 유출용 주소 |
| `DOWNLOAD_EXEC` | 8 | `curl … \| sh`, `powershell -enc`, `Invoke-WebRequest` 등 원격 파일을 받아 바로 실행 |
| `INSTALL_HOOK` | 6 | 최상위 `setup.py`에서 설치 시점에 명령 실행/네트워크 접근 |
| `SENSITIVE_PATH` | 5 | SSH 키, AWS 자격증명, 브라우저 로그인 정보, 암호화폐 지갑 등 민감 파일 경로 |
| `LONG_ENCODED` | 3 | 200자 이상의 base64/hex 인코딩 문자열 상수 |
| `DYNAMIC_EXEC` | 2 | 리터럴이 아닌 값을 `exec`/`eval`로 실행 |
| `SHELL_COMMAND` | 1 | `shell=True`, `os.system`, `os.popen` 사용 |

규칙과 점수는 [monitor.py](monitor.py)의 `RULES`, `SCORE_THRESHOLD`에서 조정할 수 있습니다.

### 기록 형식

```json
{
  "package_name": "example-pkg",
  "checked_at": "2026-12-01T03:10:00",
  "download_url": "https://files.pythonhosted.org/.../example-pkg-0.1.0.tar.gz",
  "decision": "SUSPICIOUS",
  "score": 18,
  "matched_rules": ["DECODE_EXEC", "EXFIL_ENDPOINT"],
  "evidences": [
    {
      "file": "example-pkg-0.1.0/example/core.py",
      "line": 12,
      "rule": "DECODE_EXEC",
      "description": "디코딩/압축해제한 데이터를 exec/eval/compile로 즉시 실행",
      "code_snippet": "exec(base64.b64decode(payload))"
    }
  ]
}
```

> 2026-12-01 이전에 단순 키워드 방식으로 쌓인 데이터(1044건)는 저장된 스니펫을 기준으로 새 규칙에 맞춰 재분류했습니다. 재분류된 항목에는 `note` 필드가 붙어 있으며, 이전 원본 데이터는 git 기록에서 확인할 수 있습니다.
