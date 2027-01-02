# mcp-runtime-guard

`mcp-runtime-guard`는 MCP의 줄 단위 JSON-RPC 표준 입출력을 감싸는 로컬 양방향 정책 프록시입니다. Python 3.11 이상에서 동작하고 **실행 시 외부 패키지가 필요 없습니다.** 프록시는 네트워크를 호출하지 않습니다. 자식 MCP 서버는 실행 계정의 운영체제 권한과 네트워크 접근 권한을 그대로 사용하므로 이 도구 자체가 샌드박스는 아닙니다.

![mcp-runtime-guard 1명령어 공격 차단 데모](docs/demo-block.svg)

## 설치와 확인

```text
python -m pip install mcp-runtime-guard
mcp-runtime-guard --help
```

개발 도구 설치 후에는 다음을 실행합니다.

```text
pytest -q
ruff check .
python -m build --wheel
```

## 클라이언트 설정 자동 래핑

Claude Desktop, Cursor, Codex JSON 설정, Antigravity 스타일의 표준 `mcpServers` 객체를 읽습니다. 기본은 미리보기이며 실제 변경은 `--apply`가 필요합니다.

```text
mcp-runtime-guard wrap --config <설정.json> --server <서버명> --dry-run
mcp-runtime-guard wrap --config <설정.json> --server <서버명> --apply
mcp-runtime-guard wrap --config <설정.json> --all --apply
mcp-runtime-guard doctor --config <설정.json>
mcp-runtime-guard unwrap --config <설정.json> --server <서버명> --apply
```

`wrap`은 반복 실행해도 중복 적용하지 않습니다. 적용 전 원본을 `.bak` 파일로 복사하고, 백업 이름이 이미 있으면 번호를 붙입니다. 임시 파일을 설정 파일과 같은 폴더에 만든 뒤 flush 및 원자적 교체를 수행합니다. `unwrap`은 저장했던 실행 파일과 인자를 복원합니다. 감사 로그와 기준 해시 경로는 설정 파일 및 서버명에서 계산하며 패키지에 개인 경로를 넣지 않습니다. 설정 파일이 있는 폴더에 쓰기 권한이 필요합니다.

`doctor`는 전체 서버의 래핑 여부와 기준 해시 파일의 상태(없음/정상/손상)를 표시합니다. 처음 `tools/list` 전체 목록을 받아야 기준 파일이 만들어지므로 첫 실행 전에는 `없음`이 정상입니다. 평문 비밀값으로 보일 수 있는 환경 변수는 **변수 이름만** 알리고 값은 출력하지 않습니다.

이 CLI는 Codex TOML 등 JSON이 아닌 설정 파일을 직접 수정하지 않습니다. 해당 클라이언트에는 아래 수동 stdio 명령을 적용해야 합니다.

## 정책 프로파일

클라이언트 설정과 같은 폴더에 선택적으로 `.mcp-guard.json`을 둘 수 있습니다. 표준 라이브러리의 JSON 파서만 사용하며, 알 수 없는 키나 잘못된 값은 거부합니다.

```json
{
  "allowed_tools": ["read_file", "search"],
  "blocked_tools": ["run_shell"],
  "allowed_roots": ["C:/workspace", "/workspace"],
  "max_calls_per_minute": 60,
  "secret_mode": "mask"
}
```

`allowed_tools`가 비어 있지 않으면 그 목록만 허용합니다. `blocked_tools`가 항상 우선합니다. `allowed_roots`는 경로 이름이 있는 인자의 절대 경로에 적용하고 상위 경로 이동은 계속 차단합니다. 호출 제한은 프록시 프로세스별 최근 60초 기준입니다. `secret_mode`는 `block` 또는 `mask`이며 기본은 `block`입니다.

| 프로파일 | 응답의 프롬프트 인젝션 표식 | 응답의 숨은 포맷 제어문자 | 시크릿 처리 |
|---|---|---|---|
| `strict` | 응답 차단 | 응답 차단 | 정책의 `secret_mode` 적용 |
| `balanced` | 표식을 안내 문구로 치환 | `[HIDDEN]`으로 치환 | 정책의 `secret_mode` 적용 |
| `audit-only` | 탐지·기록 후 그대로 전달 | 탐지·기록 후 그대로 전달 | `secret_mode`는 계속 적용 |

응답 검사는 `tools/call`과 `resources/read`의 결과값을 대상으로 합니다. 프롬프트 인젝션과 토큰 패턴 탐지는 휴리스틱이므로 모든 위험 문자열이나 시크릿을 찾는다고 보장하지 않습니다. 프로파일과 별개로 도구 허용 목록, 경로·셸 인자 검사, 프로토콜 검사는 기본 차단 원칙을 유지합니다.

## 수동 stdio 연결

`--` 뒤의 명령은 셸을 통하지 않고 인자 배열로 실행합니다.

```text
python -m mcp_runtime_guard proxy --audit <비공개-감사.jsonl> --pin <신뢰-기준.json> --policy <.mcp-guard.json> --profile balanced -- <서버-실행파일> <인자1> <인자2>
```

설치 후에는 `mcp-runtime-guard proxy`를 사용해도 됩니다. 기존 `proxy` 단어가 없는 실행 방식도 호환합니다. Windows의 `.bat`·`.cmd` 서버 실행은 거부합니다. 실행 파일과 인자를 분리해 지정하세요.

## 기준 해시, 감사 로그, 리포트

완료된 `tools/list` 카탈로그 전체를 SHA-256으로 고정합니다. 설명이나 입력 스키마 변경도 감지하며 변경된 카탈로그 응답은 차단합니다. 첫 카탈로그는 최초 사용 시 신뢰하는 방식이므로 서버를 검토한 뒤 실행하세요. 의도한 업데이트는 검토 후 새 기준 파일로 승인합니다.

JSONL 감사 로그에는 요청 ID, 인자, 결과, 환경 변수 값, 원래 도구명이 들어가지 않습니다. 도구 호출 집계에는 일부 길이만 남긴 SHA-256 식별자를 사용합니다. Markdown·JSON·외부 연결 없는 단일 HTML 리포트를 만들 수 있습니다.

```text
mcp-runtime-guard report --input <audit.jsonl> --format md
mcp-runtime-guard report --input <audit.jsonl> --format json --output <report.json>
mcp-runtime-guard report --input <audit.jsonl> --format html --output <report.html>
```

감사 로그에는 운영 메타데이터가 있으므로 접근 권한과 보관 기간을 관리하세요. 로그 기록에 실패하면 프록시는 전달을 중단합니다.

## 지원 범위와 한계

- UTF-8, LF로 끝나는 한 줄 JSON-RPC 객체 하나를 처리하며 최대 크기는 4MiB입니다. JSON-RPC 배치, HTTP, SSE, `Content-Length` 프레이밍은 지원하지 않습니다. 잘못된 프레임은 연결을 종료할 수 있습니다.
- 도구 정의, 일부 요청 인자, 도구 결과, 리소스 읽기 결과를 검사합니다. 모든 MCP 메서드나 바이너리 콘텐츠를 검사하지 않습니다.
- 자식 서버의 운영체제 권한·네트워크를 제한하거나 원격 인증, 패키지 출처를 검증하지 않습니다. 최소 권한 계정과 서버 패키지 검토가 필요합니다.
- 기준 해시는 이후 카탈로그 변경을 찾지만 첫 카탈로그가 안전하다는 뜻은 아닙니다. 프롬프트 인젝션과 시크릿 탐지는 완전하지 않습니다.

## 통합 데모

실제 외부 서버나 실제 자격 증명 없이 합성 픽스처를 사용하는 전체 흐름입니다.

```text
python examples/demo_end_to_end.py
```

정상 도구 호출, 경로 탈출 차단, 응답 시크릿 마스킹, 합성 도구 정의 러그풀 차단, HTML 리포트 생성을 확인합니다.

[English README](README.md)

## Streamable HTTP / SSE 전송 가드 (`v0.6.0`)

- `mcp_sse_guard.py` (`v0.5.0`): DNS 리바인딩 Host/Origin 허용 목록(IPv6 지원), 엄격한 CL+TE 스머글링 차단, 청크 SSE 재조립, 중복 키 JSON 차단, 시크릿 마스킹(`test_v050_sse_http.py` 54개 테스트).
- `mcp_transport_v060.py` (`v0.6.0`, Wave 6 하드닝): 클린룸 HTTP/1.1 POST 프레이밍, 엄격한 OWS 파싱, 비정상 Origin 차단, `reply_stream` 바인딩 검증, JSON 깊이 제한, BOM 중복 키 방어.
- **검증 현황:** **`287 passed, 1 skipped, 3 xfailed, 112 subtests · Ruff 0`** · 85케이스 합성 stdio 적대적 벤치마크(`55/55` 차단, `0/30` 정상 오탐).
