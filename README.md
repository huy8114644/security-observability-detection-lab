# Security Observability Detection Lab

A fixture-driven security detection engineering and observability lab. It normalizes security events, evaluates deterministic rules, and provides a local OpenTelemetry, Prometheus, Loki, Tempo and Grafana stack for correlation review.

This repository is a **synthetic local lab**. Replay output does not assert live SIEM ingestion, cloud activity, production alert quality, or remediation. Remediation is intentionally out of scope. A future SOAR workflow may consume reviewed detection evidence through an approved integration.

## Detection coverage

| ID | Detection | Signal | Evidence |
|---|---|---|---|
| `DET-AUTH-001` | Failed login burst | Five failed logins for an actor and source IP within five minutes | Event IDs and trace IDs |
| `DET-AUTHZ-002` | Unapproved privileged action | Successful `admin.*` action without `approved_change: true` | Actor, action, event and trace |
| `DET-POL-003` | Policy denial cluster | Three policy denials for one service within ten minutes | Service, event IDs and trace IDs |
| `DET-SLO-004` | Application error budget burn | Four application errors within five minutes | Service, event IDs and trace IDs |

The rule engine is pure Python and has no cloud credentials. Every detection result includes severity, confidence, time bounds, event IDs, and correlated trace IDs.

## Local quickstart

Requirements are Python 3.11+ and Docker Compose v2 for the observability stack.

```bash
make test             # offline unit tests
make lint             # compile-check source and scripts
make demo             # replay fixtures into artifacts/detection-report.json
make compose-config   # validate Docker Compose syntax
```

The demo report contains `evidence_kind: synthetic_fixture_replay` and a disclaimer. Never replace it with live claims without adding an authenticated ingestion path, retention policy, access control, and an evidence review process.

## Observability stack

```bash
docker compose up --build
```

Local endpoints bind to loopback only.

| Service | URL | Role |
|---|---|---|
| Grafana | http://127.0.0.1:3001 | Security overview dashboard |
| Prometheus | http://127.0.0.1:9090 | Metrics and alert rules |
| Loki | http://127.0.0.1:3100 | Correlated logs |
| Tempo | http://127.0.0.1:3200 | Correlated traces |
| OTLP gRPC/HTTP | `127.0.0.1:4317` / `127.0.0.1:4318` | Event telemetry intake |

The checked-in Compose stack provisions datasources and a read-only Grafana dashboard. The fixture replay CLI is the authoritative offline test path. The demo container only serves fixture files and does not claim to emit production telemetry.

## Architecture

```mermaid
flowchart LR
  Fixture[JSON event fixtures] --> Normalize[Normalized event model]
  Normalize --> Rules[Deterministic detection rules]
  Rules --> Report[Evidence report with trace IDs]
  Service[Instrumented service or collector input] --> OTel[OpenTelemetry Collector]
  OTel --> Prom[Prometheus rules]
  OTel --> Logs[Loki]
  OTel --> Traces[Tempo]
  Prom & Logs & Traces --> Grafana[Grafana review dashboard]
  Report -. reviewed evidence .-> SOAR[External SOAR integration]
```

## Evidence and limitations

- Rules are deterministic examples. Thresholds require tuning with approved production data before use.
- The fixture uses documentation IP ranges and synthetic actors. It contains no secrets or real identities.
- Grafana and telemetry services are local development dependencies. No authentication, multi-tenant isolation, or durable retention policy is supplied.
- The repository does not change cloud resources, block traffic, disable accounts, or send notifications.
- Add a traceable test fixture whenever a rule changes. Include false-positive and boundary-window cases before changing a severity or threshold.

## Contribution checks

Use Conventional Commits. Every change should include the command used to validate it and should keep synthetic evidence labels intact.

```bash
make test
make lint
make demo
make compose-config
```

MIT licensed. See [LICENSE](LICENSE).
