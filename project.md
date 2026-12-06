ARES SOAR --- Project Summary & Local Lab Runbook
Project name: ARES SOAR
Full name: Adaptive Response & Evidence-driven Security
Project type: Independent cybersecurity portfolio project
Architecture direction: Integrated security ecosystem
Deployment target: Local lab on Windows 11 + WSL2 Ubuntu + Docker
Desktop
UI direction: Enterprise SOC
Backend direction: Rust-first (recommended; final confirmation
pending)
1. Project vision
ARES SOAR is an independent Security Orchestration, Automation, and
Response platform intended to centralize security events, enrich threat
intelligence, correlate incidents, assist investigations, coordinate
response workflows, and preserve forensic evidence.

ARES is intended to be a working engineering project, not just a
dashboard mock-up. It should be runnable locally, integrate with real
security tools, support controlled demonstrations, and provide
measurable test results.
Design principles
- Integrated: connect established security tools instead of
  reimplementing every security capability.
- Custom core: ARES owns its incident model, orchestration logic,
  policy enforcement, audit trail, and analyst experience.
- Evidence-driven: decisions and response actions must be traceable to
  events and evidence.
- Human oversight: sensitive or disruptive actions require explicit
  approval.
- Verifiable recovery: a response is not considered successful until
  its result is checked.
- Local-first: the initial development and demonstration environment
  runs on the user's local lab.
2. Confirmed project decisions
  Area                                Decision
  Product identity                    ARES SOAR

  Project independence                Separate portfolio project; not
part of another project

  Architecture                        Integrated

  Deployment                          Local lab

  Interface                           Enterprise SOC

  Visual style                        Dark navy / midnight, electric blue
and cyan accents

  Backend language                    Rust is preferred

  Rust architecture                   Rust-first is recommended; not yet
explicitly selected
Frontend                            React + TypeScript (proposed)
Rust architecture recommendation
Use a Rust-first architecture:
- Rust owns the core API, event processing, incident correlation,
  policy engine, workflow execution, response orchestration, and
  evidence integrity services.
- External security products remain separate services and are
  integrated through their APIs, webhooks, or supported event
  interfaces.
- Python may be added later only where it provides a clear advantage,
  such as selected AI/ML or data-science tasks.
- Do not force every third-party integration or AI component to be
  rewritten in Rust.
A full-Rust approach is possible, but Rust-first is a more practical
balance between maintainability, performance, and integration
flexibility.
3. Functional scope
Core ARES modules
1. Event Ingestion
   - Receive security alerts and events from integrated sources.
   - Normalize incoming data into a consistent internal event format.
   - Validate payloads and record source metadata.
2. Incident Management
   - Create and update incidents.
   - Track severity, confidence, status, ownership, and timestamps.
   - Maintain an investigation timeline and links to source events.
3. Threat Intelligence Fusion
   - Enrich IP addresses, domains, URLs, and file hashes using
     configured providers.
   - Store provider, lookup time, result, and confidence.
   - Handle provider rate limits, unavailable services, and missing
     API keys gracefully.
4. Alert Correlation & Attack Relationships
   - Link related alerts using shared indicators, assets, time
     windows, and contextual evidence.
   - Present relationships as an attack or incident graph.
   - Avoid treating correlation as proof; preserve the reason and
     confidence for each relationship.
5. Risk Scoring
   - Prioritize incidents using severity, asset criticality,
     intelligence context, confidence, and potential impact.
   - Keep the scoring factors explainable and configurable.
6. AI-Assisted Security Analyst
   - Summarize incidents and timelines.
   - Explain why an alert may be suspicious using supplied evidence.
   - Suggest investigation steps and response options.
   - Treat AI output as assistance, not authoritative evidence or an
     automatic approval.
7. Workflow & Automation
   - Define reusable playbooks.
   - Track execution status, inputs, outputs, errors, and retries.
   - Integrate with Shuffle where appropriate, while retaining ARES
     as the central incident and orchestration layer.
8. Response Center
   - Coordinate containment and remediation through integrated tools.
   - Apply policy checks and approval gates.
   - Use safe, reversible actions in the lab first.
   - Record action results and verify whether the intended state was
     achieved.
9. Digital Forensics & Evidence
   - Store evidence metadata and provenance.
   - Calculate and verify SHA-256 hashes.
   - Record collection time, source, handler, and custody changes.
   - Maintain append-only audit records where practical.
10. Continuous Verification & Recovery
    - Re-check the affected asset after a response.
    - Verify file hashes, service state, or indicator status as
      relevant.
    - Support documented rollback procedures for supported actions.
    - Do not report remediation as successful until verification
      passes.
11. Integration Health
    - Show connection status and last successful synchronization for
      each integration.
    - Surface API errors, authentication failures, and provider rate
      limits.
12. Security Analytics
    - Measure MTTD, MTTR, false-positive rate, detection precision,
      response success, and rollback success.
    - Clearly distinguish measured values from unavailable or
      estimated values.
4. Proposed technology stack
  Layer                   Technology              Purpose
  Core backend            Rust                    Main application and
security logic

  HTTP API                Axum                    REST API and WebSocket
endpoints

  Async runtime           Tokio                   Asynchronous tasks and
event processing

  Serialization           Serde                   JSON and data
serialization

  Database access         SQLx (proposed)         PostgreSQL access

  Frontend                React + TypeScript      Enterprise SOC web
interface

  Primary database        PostgreSQL              Users, incidents,
events, workflows,
audit data

  Cache / task queue      Redis                   Caching and background
job coordination

  Graph intelligence      Neo4j (later phase)     Indicator and incident
relationships

  SIEM / endpoint         Wazuh                   Security alert and
security                                        endpoint monitoring

  Network IDS             Suricata (optional)     Network threat
detection

  Windows telemetry       Sysmon (optional)       Windows endpoint event
collection

  SOAR integration        Shuffle                 External workflow
automation

  Case management         TheHive (optional)      External incident/case
integration

  Analysis integration    Cortex (optional)       Analyzer integration

  Threat intelligence     VirusTotal, OTX,        IOC enrichment, subject
AbuseIPDB               to API terms and limits

  ATT&CK knowledge        MITRE ATT&CK            Technique and tactic
mapping

  Containers              Docker Compose          Local service
deployment
Metrics / dashboards    Prometheus + Grafana    Service and operational
(later)                 monitoring
Integration note: Do not install every integration in the first
iteration. Begin with ARES + PostgreSQL + Redis, then connect Wazuh. Add
Shuffle, TheHive, Cortex, Neo4j, and other providers incrementally.
5. Enterprise SOC interface
The UI should be desktop-first, responsive, and optimized for analyst
workflows.
Navigation structure
- Command Center
  - Overview
  - Live Monitoring
- Threat Operations
  - Incidents
  - Threat Intelligence
  - Attack Graph
- Automation
  - Playbooks
  - Workflow Executions
  - Response Center
- Investigation
  - AI Security Analyst
  - Digital Forensics
  - Evidence Registry
- Infrastructure
  - Integrations
  - Agents
  - Network Monitoring
- Administration
  - Users and Roles
  - Audit Logs
  - Settings
Visual standards
- Dark navy / midnight base.
- Electric blue and cyan for primary interaction and information.
- Red for critical conditions; amber for warnings; green for healthy
  or verified states.
- Inter or a similar readable sans-serif font.
- Sidebar + top navigation + workspace layout.
- Dense but legible tables, filters, incident timelines, charts, and
  relationship graphs.
- Do not display fabricated operational metrics. Use empty states
  until real data is available.
6. High-level architecture
                 SECURITY DATA SOURCES
          Wazuh | Suricata | Sysmon | Other Logs
                           |
                           v
                 ARES INTEGRATION LAYER
             API | Webhooks | Polling | Adapters
                           |
                           v
                 ARES RUST CORE SERVICES
       +-------------------------------------------+
       | Event Normalization                       |
       | Incident Management                       |
       | Correlation & Risk Scoring                |
       | Policy & Approval Engine                  |
       | Workflow Orchestration                    |
       | Evidence & Audit Services                 |
       +-------------------------------------------+
               |              |             |
               v              v             v
          PostgreSQL        Redis        Neo4j*
               |              |             |
               +--------------+-------------+
                              |
                              v
                 EXTERNAL SECURITY SERVICES
             Shuffle | TheHive | Cortex | CTI APIs
                              |
                              v
                   RESPONSE & VERIFICATION
            Approval | Containment | Evidence | Recovery
                              |
                              v
                    REACT SOC DASHBOARD

*Neo4j is a later-phase component, not required for the initial MVP.
ARES should be the central coordination and analyst interface.
Integrated products remain responsible for their specialized
capabilities.
7. Suggested repository structure
This is a proposed structure, not an existing repository:
ares-soar/
├── backend/
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── config/
│       ├── api/
│       ├── auth/
│       ├── events/
│       ├── incidents/
│       ├── correlation/
│       ├── intelligence/
│       ├── risk/
│       ├── workflow/
│       ├── policy/
│       ├── response/
│       ├── forensics/
│       ├── integrations/
│       │   ├── wazuh/
│       │   ├── shuffle/
│       │   ├── thehive/
│       │   ├── cortex/
│       │   └── threat_intel/
│       └── database/
├── frontend/
│   ├── package.json
│   └── src/
├── migrations/
├── deployment/
│   ├── docker-compose.yml
│   └── Dockerfiles/
├── tests/
│   ├── integration/
│   └── fixtures/
├── docs/
│   ├── architecture/
│   ├── api/
│   ├── integrations/
│   └── runbooks/
├── .env.example
├── .gitignore
└── README.md
8. Local lab environment
Target environment
- Host OS: Windows 11.
- Linux environment: WSL2 Ubuntu.
- Container runtime: Docker Desktop with WSL integration enabled, or a
  clearly defined alternative Docker Engine setup.
- Browser: Windows browser accessing services through localhost.
- Project location: create a dedicated directory separate from
  existing projects.
- Existing Wazuh installation: inspect and reuse where practical; do
  not blindly start a duplicate stack.
Resource planning
Security platforms can consume substantial RAM, CPU, and disk. Start
with a minimal profile:

Initial profile - ARES backend. - ARES frontend. - PostgreSQL. -
Redis.

Integration profile - Initial profile + Wazuh integration. - Wazuh
may run as an existing separate stack.

Extended profile - Shuffle, TheHive, Cortex, Neo4j, Suricata, and
other services only when required.

Do not assume every service can run comfortably at once. Check available
memory, disk space, and port usage before deployment.
9. Environment variables
Create .env from .env.example. Never commit real secrets.

Example variable names (values intentionally omitted):
APP_ENV=development
APP_HOST=0.0.0.0
APP_PORT=8080

DATABASE_URL=
REDIS_URL=

JWT_SECRET=
ENCRYPTION_KEY=

WAZUH_BASE_URL=
WAZUH_USERNAME=
WAZUH_PASSWORD=

SHUFFLE_BASE_URL=
THEHIVE_BASE_URL=
CORTEX_BASE_URL=

VIRUSTOTAL_API_KEY=
OTX_API_KEY=
ABUSEIPDB_API_KEY=
Implementation requirements:
- Do not invent credentials or put real secrets in source control.
- Use separate least-privilege credentials for integrations.
- Keep .env out of Git.
- Validate required configuration at startup.
- Make optional integrations report not_configured rather than
  causing the whole application to fail.
10. Development and run sequence
The following is the intended workflow after the repository and initial
code have been created. It is not a claim that the project is already
implemented.
A. Audit the local environment
Run from WSL Ubuntu:
wsl.exe --status
docker version
docker compose version
docker context show
docker info
df -h
free -h
Check likely port conflicts:
ss -lntup
If Docker is unavailable inside WSL, check Docker Desktop > Settings >
Resources > WSL Integration and enable the intended Ubuntu
distribution. Avoid mixing multiple Docker daemons without a deliberate
configuration.
B. Create the project directory
mkdir -p ~/projects/ares-soar
cd ~/projects/ares-soar
The project can be placed elsewhere, but keep it separate from Wazuh and
other repositories.
C. Verify Rust tooling
rustc --version
cargo --version
If Rust is not installed, install it using the official Rust
installation instructions at https://www.rust-lang.org/tools/install.
D. Build and run
Once the initial Cargo.toml, source code, frontend package,
Dockerfiles, and Compose file exist, the expected development commands
will be similar to:
# Backend checks
cd backend
cargo fmt --check
cargo check
cargo test

# Run backend locally, if configured for local execution
cargo run
For container-based execution, from the repository root:
docker compose -f deployment/docker-compose.yml config
docker compose -f deployment/docker-compose.yml up -d --build
docker compose -f deployment/docker-compose.yml ps
docker compose -f deployment/docker-compose.yml logs -f
Stop the stack:
docker compose -f deployment/docker-compose.yml down
Do not use down -v unless you intentionally want to delete the
Compose-managed database volumes and their data.
E. Verify service health
After implementation, provide health endpoints such as:
- GET /health --- application process health.
- GET /ready --- readiness including required database connectivity.
- Integration-specific health status in the dashboard.
Use the actual ports and endpoint paths defined in the Compose file and
application configuration.
11. Security requirements
- Implement authentication and role-based access control.
- Separate analyst, administrator, and read-only permissions.
- Validate and authorize every response action server-side.
- Require explicit approval for disruptive or irreversible actions.
- Use allowlists for permitted response targets.
- Protect integration credentials and redact secrets from logs.
- Apply request size limits, timeouts, rate limits, and input
  validation.
- Use TLS where traffic leaves the local trusted environment.
- Record who initiated, approved, and executed each action.
- Use idempotency controls to prevent duplicate response execution.
- Make response actions reversible where technically possible.
- Run demonstrations only against systems and networks that are owned
  or explicitly authorized.
- Start with simulated or harmless response actions before enabling
  real containment.
12. Implementation roadmap
Phase 1 --- Foundation
- Create repository and Rust workspace.
- Set up Axum, Tokio, configuration, logging, and error handling.
- Set up PostgreSQL and Redis.
- Implement authentication, roles, and initial API.
- Create the first Enterprise SOC frontend shell.
Phase 2 --- Core SOC
- Implement normalized event model.
- Implement incident lifecycle and timeline.
- Add filtering, severity, assignment, and status tracking.
- Add audit logging and integration health.
Phase 3 --- First integration
- Integrate Wazuh alert ingestion.
- Normalize Wazuh events.
- Link source alert IDs to ARES incidents.
- Test reconnection, duplicate events, and malformed payloads.
Phase 4 --- Intelligence
- Add IOC enrichment providers.
- Implement explainable risk scoring.
- Add initial event correlation.
- Add ATT&CK technique mapping.
- Add Neo4j only when relationship queries justify it.
Phase 5 --- Orchestration
- Integrate Shuffle.
- Define playbook schema and execution tracking.
- Add approval and policy enforcement.
- Add safe lab response actions.
Phase 6 --- Investigation and evidence
- Integrate TheHive/Cortex if useful.
- Add AI-assisted incident summaries.
- Add evidence registry, SHA-256 verification, and chain-of-custody
  events.
Phase 7 --- Verification and evaluation
- Add post-response verification.
- Add rollback for supported actions.
- Run controlled test scenarios.
- Measure MTTD, MTTR, false positives, response success, and rollback
  success.
- Document limitations and reproducible results.
13. MVP acceptance criteria
The first usable milestone should be small and demonstrable.
- [x] ARES backend starts successfully.
- [x] PostgreSQL connection and migrations work.
- [x] Redis connection works.
- [x] User authentication and role checks work.
- [x] Enterprise SOC frontend loads.
- [ ] Wazuh integration can be configured.
- [ ] At least one Wazuh alert is ingested and normalized.
- [ ] An incident can be created and viewed.
- [ ] Incident timeline records source events.
- [x] Audit log records analyst actions.
- [ ] No real response action executes without policy checks and
  approval.
Portfolio demonstration scenario
1. Generate a controlled security event in the local lab.
2. Wazuh detects and emits an alert.
3. ARES ingests and normalizes the alert.
4. ARES creates or updates an incident.
5. Threat intelligence enrichment adds context where available.
6. The analyst reviews the evidence and risk explanation.
7. A safe playbook runs in simulation or dry-run mode.
8. ARES records the result and verifies the expected state.
9. The dashboard displays the incident timeline and audit history.
14. Important project boundaries
- ARES is an independent portfolio project and must remain separate
  from other projects.
- The selected direction is integrated architecture and local-lab
  deployment.
- The selected visual direction is Enterprise SOC.
- Rust is the preferred backend foundation; Rust-first is recommended.
- The exact UI framework was proposed as React + TypeScript.
- Shuffle, TheHive, Cortex, Neo4j, and Suricata are optional
  integrations to introduce incrementally.
- No repository, source code, Docker Compose configuration, or working
  service is implied to exist merely because this planning document
  describes it.
15. Useful official documentation
- Rust: https://www.rust-lang.org/learn
- Cargo: https://doc.rust-lang.org/cargo/
- Tokio: https://tokio.rs/
- Axum: https://docs.rs/axum/latest/axum/
- Docker Compose: https://docs.docker.com/compose/
- WSL: https://learn.microsoft.com/windows/wsl/
- Wazuh: https://documentation.wazuh.com/
- Shuffle: https://shuffler.io/
- TheHive: https://thehive-project.org/
- Cortex: https://github.com/TheHive-Project/Cortex
- Neo4j: https://neo4j.com/docs/
- MITRE ATT&CK: https://attack.mitre.org/
Document purpose: Use this file as the project context when starting
a future ARES SOAR implementation session. Begin future implementation
by auditing the local WSL/Docker environment, then create the repository
foundation and MVP before adding optional integrations.