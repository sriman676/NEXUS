# PPT DESIGN BRIEF — NEXUS Presentation
> ET AI Hackathon 2026 | Problem Statement 7 | 12 Slides

---

## Design Language

- **Colour palette:** Deep navy (#0A0E2A) background, electric blue (#00D4FF) accents, red (#FF3B3B) for threat indicators, white text
- **Font:** Inter or Roboto (sans-serif). Headings: Bold 36–44pt. Body: Regular 18–20pt.
- **Style:** Dark cyberpunk-minimal. Glowing edges on diagrams. No clip art. Data-forward.
- **Logo/Brand:** "NEXUS" in electric blue, subscript "Powered by HIDRA Engine" in grey
- **Icons:** Use Lucide or Phosphor icons (flat, outlined style)
- **Charts:** Dark background, high-contrast colours. Plotly-style aesthetic.

---

## Slide 1 — Title Slide

**Layout:** Full-bleed dark background, centred content

```
[NEXUS LOGO — glowing blue text]

NEXUS
Identity-Anchored Cyber Resilience for
Critical National Infrastructure

Powered by HIDRA Core Engine

[Subtle animated circuit pattern background — or static hexagonal grid]

Team: Sriman Rutvik V | SRM University AP
ET AI Hackathon 2026 | Problem Statement 7
```

**Visual:** Full-screen dark navy background with faint hexagonal grid pattern. NEXUS in large electric blue bold font with a subtle glow effect.

---

## Slide 2 — The Problem (Why CNI is Vulnerable)

**Layout:** Two-column: statistics left, visual right

**Left column — 3 key stats with large numbers:**
```
1.59M
Cybersecurity incidents handled by CERT-In in 2023

2+ weeks
AIIMS Delhi paralysed by ransomware (2022)

Weeks to months
Average time to detect a breach in Indian public sector
```

**Right column — visual:**
```
Timeline graphic:
[Day 0: Attacker enters] ──────────────────── [Day 47: Detected]
         ^                                            ^
    "Low and slow"                              "Too late"
    APT infiltration                         Data already gone
```

**Bottom callout box (red border):**
```
"The problem is not lack of data. It is lack of an intelligence 
layer that acts on it before damage occurs."
```

---

## Slide 3 — The Gap in Existing Tools

**Layout:** Comparison table, dark style

```
┌────────────────────┬──────────────┬──────────────┬──────────────┐
│ Capability         │ SIEM (Splunk)│ SOAR         │ NEXUS        │
├────────────────────┼──────────────┼──────────────┼──────────────┤
│ Identity as anchor │ ❌ One signal│ ❌ One signal│ ✅ Core axis │
│ Behavioural AI     │ ⚠️ Limited  │ ❌           │ ✅ HIDRA     │
│ ATT&CK attribution │ ⚠️ Manual   │ ⚠️ Templates │ ✅ LLM+RAG  │
│ Autonomous response│ ❌           │ ✅ Rule-based│ ✅ Identity- │
│                    │             │              │    scoped    │
│ Digital Twin       │ ❌           │ ❌           │ ✅           │
│ Vuln × Identity    │ ❌           │ ❌           │ ✅ Novel     │
└────────────────────┴──────────────┴──────────────┴──────────────┘
```

**Highlighted row:** "Identity as anchor" — this is the innovation

---

## Slide 4 — NEXUS Core Innovation

**Layout:** Full-width concept diagram, single clear message

**Headline:** "Identity is not one signal. In NEXUS, it is the engine."

**Visual — horizontal flow diagram:**
```
[Traditional SIEM approach]
Network log → Rule match → Alert
IP log      → Rule match → Alert  
Auth log    → Rule match → Alert
(Each signal handled separately. Identity is one field.)

[NEXUS approach — powered by HIDRA]
                    ┌─────────────────┐
All signals ────────► HIDRA Identity  ├────► Risk Score
(network,           │  Graph + Hybrid │        │
 auth, endpoint,    │  Detector       │        ▼
 behavioural)       └─────────────────┘   All decisions
                                          anchored here
```

**Bottom text:** "HIDRA's Context-Adaptive Risk Weighting (CARW) scorer weights every dimension against the active threat environment — dynamically."

---

## Slide 5 — Architecture Overview

**Layout:** Full-width architecture diagram (the layered diagram from ARCHITECTURE.md)

**Visual:** Clean dark-background diagram with 5 coloured layers:
```
Layer 5: Digital Twin Simulator    [purple]
Layer 4: Vulnerability Prioritiser [orange]
Layer 3: Response Orchestrator     [red]
Layer 2: ATT&CK Attribution Agent  [blue]
Layer 1: Anomaly Detection Agent   [teal]
         ↕ ↕ ↕ ↕ ↕
[HIDRA CORE ENGINE]                [electric blue, glowing border]
         ↕
[ChromaDB RAG] [NetworkX Graph] [SQLite]
         ↕
[FastAPI Gateway]
         ↕
[Streamlit SOC Dashboard]
```

**Each layer has a 1-line description on the right side**

**Annotation:** Show bi-directional arrows between HIDRA and every layer to emphasise it's the correlation axis.

---

## Slide 6 — HIDRA Core Engine Deep Dive

**Layout:** Three-panel horizontal split

**Panel 1 — Identity Graph:**
```
Visual: Small NetworkX-style graph
Nodes: user (blue), device (grey), service account (purple)
Edges: LOGGED_IN_FROM, OWNS, USES
Caption: "Persistent relationship map — who accessed what from where"
```

**Panel 2 — Hybrid Detector:**
```
Two signal categories in a Venn-style layout:
Left circle: Behavioural
  • Login time patterns
  • Session duration
  • Privilege escalations
  • Data volume

Right circle: Biometric-Proxy
  • Event timing variance
  • Command entropy
  • Navigation patterns
  • Work rhythm signature

Centre: Isolation Forest → Anomaly Score
```

**Panel 3 — CARW Scorer:**
```
5 dimensions as a radar/spider chart:
  • Behavioural Anomaly (30%)
  • Privilege Level (20%)
  • Lateral Reach (20%)
  • Threat Environment (15%)
  • Vulnerability Exposure (15%)

Caption: "Weights shift dynamically when active APT campaign detected"
```

---

## Slide 7 — Demo: Attack Scenario Walkthrough

**Layout:** Step-by-step kill chain with NEXUS response at each stage

**Visual:** Horizontal kill chain with split "attacker" and "NEXUS" tracks

```
ATTACKER ACTIONS:
[1. Credential theft] → [2. Login from new device] → [3. Lateral move] → [4. Exfiltrate]
     T1078                    T1078.003                   T1021              T1041

NEXUS RESPONSES (timestamps):
[+0s: Anomaly detected] → [+2s: TTPs attributed] → [+3s: Playbook selected] → [+5s: Credential revoked]
 Risk: 0.91 CRITICAL       T1078, T1021 → APT28        revoke_credential         Blast radius: 2
```

**Key callout:** "Traditional SOC: 47 days to detect. NEXUS: 5 seconds to contain."

---

## Slide 8 — Dashboard Screenshot

**Layout:** Full-width dashboard mockup / actual screenshot

**Show:** Identity Risk Overview page (Page 1 from UI spec)

If actual screenshot available by presentation time, use it.
If not, use a high-fidelity Figma/Canva mockup showing:
- Identity risk table with colour-coded scores
- Risk dimension breakdown chart
- Escalation panel with Approve/Reject buttons

**Caption:** "SOC analyst dashboard — real-time, identity-anchored, actionable"

---

## Slide 9 — Technical Validation

**Layout:** Metrics dashboard with 4 big numbers

```
┌────────────────┬────────────────┬────────────────┬────────────────┐
│   F1 Score     │   False Pos    │  Automation    │   MTTD         │
│   on CICIDS2017│   Rate         │  Rate          │  Reduction     │
│                │                │                │                │
│    ~0.94       │    ~2%         │    67%+        │  Weeks → Secs  │
│  (verify vs    │  (verify vs    │   of playbooks │  (simulated    │
│   literature)  │   literature)  │   autonomous   │   benchmark)   │
└────────────────┴────────────────┴────────────────┴────────────────┘
```

**Note on slide:** Mark CICIDS2017 numbers as "benchmark estimates — verify against actual implementation results before final submission"

**Bottom section:** MITRE ATT&CK coverage heatmap image (screenshot from dashboard page 3)

---

## Slide 10 — Innovation Claims

**Layout:** 3 numbered claims, each with a "what exists" vs "what NEXUS does" pair

```
① Identity as the Correlation Axis
   Existing: Identity = one field in a SIEM rule
   NEXUS: Identity = the anchor for all 5 security layers via HIDRA

② Context-Adaptive Risk Weighting (CARW)
   Existing: Fixed CVSS scores, static risk thresholds
   NEXUS: Risk weights shift in real-time based on active APT campaign context

③ CVE Priority × Identity Access Scope
   Existing: CVSS score decides patch priority
   NEXUS: CVE priority = CVSS × risk of identities who can exploit it
```

---

## Slide 11 — Scalability & Real-World Path

**Layout:** Two columns

**Column 1 — Modular Architecture:**
```
Each agent is independently deployable
↓
Deploy anomaly agent first → add attribution → add response
↓
Scales horizontally (multiple FastAPI workers)
↓
ChromaDB → can swap to Pinecone/Weaviate for production scale
↓
NetworkX → can swap to Neo4j for enterprise graph scale
```

**Column 2 — Real-World Integration:**
```
Data sources NEXUS can ingest:
✅ Syslog / CEF / LEEF (standard log formats)
✅ Windows Event Logs
✅ Linux auditd
✅ Firewall NetFlow
✅ Active Directory authentication logs
✅ API gateway access logs

No proprietary vendor lock-in.
```

---

## Slide 12 — Summary & Judging Criteria Map

**Layout:** Two-column — left: summary, right: criteria table

**Left — One-paragraph pitch:**
```
NEXUS is the first cyber resilience platform for Critical National 
Infrastructure where HIDRA's identity-anchored hybrid detection 
engine serves as the unified correlation axis across anomaly 
detection, ATT&CK attribution, autonomous response, vulnerability 
prioritisation, and digital twin simulation.

We compress MTTD from weeks to seconds.
Every action is auditable. Every decision is identity-scoped.
```

**Right — Judging criteria table:**
```
Criteria        Weight  NEXUS Evidence
─────────────────────────────────────
Innovation        25%   Identity-first correlation (novel)
                        Context-adaptive dynamic weights
                        CVE × identity scoring

Business Impact   25%   1.59M CERT-In incidents addressed
                        MTTD: weeks → seconds
                        67% autonomous response rate

Technical Excel   20%   F1 ~0.94 on CICIDS2017
                        MITRE ATT&CK attribution via RAG
                        Full audit trail

Scalability       15%   Modular agents, swap components
                        Standard log format ingestion

User Experience   15%   6-page SOC dashboard
                        Human escalation gates
                        One-click demo injection
```

---

## Slide Count: 12
## Estimated Presentation Time: 8–12 minutes
## File Format: .pptx (or Google Slides)

---

## Asset Checklist for PPT Build

- [ ] NEXUS logo (text-based, create in Canva/Figma)
- [ ] Architecture diagram (export from draw.io or Figma)
- [ ] HIDRA 3-panel diagram (design in slide)
- [ ] Kill chain walkthrough diagram (design in slide)
- [ ] Dashboard screenshot OR Figma mockup (from UI.md spec)
- [ ] ATT&CK heatmap image (placeholder until demo ready)
- [ ] All metric numbers verified against actual implementation
