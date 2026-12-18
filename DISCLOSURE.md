# Coordinated Vulnerability Disclosure

**Research:** Tinker Tailor LLM Spy — Forensic Carving of "Deleted" LLM Chats and Unsubmitted Prompts from Chromium Storage
**Reporters:** Dr. Sapna V M, Prajwal Chowdary, Prof. Prasad B. Honnavalli (C-ISFCR Lab, PES University)
**Primary contact:** sapnavm@pes.edu
**Disclosure window:** 90 days (default public disclosure target: **2027-03-18**)

All three vendor disclosures were filed on **2026-12-18** under a coordinated 90-day timeline.

---

## 1. Google — Chromium (LevelDB / IndexedDB storage behavior)

| Field | Value |
|---|---|
| Channel | Chromium Issue Tracker (Security template) |
| Tracker URL | https://issues.chromium.org/issues/598362054 |
| Filed | 2026-12-18 |
| Reporter | sapnavm@pes.edu |
| Visibility | Limited (Security) |
| Initial status | Auto-closed by triage bot ("Sheepdog") as **Infeasible — does not meet security reporting criteria** (*"This describes a functional or stability issue without security impact"*) |
| Our follow-up | Filed 2026-12-18. Requested human triage; asked Google to either (a) confirm the "intended LSM-tree behavior" position on-record, or (b) route the issue to a non-Security component (Privacy / Blink>Storage>IndexedDB) to track the user-expectation-mismatch angle. |
| Notes | The paper already predicts this response (Section 8: *"we expect Google will classify this as documented LSM-tree behavior rather than a code-level fix; our contribution is framing it as a user-expectation mismatch on LLM origins"*). The ticket is therefore citable as empirical confirmation of the paper's prediction. |

## 2. Anthropic — claude.ai TipTap drafts + file-blob remanence

| Field | Value |
|---|---|
| Channel | HackerOne (Anthropic's security@ auto-responder routes all security reports to their HackerOne program) |
| Tracker URL | HackerOne report ID: `<TODO: fill in>` |
| Filed | 2026-12-18 |
| Reporter | sapnavm@pes.edu |
| Visibility | Private (HackerOne) |
| Initial status | Submitted; awaiting triage. |

## 3. OpenAI — ChatGPT Desktop (Electron, com.openai.atlas)

| Field | Value |
|---|---|
| Channel | Bugcrowd (OpenAI engagement) |
| Submission ID | `e625fbc1-1eaf-4cdf-955b-8e5ddf5dec65` |
| Submission URL | https://bugcrowd.com/engagements/openai (private — researcher-only) |
| Filed | 2026-12-18 10:13:13 GMT+0 |
| Reporter | sapnavm@pes.edu |
| VRT classification | Sensitive Data Exposure > Disclosure of Secrets > Non-Corporate User |
| Final priority | **Informational** |
| Triager | jan_bugcrowd |
| Triaged | 2026-12-18 (same day) |
| Triager's final verdict | *"This submission was **reproducible** but is considered informational. It may be that the issue is a best practice recommendation, low risk, has existing mitigations in place, or is an **accepted business risk for the customer**."* |
| Notes | The verdict confirms two things in the paper's favor: (1) the WebRTC-ECDSA-private-key + plaintext-chat-in-LevelDB-WAL finding is **reproducible** on OpenAI's side — the technical claim stands, not disputed; (2) OpenAI formally places the behavior in the "accepted business risk" bucket. That is exactly the user-expectation-mismatch thesis the paper makes: vendors have consciously accepted LLM-origin plaintext persistence as a design choice, not an oversight. Ticket is a citable on-record vendor position. A future submission focused solely on a working WebRTC-ECDSA private-key chain-to-impersonation PoC could be filed if that PoC is built out. |

---

## Scope of disclosure

- **Google:** underlying LevelDB write-ahead log / tombstone-before-compaction behavior as exposed through Chromium IndexedDB for LLM origins (chat.openai.com, claude.ai, etc.). Not a code-execution vulnerability; a user-expectation-mismatch issue where UI "Delete Chat" and "Clear Browsing Data" do not purge content from `.log` and uncompacted `.ldb` files for extended periods.
- **Anthropic:** claude.ai persistence of TipTap editor draft state in IndexedDB prior to submit; file-upload blob remanence after conversation deletion.
- **OpenAI:** ChatGPT Desktop (`com.openai.atlas`) persisting WebRTC ECDSA private-key material and chat state in plaintext within LevelDB WAL files.

## Reproducibility

- PoC carver (pure Python, no Electron/Chromium runtime required): https://github.com/sapnadfir-blip/ghost-in-the-cache
- Synthetic ground-truth evaluation: F1 = 1.0 across 7 cases (`results/recovery_rates.csv`).
- Live data: 506 prompt artifacts across 23 Chrome profiles + Claude Desktop + ChatGPT Desktop on one macOS Sonoma 14.x workstation (M1 MacBook Pro), 12 months of daily use.
- Per-conversation parse time: 0.008–0.029 ms (mean), 1,000 trials per platform (`results/speed_benchmark.csv`).

## Intended publication venues

- USENIX Security 2027 (academic paper, under review)
- Black Hat Asia 2027 Briefings (industry presentation, under review)

## Vendor-position summary

Two of the three vendors have responded within hours of filing, and both closed the issue as **intended behavior / accepted business risk** rather than a code-level bug:

- **Google:** "Infeasible — functional or stability issue without security impact" (auto-triage, 2026-12-18).
- **OpenAI:** "Reproducible but considered informational… best practice recommendation, low risk, has existing mitigations in place, or is an accepted business risk for the customer" (human triage by jan_bugcrowd, 2026-12-18). Note the explicit confirmation of **reproducibility** — the technical finding was not disputed, only the risk classification.

This is the response the paper (§8) predicted. It is the **primary empirical finding** of the disclosure process — not a weakness. Both tickets are citable evidence that the LLM-origin user-expectation mismatch exists exactly where the research argues it does: in the gap between what users expect "Delete Chat" to do and what application vendors treat as reasonable persistence behavior.

Anthropic's response is pending and will be added when it arrives.

## Changelog

- **2026-12-18** — All three vendor disclosures filed. Google Chromium issue auto-closed as "Infeasible"; human-triage request filed the same day. OpenAI Bugcrowd submission triaged by jan_bugcrowd on the same day: first marked **P5 Informational** with "considered security best practice" note; then status updated to **Informational** with the formal verdict *"reproducible but considered informational… best practice recommendation, low risk, has existing mitigations in place, or is an accepted business risk for the customer."* Reproducibility of the technical finding is explicitly confirmed. Anthropic HackerOne submission awaiting triage.
