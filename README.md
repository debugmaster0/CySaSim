# CySaSim

A browser-based SIEM trainer for people learning SOC analyst work (tier 1 and 2). Investigate an alert, assess it, and contain it in a fully simulated environment. No virtual machines, accounts, API keys or third-party packages.

- **Study mode**: a step-by-step walkthrough for beginners.
- **Test mode**: no walkthrough, up to three hints that cost points, scored out of 100.

## Screenshots

**Home screen**

<img src="screenshots/Screenshot%202026-12-22%20at%204.22.40%E2%80%AFPM.png" alt="Home screen" width="600">

**Study mode walkthrough**

<img src="screenshots/Screenshot%202026-12-22%20at%204.23.08%E2%80%AFPM.png" alt="Study mode walkthrough" width="600">

**Case report**

<img src="screenshots/Screenshot%202026-12-22%20at%204.23.23%E2%80%AFPM.png" alt="Case report" width="600">

**Log search results**

<img src="screenshots/Screenshot%202026-12-22%20at%204.23.38%E2%80%AFPM.png" alt="Log search results" width="600">

## Run it

```bash
npm start
```

Then open http://127.0.0.1:8000. Python 3 serves the files; `python3 -m http.server 8000 --bind 127.0.0.1` does the same without npm. Opening `index.html` directly from disk will not work, because browsers block module scripts there.

To publish it free with GitHub Pages: repository Settings, Pages, deploy from your main branch, root folder.

## Scenarios

| Scenario | MITRE ATT&CK | Level |
|---|---|---|
| Password guessing (brute force) | T1110.001 | Beginner |
| Password spraying | T1110.003 | Beginner |
| Credential stuffing | T1110.004 | Intermediate |
| Account takeover | T1078 | Intermediate |
| Lateral movement | T1021 | Advanced |
| Privilege escalation | T1068 | Intermediate |
| Unauthorized account creation | T1136 | Beginner |
| Data exfiltration | T1048 | Intermediate |
| Command and control beacon | T1071 | Intermediate |
| Network reconnaissance | T1046 | Beginner |
| Denial of service | T1499 | Beginner |
| Distributed denial of service | T1498 | Intermediate |
| Phishing email | T1566.002 | Beginner |
| Persistence: scheduled task | T1053 | Intermediate |
| Ransomware | T1486 | Advanced |

Six harmless look-alikes are mixed in, where the right answer is to take no action:

| Harmless case | Looks like |
|---|---|
| Approved vulnerability scan | Network reconnaissance |
| Off-site backup | Data exfiltration |
| Employee working abroad | Account takeover |
| Forgotten new password | Password guessing |
| Genuine email reported | Phishing |
| Launch day traffic | Denial of service |

While investigating, click an underlined value or highlight text on any tab to send it to the case report. Judgment fields such as verdict, severity and technique are always chosen by hand.

Study mode lets you pick a scenario. Test mode picks one at random and names it only after you submit. Each case has a code such as `abc12-k` that replays it. Server scenarios come in Windows (PowerShell) and Linux (bash) versions.

## Modes and tools

- **Hard mode** (test): the same cases with far more ordinary activity and no hints.
- **Example report** (home page): a finished report and written summary from a sample case.
- **Written summary:** not scored; after submitting, compare it with a model summary for your case.
- **Your progress:** skills and scenarios that are going well or need work, based on first attempts at test cases. Saved in your browser.

## Adding a scenario

1. Copy a file in `src/scenarios/`, for example `password-guessing.js`.
2. In `build(w)`, add the attack's logs and state using the helpers in `world.js`, then list the report questions, investigation steps, containment actions (from `kit.js`) and three hints.
3. Add it to the end of the list in `src/scenarios/index.js`.
4. Run `npm test`. It checks that the walkthrough can be completed and scores 100.

## Layout

| Path | Purpose |
|---|---|
| `src/scenarios/` | One file per scenario, plus the shared company and building blocks |
| `src/case.js` | Turns a scenario and seed into a playable case |
| `src/actions.js` | Every change to the environment |
| `src/kql.js` | A beginner subset of KQL |
| `src/shell.js` | Simulated PowerShell and bash |
| `src/study.js` | Walkthrough progress |
| `src/scoring.js` | Scoring |
| `src/main.js` | Interface |

## Tests

```bash
npm test
```

Needs Node 20 or later.

This is a teaching simulation. Commands and query behavior are simplified and will not match real tools in every detail. Nothing typed into it runs on your computer.

## License

[MIT](LICENSE)
