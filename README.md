# CySaSim

A browser-based SIEM trainer for people learning SOC analyst work (tier 1 and 2). Investigate an alert, decide what happened, and contain it in a fully simulated environment. No virtual machines, accounts, API keys or paid tools.

#Live Demo
Launch CySaSim at https://debugmaster0.github.io/CySaSim/

## Set it up

You need a web browser and [Python 3](https://www.python.org/downloads/).

**1. Get the files.** Either clone the repository:

```bash
git clone https://github.com/debugmaster0/CySaSim.git
```

or select **Code**, then **Download ZIP** on GitHub, and unzip it.

**2. Open a terminal in the project folder.** If you cloned it, run `cd CySaSim`. A downloaded ZIP unpacks to a folder named `CySaSim-main`.

**3. Start it.** On macOS or Linux:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

On Windows:

```bash
py -m http.server 8000 --bind 127.0.0.1
```

**4. Open http://127.0.0.1:8000** in your browser. Press Ctrl+C in the terminal when you want to stop.

Opening `index.html` by double-clicking it will not work, because browsers block its scripts when loaded that way. If port 8000 is already in use, replace `8000` with another number, such as `8080`, in both the command and the address.

## How to use it

**New to SOC work? Start with Study mode.** Pick a scenario, such as password guessing, and select **Study**. A step box above each tab tells you what to do, why it matters, and which query or command to use.

A typical case goes like this:

1. **Incident:** read the alert.
2. **Log Search** and **Terminal:** investigate.
3. **Report:** record your evidence and judgment.
4. **Hosts**, **Accounts**, **Network** and **Email:** contain the threat, if there is one.
5. **Report:** submit and see your score.

While investigating, click an underlined value or highlight text on any tab to send it to the report. Verdict, severity, technique and other choices are yours to make.

**When you are ready, try Test mode.** It picks a scenario at random and names it only after you submit.

| Feature | What it does |
|---|---|
| Hints | Up to three in a test, each costing points |
| Hard mode | Far more ordinary activity in the logs, and no hints |
| Example report | A finished report and written summary from a sample case |
| Your progress | Shows which skills and scenarios are going well and which need work |
| Case code | A code such as `abc12-k` that replays the same case |

Your progress is saved in your browser. Clearing the browser's site data erases it.

## Screenshots

**Home screen**

<img src="screenshots/Screenshot%202026-12-22%20at%204.22.40%E2%80%AFPM.png" alt="Home screen" width="600">

**Study mode walkthrough**

<img src="screenshots/Screenshot%202026-12-22%20at%204.23.08%E2%80%AFPM.png" alt="Study mode walkthrough" width="600">

**Case report**

<img src="screenshots/Screenshot%202026-12-22%20at%204.23.23%E2%80%AFPM.png" alt="Case report" width="600">

**Log search results**

<img src="screenshots/Screenshot%202026-12-22%20at%204.23.38%E2%80%AFPM.png" alt="Log search results" width="600">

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

Server scenarios come in Windows (PowerShell) and Linux (bash) versions.

## Good to know

This is a teaching simulation. Commands and query behavior are simplified and will not match real tools in every detail. All names, hosts and addresses are made up, and nothing typed into it runs on your computer.

## License

[MIT](LICENSE)
