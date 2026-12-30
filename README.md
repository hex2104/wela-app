# LENS — Log Event Navigation System

For SSD claims: give LENS the Windows event logs of a PC, and it rebuilds every **power cycle** (normal shutdown, restart,
hard shutdown, sleep / hibernate / Modern Standby), shows what the **SSD** was doing around each one, **which drive** it was
(**Samsung** drives highlighted), and which app, update or service triggered it.

- **No installs on Windows.** Pure Python standard library; `.evtx` is read with Windows' own `wevtutil`.
- **Runs on your PC, or on one PC for the whole team.** For one person the page is served on `127.0.0.1` only.
  [For a team](#lens-for-a-team) one PC runs LENS and the others open its address in Edge or Chrome. LENS makes two kinds of calls:
  to Samsung Jira for the [sign-in](#sign-in-your-secds-account-checked-by-samsung-jira), and, once you connect it, to the
  [CodeMate proxy](#ai-codemate-through-the-proxy) on the same PC, with names and serial numbers masked.
- **It names the issue,** not "a warning before a hard shutdown": [issues by name](#issues-by-name).
- **Every verdict has its reason:** the events behind it, the events that should be there and are not, and a score that
  says [why it is what it is](#confidence-every-score-has-its-reason). What the log can't show is **Undetermined**, not guessed.

| Tab | What it answers |
|---|---|
| **Overview** | the whole case in bullets: the failures, what was logged right before them, the drive, log quality; then the AI's own summary. The pencil beside the case's name changes it (a case analysed without one has its PC's); **Analyse again** puts the same logs through today's rules, with LENS's lens over the page and every step in it, or in the background |
| **Timeline** | what happened when; **Compare pass / fail** sets [a failed power cycle beside one that passed](#compare-a-failed-power-cycle-beside-one-that-passed) |
| **Power cycles** | every one, with its confidence and why; a click opens everything around it |
| **Drive** | every drive as a card: click one to see only its events, again for all; each event tied to its power cycle |
| **Apps & updates** | every app, update and service event, tied to its power cycle |
| **Data quality** | what is missing from the logs, and whether Windows' own uptime counter agrees with LENS |
| **References** | what each event ID means and what LENS uses it for |

## Run it

Needs Python 3.9 or later (python.org installer, tick "Add to PATH"). Nothing else to install. This is LENS for one person; for
several, see [LENS for a team](#lens-for-a-team).

```bash
python run_lens.py
```

Your browser opens at `http://127.0.0.1:8765`: sign in with your **SECDS username and password**
([below](#sign-in-your-secds-account-checked-by-samsung-jira)), paste a folder or `.evtx` paths (or use **Browse**), and
click **Analyze**. From a folder (e.g. a copy of `C:\Windows\System32\winevt\Logs`) LENS reads only **System**,
**Application** and **Storport** (Operational and Health) and skips every other log; a file you add by itself is always
read. LENS's lens lies over the page meanwhile, with every step in it; **Continue in the background** (or Esc) gives the page
back. **Try demo data** opens a synthetic case with every tricky scenario.

There is one setting: how long before each power-off and after each start LENS looks at the drive's events (60 seconds;
30 s, 2 min or 5 min to choose). [Everything else](#settings) has one right value and is in a file, not on the page.

In **VS Code**: open this folder, then press **F5** and pick **LENS: start UI**. The Run menu also has a CLI launch and a test launch.

### A new version, with nothing lost

**With Git, by a double-click.** Get LENS once with Git (no account, no login: the repository is public). Open Command Prompt or
PowerShell; both start in your user folder, and the new folders are made there:

```bat
git clone -b ai-integration https://github.com/hex2104/wela-app.git LENS/lens-app
```

Put the CodeMate proxy beside it, and everything has one place of its own:

```
C:\Users\<you>\
  LENS\
    lens-app\     the program: the only folder an update changes
    proxy\        the CodeMate proxy, with opencode-openai-shim in it: LENS finds it here by itself, and no update touches it
  LENS-data\     the cases, the answers, the model and the settings (LENS makes it)
```

From then on a double-click on **`update-lens.cmd`** in `lens-app` gets the newest version, says what is new, and starts LENS as it ran
before (alone, for the team in the window, or in the background). It first makes a copy of the answers and the model, does not run while
LENS is open, leaves a program file that somebody changed by hand alone and says so, and takes a version that does not start on this PC
back by itself. `update-lens.cmd back` goes to the version before, and stays there
until there is a newer one. LENS itself never looks for a new version and never contacts GitHub: only this script does, when you start it.

**Without Git,** by the ZIP. What people make and what LENS learned is not in the program's folder. It is in **`LENS-data` in your user folder**
(`C:\Users\<you>\LENS-data`): the cases and their logs, the engineers' answers, every version of the model, the team's names for
issues, the team's list, and the settings. LENS says where when it starts, and in AI panel → Learning. So:

1. Close LENS.
2. Delete the old program folder, and unpack the new one. (Does the CodeMate proxy sit inside the old folder? Keep that. LENS says so
   when it starts.)
3. Start it.

**Once, from a version that has a folder `cases` beside `run_lens.py`:** the data is still in there. Copy that folder, and
`lens_ai.json`, `lens_host.json` and `lens_config.json` if they are there, into the new program folder before you delete the old one.
At its start LENS puts them into `LENS-data` and says so. Was the new version started before that? Copy them all the same: LENS adds
what `LENS-data` does not have, and replaces nothing.

- **Every day** LENS copies the answers, the model and the names into a zip in `LENS-data\cases\_backup`; 14 are kept. To go back to one,
  close LENS and unpack it into `LENS-data\cases`.
- **Another place:** `python run_lens.py --data D:\LENS-data`, every time, or once and for all the environment variable `LENS_DATA`.
- One LENS at a time works with it: a second start opens the one that runs.

### Command line

```bash
python -m lens analyze "D:\Claims\DELL-123\Logs" --out report.html --tz 330
python -m lens analyze System.evtx Application.evtx --out report.xlsx
python -m lens analyze System.evtx --out report.xlsx --names   # keep people's account names (hidden by default)
python run_lens.py host --check                                # LENS for a team: what is there, what is missing
python run_lens.py team add NAME                               # who may sign in to it (the app has the same list)
python run_lens.py backup                                      # copy the answers, the model and the list (--all: the cases too)
python -m unittest discover -s tests -v
```

### Getting the logs from a machine

```bat
wevtutil epl System System.evtx
wevtutil epl Application Application.evtx
wevtutil epl Microsoft-Windows-Storage-Storport/Operational Storport.evtx
wevtutil epl Microsoft-Windows-Storage-Storport/Health Storport-Health.evtx
wevtutil epl Microsoft-Windows-Partition/Diagnostic Partition.evtx   (names every drive: with two or more, only this says which one an event is about)
wevtutil epl Setup Setup.evtx                                         (optional: Windows servicing "needs a restart" events)
```

Setup is not read from a folder: add it as a file of its own. Export whole logs, not a filtered view:
a filter that leaves out events 41, 1074, 13 or 6006 takes away what the verdicts rest on (LENS says so when it sees it).

## LENS for a team

One PC runs LENS. Everybody else opens `https://<its address>:8765` in Edge or Chrome and installs nothing.

### Start it (Windows)

1. Put LENS on that PC's own disk, with a short path, such as `C:\Users\<you>\LENS\lens-app`, and the CodeMate proxy beside it
   (`LENS\proxy`). Not in OneDrive and not on a network drive.
2. Double-click **`host\start-lens.cmd`**. The first start asks for your SECDS username (you become the admin), whether LENS starts the
   CodeMate proxy with it, and whether to let the other PCs in: one rule in Windows' firewall, for which Windows asks for an
   administrator's permission.
3. In LENS: your initials (top right) → **Team**. Add the others by their SECDS username; the same window shows the address they open.
4. On each colleague's PC, once: the folder `host\for-the-team` holds LENS's address as an icon, its certificate, and
   `trust-certificate.cmd`. After that Edge and Chrome open LENS without a warning.
5. To run it without a window: **`host\setup.cmd`**, number 2 (Windows asks for an administrator's permission). LENS then starts
   whenever that Windows user logs on, and again within a minute should it stop. Lock the PC, do not sign out; a laptop stays plugged
   in, with its lid open. The same menu stops LENS and takes everything back.

Number 5 of that menu, or `python run_lens.py host --check`, looks at all of it: the folder, the address, the firewall, the certificate,
the list, Jira, the AI, the disk and the daily copy. On another system than Windows, `python run_lens.py host` does the same as step 2;
letting the port through is yours to do. A guide to print is in `docs/src/LENS-for-a-team.html`.

### Several people at the same time

| | |
|---|---|
| **Sessions** | Everybody signs in with their own SECDS account, and every browser has a session of its own, for 12 hours. LENS takes the person from the session with every request, never from what the page says. Taken off the list, the next click is refused |
| **Logs** | go from each one's own PC into a folder only their analysis can use. Of a folder, only the logs LENS needs are sent |
| **Analyses** | each in a process of its own, two at a time. The others wait in one line, where whoever was served longest ago goes next, and the page says how many are before you. One that breaks or is stopped takes nobody with it |
| **Cases** | are the team's: everybody sees and opens them (**Everyone** / **Mine**). Only who analysed one can change its name; they or an admin can delete it. Anybody can analyse it again: it stays with who analysed it first, and keeps its name and its answers |
| **Two answers for one power cycle** | the second person is shown the first one's answer before anything is replaced, and the earlier ones are kept. The same goes for the name of an issue |
| **The AI** | one line too: one question at a time, people before LENS's own summaries |
| **What a colleague did** | is on every open page within 12 seconds, without a reload: the page asks LENS one small question, "anything new?". The AI is not asked, and a case's AI parts are read again only when somebody said something new about it |

### One model for everybody

There is one model, on the PC that runs LENS. Nobody has a copy of their own, and nobody waits for a training.

- Everybody's answers go into one library, each with its name. A correction starts a training at once; answers that agree, after five
  of them or after 10 minutes; so does a quarter more power cycles in the saved cases.
- A training runs in a process of its own, one at a time. What is answered meanwhile goes into the next one. Until it is done, everybody
  goes on with the version in use.
- The new version is used only if it gets no fewer of the engineers' answers right. Then it takes the old one's place between two
  requests, for everybody at the same moment. Every version is kept, and an admin can go back to an earlier one.

### Who may do what

| Everybody on the list | An admin also |
|---|---|
| analyse, open every case, ask the AI, answer for the model, name issues, delete their own cases | delete other people's cases, change the AI connection, start and stop the proxy, train or go back to an earlier model, keep the list |

### Settings: `lens_host.json`

In [`LENS-data`](#a-new-version-with-nothing-lost), made at the first start; LENS reads it when it starts.

| Setting | At first | |
|---|---|---|
| `port` | 8765 | |
| `names` | none | other names people reach this PC by, such as `"lens.example.com"`: LENS answers to them, and its certificate has them |
| `certificate`, `key` | none | a certificate from the company (PEM files) in place of LENS's own |
| `analyses_at_once` | 2 | each takes a processor core |
| `questions_at_once` | 1 | to the AI. Whether the real proxy answers two at a time is not known here |
| `largest_upload_gb` | 4 | the logs of one analysis |
| `start_proxy` | as answered | start the CodeMate proxy with LENS, by its own `start.ps1`, and again should it stop |
| `backup_to` | none | a second disk or a share for the daily copy |

- **Daily copy:** the answers, the model and the list go into a zip in `cases/_backup` every day; 14 are kept. The cases and their logs are
  not in it: `python run_lens.py backup --all`.
- **An update:** `host\setup.cmd`, number 3 (stop); then `update-lens.cmd`, which also starts LENS again: in the background if number 2
  was ever chosen on this PC (Windows asks for permission), else in its window. By ZIP: the new program in the old one's place, under the
  same name, and number 2 (start). The cases, the answers and the model are [not in it](#a-new-version-with-nothing-lost).
- **Another PC,** such as a test PC: stop LENS, copy the program to it and `LENS-data` into the user folder there, and start
  `host\start-lens.cmd`. LENS makes a
  certificate for the new PC, so hand out `host\for-the-team` again. On the old PC: `host\setup.cmd`, number 4.

### Why not Flask

LENS answers the team with Python's own `http.server`, one thread per connection. Flask would change how the routes are written, not
what makes several people work: the sessions, the fair line, the processes for the analyses and the one trainer would still be to
write. Flask's own server is [not for production](https://flask.palletsprojects.com/en/stable/deploying/), so it would take a second package
such as Waitress, which [does no HTTPS](https://docs.pylonsproject.org/projects/waitress/en/stable/reverse-proxy.html), and so a third
program in front of it. LENS today needs nothing but Python.

Python says of `http.server` too that it is [not recommended for production](https://docs.python.org/3/library/http.server.html): it only
does basic checks. LENS adds what is missing for a team on the company's network: HTTPS, the list, limits on size, time and connections, and
its own checks of every request (`tests/test_team.py`). It is **not for the internet**, nor for a whole department. For that, put the
company's web server (IIS, nginx) in front of it.

### Measured

Six people at the same moment, each with the logs of another PC (117,075 to 128,535 events, 49 to 54 MB of XML), on a Mac laptop with 10
cores and stand-ins for Jira and CodeMate:

| | |
|---|---|
| an analysis | 2.4 to 3.0 s; two at a time, so the last of the six had its result 9.3 s after the start |
| the results | the same as each log analysed alone |
| a page's answer meanwhile | 8 ms in the middle, up to 80 ms for 95 of 100, 406 ms at most |
| 24 engineers' answers written at once | all kept |
| memory of LENS | 334 MB |

Windows reads `.evtx` through `wevtutil`, which takes longer: [not measured](#speed).

## What LENS adds to an AI assistant

An AI assistant can read a log excerpt and write about it. LENS does the part before that, which has to be exact.

| | LENS | A log given to a general AI assistant |
|---|---|---|
| How much it reads | every event of every file | what fits into its input. A log of 218,626 events is about 27 million tokens as XML, and 4 million even as one short line per event (at the usual 4 characters per token) |
| The same log twice | the same verdicts and scores | the answer can differ from run to run |
| "2 of 5 failures had it, 0 of 8 normal stops" | counted, over the whole log | estimated from what it read |
| Proof | each verdict opens its events, and names the ones that are missing | citations have to be checked by hand |
| Checking itself | its power cycles against Windows' own uptime counter; tests against simulated PCs whose truth is known | no truth to test against |
| When the log can't say | **Undetermined**, and why | depends on the answer |
| The next claim | what engineers corrected, and what many PCs' logs prove, is used on the next case | each chat starts from nothing |
| Case data | stays on the PC; the AI gets masked facts | the log is handed over |

A better prompt improves the wording and the format. It does not make the log fit, count for the model, or make two runs
agree. So LENS uses an AI for what it is good at: CodeMate gets the facts LENS has counted (about 3,400 tokens for the log
above), explains them, and every event it cites is checked against what it was sent.

*The right column is how language models work in general. It is not a test of DS Assistant: LENS has not been compared with
it, and its input limit is not known to this project.*

## Sign-in: your SECDS account, checked by Samsung Jira

LENS has no accounts of its own. Sign in with your **SECDS username and password**: LENS's server asks Samsung Jira
(`https://ssirjirasw.samsungds.net`) whether they are good, and lets you in only if Jira says yes. Your name and
email come from Jira's answer (top bar).

Jira's sign-in page (`login.jsp`) is for browsers. Jira Data Center takes a password from a program in three ways,
and LENS tries them in this order, stopping at the first that answers:

| # | Request | Jira versions | Turned off when |
|---|---|---|---|
| 1 | `GET /rest/api/2/myself` with `Authorization: Basic` | all | an admin unticks *Allow basic authentication on API calls* |
| 2 | `POST /rest/auth/1/session` `{"username", "password"}` | up to 10.1 | Jira 10.2+ with two-step verification |
| 3 | `POST /rest/tsv/latest/authenticate` `{"username", "password"}` | 10.2 and later | the login form is turned off (SSO only) |

- **A wrong password is Jira's answer:** LENS stops there and tries no other way, so one mistake counts once. After 5
  wrong passwords in 5 minutes LENS waits a minute before asking Jira again for that username, so the account does
  not get locked. When Jira wants a CAPTCHA after wrong passwords, LENS says so: sign in to Jira once in your browser,
  answer it, then try again.
- **The password** goes to Jira over HTTPS, with certificate checks on, and nowhere else: a redirect to another site
  is not followed, and when something other than Jira answers (a sign-on page or a firewall) LENS stops. LENS signs out
  of Jira again straight after, and never stores or logs the password.
- **Sealed in the browser:** the sign-in page encrypts the username and password (RSA-OAEP, with a key LENS's server
  makes at start and keeps in memory only) before sending them, so the request, as the browser's developer tools
  (Network, Payload) show it, holds only ciphertext. Each sealed sign-in works once: a recorded request cannot be sent
  again. The password field itself can still be read while it is filled in, as on any site.
- **A sign-in lasts 12 hours**, or until **Sign out** in the account menu (your initials, top right). Untick *Keep me
  signed in for 12 hours* and it ends when the browser closes. A restart of LENS keeps it: `cases/_auth/sessions.json`
  holds only a hash of each session's code. Every request to LENS's server needs a session.
- **When Jira can't be reached** (off the company network or VPN), nobody can sign in.
- **Try it in the terminal** - it asks for the username and password (not shown) and keeps nothing:

```bash
python run_lens.py auth-check
```

Under its answer it lists each request LENS sent, which way it took, and what came back: the status, whether Jira
itself answered, Jira's headers and message, cookie names and the page's title, never the password or a cookie's
value. If all three ways are turned off, Samsung Jira takes no password from any program; its administrators can
allow it under **Administration > System > Authentication methods > Allow basic authentication on API calls** (or
allow just `/rest/api/2/myself`). Send those lines if the answer is unclear. The Jira address is `JIRA` in
`lens/auth.py`.

## AI: CodeMate through the proxy

LENS's AI is CodeMate, reached through the **CodeMate proxy** on the same PC: `proxy/opencode-openai-shim` (`shim.mjs`), a
small OpenAI-compatible server in front of OpenCode. LENS finds it next to its own folder (`../proxy/opencode-openai-shim`,
by the `shim.mjs` in it) or where **AI panel → Connection → Settings** says, reads its port and key from the proxy's
`settings.json` (never shown or logged), and talks to `127.0.0.1` only. LENS works without it: every verdict, the bullets
on the Overview and the comparison are its own.

The AI panel (the sparkle button in the top bar):

| Tab | What it does |
|---|---|
| Summary | the whole case, or the power cycles you choose (type an ID, a chip per kind, tick any), each with its decision; **Download** as PDF, HTML, Excel, CSV or JSON |
| Chat | any question - an error, an event ID, a driver, the SSD, memory, a power cycle - about the case, one power cycle or nothing in particular |
| Learning | [what LENS has learned](#self-learning-the-ai-proposes-the-logs-decide): event types, engineers' answers, the ML model with its versions |
| Connection | the proxy's state, Start / Stop (its `start.ps1` / `stop.ps1`), the connection test, settings |

The Overview's last row is the AI's summary of the case, written once per case from what LENS has counted. A power cycle's
panel has an AI card: what the log points to, the AI's summary, **Is this the cause?** for the engineer, and **Ask about Tn**.
A sleep's card has the summary and the questions: it woke, so there is no cause to decide, and it teaches the model nothing.
The events the AI cites are shown as Windows names them (`Kernel-Power 41`): a click opens the event in the panel's lists. Of logs in
which nothing failed the AI is asked to say just that, and not to look for a problem.
Below it come the drive, the apps and updates, and at the end the confidence with its reasons and the sequence of events.

- **No case data before the test.** The connection test asks the AI to read a file LENS puts in the proxy's empty
  `workdir/`; case data is sent only if it cannot, and the test runs again when the proxy changes.
- **Masked:** the PC's name, drive serial numbers and people become `[PC-1]`, `[SERIAL-1]`, `[USER-1]` ... People are found wherever an event
  names one (`lens/people.py`): an account with its domain or without, a SID, an e-mail address, a profile folder. What you type into a
  question yourself goes as you typed it.
- **How a question travels:** an OpenAI chat request with LENS's instructions as the system message; tasks that must
  answer in JSON (review, event learner, summary, test) ask for JSON mode at temperature 0.2; headers `X-Lens-Task` and
  `X-Lens-Timeout-S` name the task and how long LENS waits (180 s); Cancel closes the connection and the proxy aborts.
  A proxy without these extras still works.
- **Logs:** every question and answer in `cases/_ai/log.jsonl`; what the AI learned in `cases/_ai/` (models,
  `library.json`, `learned.json`); settings in `lens_ai.json`.

```bash
python run_lens.py ai-check            # the connection test in the terminal
python run_lens.py proxy status        # or: proxy start / proxy stop
```

## Self-learning: the AI proposes, the logs decide

The rules know the events that matter most. Two things are learned from the cases themselves; the made-up demo case teaches
nothing.

**New event types** (`lens/learning.py`), after each analysis, in the background, once the AI is connected:

1. **Identify.** The AI is asked what a warning or error the rules don't have means. It is asked twice, apart from each other, and
   a third time if the two answers differ. It is never told how often the event came before a failure.
2. **Check.** LENS counts, over all saved cases, how often the event came right before a hard shutdown, and how often while the same
   PC ran normally. Two PCs at least have to show it, and of the types that count, at most 5% can be there by chance (e-values
   combined over PCs, then the e-BH rule).
3. **Use.** Only a type that both the AI and the logs call a problem counts in the verdicts, as a warning at most. The others give a
   name and a meaning, nothing else.
4. **Again.** Every new case adds to the counts, so a type can earn its place later, or lose it.

An engineer's **Count it** or **Reject** settles a type for good, and **Pause** stops the loop.

**What engineers say of a power cycle** (`lens/decision.py`, `lens/ml.py`). The rules, a small ML model and the AI reviewer each say
what a power cycle points to. When they differ, LENS says so and asks. An engineer's answer always wins, and:

- a **correction** retrains the model at once, and reaches every power cycle much like that one; answers that agree retrain it after five;
- how far the rules and the AI are trusted is learned from those answers;
- a new version is **used only if** it gets no fewer of the engineers' answers right than the one before, tested without having seen the
  newest ones. Every version is kept, and one click goes back.

What a simulation gives (made-up PCs, and an AI assumed to be right 85% of the time; 160 real warning signs hidden among routine events):

| PCs with cases | 3 | 6 | 12 | 30 |
|---|---|---|---|---|
| Real signs that count | 27 | 77 | 121 | 149 |
| Wrong ones that count | 0 | 0 | 0 | 0 |

It has not learned from real claims yet.

## How power cycles are identified

1. **Merge** all logs into one UTC timeline. Check coverage per log, gaps in record IDs, cleared and filtered logs, damaged
   files and clock changes. A log that was damaged or cut short, `.evtx` or `.xml`, is read up to that place, and LENS says where it ends.
2. **Find every start.** Kernel-General 12, EventLog 6005 / 6009 and Kernel-Boot 27 that follow one another with no stop or
   sleep between them are one start, also when a slow PC writes them minutes apart. A start whose own events are lost is
   still found when Windows logs 41 or 6008 (which it only does right after one), or logs anything at all after it had
   stopped. The event log service being restarted is not a start: Windows' uptime counter shows the PC ran on.
3. **For every start, decide how the PC went off before it:**

| Evidence | Verdict |
|---|---|
| 1074 (asked for) → 109 → 6006 → 13 (Windows stopped), and the next start reports nothing wrong | **Restart** or **shutdown**, as 1074 says. Without a 1074 the kernel's event 109 says it. Without either: back within a minute is a restart, off for over an hour a shutdown, both with 30 points off; in between LENS says **restart or shutdown (not logged which)** |
| 42 with target state 6, or a start with Kernel-Boot 27 type 1 | Normal **shutdown with Fast Startup**: Windows saves its core and logs no 6006 or 13. It is not a sleep and not a failure |
| The same, and the next start could not use what was saved (Kernel-Boot 29, or 41 with `SleepInProgress` 6 and a `BootAppStatus`) | Still a normal shutdown, **not a crash**: Windows started from scratch, and its 41 and 6008 are about the state it lost. Flagged, because that state is read back from the system drive. When the power button was pressed in the minute before that start, it can also have hung and been switched off: **Undetermined** |
| 41 and / or 6008 after the start | **Hard shutdown**. Event 41 says how: a crash code → **crash**, with its name; no code, but Windows failed to write a crash dump (volmgr 161) → **crash, its code was not saved**; the power button held → **long-press**; asleep → **did not wake from sleep / hibernate**; none of these → power loss, hang or forced reset, which the log can't tell apart |
| Asked to stop (1074, 109), then 41 | **Hung** on the way down |
| 6008 alone, after a complete stop (13 and 6006) | Normal stop, with points off: the two don't fit together |
| Nothing at all on either side | **Undetermined**: nothing says how it ended |
| A shutdown had begun (1074, 109, sign-out or 42), and there is neither a stop event nor a 41 | **Undetermined**: it hung, or it finished and only its next Fast Startup failed. Only 41 tells the two apart |
| Records missing exactly there, or the log starts there | **Undetermined**: the missing records can hold a whole other power cycle |

   **Undetermined** has no score, and its reason stands beside it.

   When the PC went off is the last event it logged, or the later time Windows itself noted in 6008. Event 41 gives the
   *last press* of the power button, which is not always a hold: LENS takes it for one unless Windows logged anything more than
   30 s after it, or the press only asked for the sleep or the Fast Startup shutdown that followed.
4. **Sleep:** 42 → 107 → Power-Troubleshooter 1, with the target state telling sleep, hibernate and Fast Startup apart. Any one
   of them is enough to rebuild the episode, because Power-Troubleshooter 1 carries both times. Modern Standby is 506 / 507; a
   resume from hibernate is Kernel-Boot 27 type 2. A sleep followed by a fresh start is one that never woke.
5. **Check:** Windows logs how long it has been running (6013, at every start and once a day). Counted back, each reading must
   land on a start LENS found, with none in between. It checks the result from outside: Data quality shows how many readings
   agree. (One rule reads it too: when the event log service started minutes after Windows, it says when Windows did.)
6. **The drive around every power cycle:** every storage event - all Storport events at every level, disk
   7/11/51/153/157, stornvme/storahci 129, NTFS, volmgr and WHEA - in the 60 s before power-off (or sleep) and the
   60 s after the start (or wake), each with its offset and key fields (SCSI opcodes decoded). The drive is labelled
   *healthy / slow / reset / error / missing*. Information events are its **normal activity**: listed, but they don't
   change the label. NTFS 98 logged as Information ("Volume C: is healthy", at every start) is normal activity; logged
   as an error it is "volume needs repair".
   - **A driver LENS does not know by name**, such as AMD's `rcraid` or Intel's `iaVROC`, counts where its warning is about a storage port
     (`\Device\RaidPort0`). Not those of USB drives, network drives and virtual disks.
   - **Storport's own summaries** (504, 505, 506) are Information whatever they count, so LENS reads their counters: read and write errors,
     timeouts, resets, and requests that took 10 s or longer count as a warning. When they happened is not in the summary, and LENS says so.
7. **What was logged before it.** For hard shutdowns and undetermined power cycles LENS says what the drive logged in those 60 s, never
   that it was the cause: **Drive errors** (a reset, an error or a surprise removal, or a crash code whose Microsoft page names
   storage), **Hardware errors** (WHEA), slow I/O and warnings, or **No drive problem logged**. The last one is no proof that
   the drive is fine: Windows keeps its logs on the system drive, so a drive that froze never saved its last events. Its own
   SMART and Error Information logs tell.
   - **Crash codes are read with their parameters.** 0x7A and 0x77 carry a status: bad sectors, drive not connected, I/O error - or
     out of memory, which is no drive fault. 0x9F, 0xEF, 0xF4, 0x133 and 0x154 are not held against the drive: their pages
     name no storage.
   - **Disk events 153, 129, 51 and 11** hold the failed command and its status as raw bytes. LENS decodes them: *Write: no
     answer in time*.
   - **What Windows can only log after the restart** is told with the failure before it: a fatal hardware error (WHEA), and the reset by the
     PC's hardware watchdog (Kernel-Power 142). Some PCs log the same old hardware error at every start: that one tells nothing.
   - **The 7 days before.** What the drive logged in those days stands beside the verdict, with how often it came in the rest of the log:
     *I/O retried ×20, the last one 27 h before it went off*. What comes all the time is left out.
   - **What was new before the first failure.** When a PC had worked and then began to fail, LENS names what was installed or updated in the 7
     days before its first hard shutdown (`lens/changes.py`): the drive's firmware, Windows, drivers, updates, services, software. Virus
     definitions, Store apps and whatever is installed again and again are left out.

   The last two never change a verdict or its score, and LENS does not say that they were the cause.
8. **Which drive?** Every storage event is tied to a physical drive, and how is shown next to it:

   | Basis | How | Shown as |
   |---|---|---|
   | Named in the event | Storport `VendorId` / `ProductId` / `SerialNumber`, Partition `Model`, a PCI ID such as `VEN_144D` (WHEA), or a Samsung `MZ…` part number | **Samsung** (solid) |
   | Disk number | the event names `\Device\HarddiskN`, and the Partition/Diagnostic 1006 inventory *of that start* says which drive was disk N (numbers can change between starts) | **Samsung** (solid) |
   | Only drive | the event names no drive (e.g. `stornvme 129` on `RaidPort0`), but only one drive is in that session, or in the logs, and nothing in the logs points at another disk | **Samsung** (outlined) |
   | Not identified | two or more drives and nothing names one, a disk number with no Partition log to say which drive it is, or a WHEA event naming e.g. an Intel root port | no badge |

   WHEA events are never guessed: their PCIe device may be a Wi-Fi card or the GPU. The same drive seen as
   `SAMSUNG MZVL2512` (Storport, 16 characters) and `SAMSUNG MZVL2512HCJQ-00B00` (Partition) is merged, also when one log
   reports the serial and the other the NVMe EUI-64. Change `highlight_vendor` in `catalog.py` to highlight another vendor.
9. **What triggered it?** For every power cycle, the 15 min before power-off and the 10 min after the start:

   | Evidence | Verdict |
   |---|---|
   | User32 1074 names the process that asked | **Confirmed**: Windows Update (TrustedInstaller, MoUsoCoreWorker …), software installer (msiexec …), OEM / vendor tool (Dell Command Update, Samsung Magician …), IT management (SCCM, Intune), script (shutdown.exe, PowerShell), system process crash (wininit, *"lsass.exe terminated unexpectedly"*) or user request (Start menu). The 1074 **reason code** is read too: it is the same in every Windows language, so "Update and restart" from the Start menu counts as Windows Update |
   | No 1074, but MsiInstaller 1005, Windows Update 22, a 7031 service crash that restarts the PC, an empty battery or overheating | **Logged by Windows** |
   | No 1074, but an update / install was waiting for a restart (WU 21, MSI 1038, Servicing 4) | **Seen before it** (restarts only) |
   | Hard shutdown after a system process crash (csrss, lsass …); with crash code 0xEF / 0xF4, which Windows raises for exactly that | **Seen before it**; **Logged by Windows** |
   | Hard shutdown while an update (WU 43) or install (MSI 1040) was still running | **Seen before it** |
   | Hard shutdown right after apps or services hung (1002, 7043, 7011), a display driver timeout (4101) or an app crash (1000) | **Seen before it** |
   | Application and System logs cover the window, nothing found | **No trigger found** |

   If the drive *also* logged problems right before, the verdict says so: a stalling drive makes apps hang and crash too. The verdict reads only those minutes, but the lists next to it run from the
   **previous power cycle to this one** and from **this one to the next**, so a cause that started hours earlier is still
   there. The verdict never reads past the list, so a crash before T33 is not blamed on T34.

## Issues by name

Windows calls most of what matters a warning, or only information. `RADAR_PRE_LEAK_64`, its report that an app's memory keeps growing, is an
*Information* event among thousands. So LENS does not judge an event by its level. It goes by its **signature**: its provider, its ID and
the fields that name the issue (`lens/issues.py`). For example:

> demo-editor.exe: memory leak reported 35 min before, memory nearly full 9 min before
> (33.6 GB of 34.3 GB in use, 27.9 GB of it by demo-editor.exe) and stopped responding 30 s before it went off. The drive logged nothing in
> the last 60 s. Take it up with the makers of demo-editor.exe.

| Issue | Read from |
|---|---|
| Memory leak, with the app | Windows Error Reporting 1001 `RADAR_PRE_LEAK_*` |
| Low on memory, with what holds it | Resource-Exhaustion-Detector 2004: the three biggest processes and the kernel's pools; Srv 2019, 2020 |
| Crash, with its code and what Microsoft says of its parameters | 41, 1001 `BlueScreen` |
| System process or app crashed; its file could not be read | Application Error 1000, 1005; `0xC0000006` counts for the drive |
| App or service stopped responding | Application Hang 1002, Service Control Manager 7011, 7043 |
| Display driver timed out, other kernel problems | Display 4101, 1001 `LiveKernelEvent` with its code by name |
| Slow disk, seen by an app | ESENT 507 to 510 and 533, with the seconds. Left out when the PC slept meanwhile |
| Drive and hardware errors, empty battery, overheating, an update still installing | as [below](#how-power-cycles-are-identified) |
| Any other event, whatever its level | an issue once it [goes with the failures](#an-event-nobody-has-told-lens-about); a warning or error is listed as **Other events before it** in any case |

**Each is counted over the case:** "Logged before 3 of 6 hard shutdowns and none of the 8 normal stops". Only stops that its log covers are
counted. What comes before both explains nothing: it goes last, and no decision rests on it.

### An event nobody has told LENS about

The table above is what LENS has a rule for. The next problem will be another one, so LENS also looks at **every kind of event, of every
level, Information too**, from ten minutes after the PC was started until it went off (`lens/patterns.py`), and asks one question of each:
does it come before this PC's hard shutdowns, and not before its normal stops?

> OemDockService 300, 40 min before it went off, was logged before all 4 hard shutdowns and none of the 12 normal stops.

What keeps that honest:

- **Chance.** Fisher's exact test, corrected for every kind of event that was looked at.
- **Longer sessions.** A PC that ran for a week logs more kinds of event than one that ran for a day. So every session is compared over the same
  time. What LENS then says ("none of the 12 normal stops") counts the whole of every session.
- **What a crash leaves behind.** When a PC crashes again and again, what it logs because of the last crash comes before the next one too. That is no sign.
- **Gaps.** A session counts only where that log covers it, and a normal stop with records missing never counts as one without the event.

No verdict goes by what it finds: the cause stays open, the AI is asked what the event means, and an engineer names it. From then on LENS knows it in every case. An event that goes with the failures of one PC is also named on another PC that has too few failures
to show it.

What it cannot do:

- **It needs failures to compare**: at least two, and at least three normal stops. How many are enough depends on how much the log holds, and the
  Overview says so when they are too few. With a single failure, an Information event is not shown, unless the team has named it or another PC has shown
  it. What the drive, the hardware or a driver logged earlier in that session is shown even then.
- **It finds what goes with the failures, not what caused them.** That is not in the log.
- **What was never logged is not there to find.**

**What was logged before it, in a sentence,** stands in every failed power cycle and in every report, with whom to take it up with. Under it
stands what the log cannot show, and where that is found: the drive's SMART and error logs, or the crash dump. LENS says what was logged, never
that it was the cause: once a system drive stops answering, nothing more is saved to the log.

**The team's own names.** Under an issue, **Name this issue** takes what your engineers call it ("RADAR pre-leak"), its ticket, and whose
problem it was. From then on that name is shown wherever the same issue was logged, in old and new cases, for everybody, with the number of
other PCs that had it, and LENS's sentence and verdict go by it. The same leak in another app is shown as the same kind, not as the same issue.
An event LENS has no rule for can be named too, and is an issue from then on.

**The AI gets them too.** The summary and the chat get each issue by name, how it is counted, LENS's sentence and the team's names. The review
of a power cycle is a second opinion: it gets the issues and the events, but not LENS's own sentence, and has to say which issue it was. LENS
checks that this issue is one of the power cycle's and that its reasons cite events that are there, that issue's among them. When it comes to
another cause than LENS, LENS says so and asks the engineer.

## Confidence: every score has its reason

Every verdict starts at **100%** and loses points only for a reason, and the reason stands beside the score: in the Power
cycles table, in the panel, and in every report. The points always add up to it. 100% means that everything Windows
logs for this kind of stop is there and nothing contradicts it, and it names those events. For example:

| Score | Why |
|---|---|
| 100% | *All logged: 1074, 109, 6006, 13* |
| 90% | −10: event 6006 (event log closed) is missing. Windows still logged that it stopped (13) |
| 85% | −15: no request (1074) says restart or shutdown. It is read from the kernel's event 109. Microsoft does not document that value, so this is an assumption |
| 80% | −20: event 41 is missing. It would say whether Windows crashed, the power button was held, or the PC was asleep |
| No verdict | nothing was logged on either side, or records are missing exactly here |

It says how **complete and consistent the evidence** is. It is a fixed rule, not a probability: the same log always gets the
same score. The points are in `lens/catalog.py` (`"confidence"`), the words in `lens/confidence.py`. What was logged before it
gets words, never a second percentage.

## Compare: a failed power cycle beside one that passed

**Timeline → Compare pass / fail**, or **Compare** in the panel of a failed power cycle. LENS opens with the most telling failure and
the last normal one before it; both can be changed. A sleep that never woke is set beside a sleep that did.

- **The answer first,** in one or two sentences: what the failed one had and the passed one did not, and how many of the case's hard
  shutdowns and normal stops had it. An event that comes before every stop explains nothing.
- **Four questions,** each answered *yes* or *no* for both sides: did Windows shut down properly, was the drive fine in the last
  60 s, were apps and updates fine in the last 5 minutes, was the next start clean? A click on an answer opens its events.
- **The picture:** the 5 minutes before power-off and after the next start of both, on the same scale.
- **The lists:** the warnings and errors only the failed one had, then every event of both.
- When nothing sets the two apart it says so: a power cut, and a PC or a drive that froze at once, look the same in a log.

## Using it

- **Search:** the Power cycles, Drive and Apps & updates tabs and the panel have a search box. A number finds
  exactly those event IDs (`41`, or `41, 6008`); anything else is a text search. In the panel it searches the whole stretch
  between two power cycles, not only the events loaded.
- **The timeline line:** drag the black line (or click anywhere, or step with ← →; Shift steps a power cycle) and the
  System, Application and Storport events within ± 5 s (1–60 s to choose) are listed under it, with their offset and
  their time to the millisecond. **Range** (or Shift-drag) gives a start and an end line instead.
- **What each event says:** the text Event Viewer shows on its *General* tab is added while you work (see
  [Speed](#speed)); a click on an event opens it with all its fields. A provider the analysing PC does not have gives no
  text; Data quality counts the events with one, per file.
- **What each event ID means:** click any event ID. About 230 are explained, from the providers' own message texts, in
  `lens/reference.py`; a `"references"` list in `lens_config.json` adds or replaces lines.
- **Keyboard:** Tab reaches everything a mouse can click, Enter or Space opens it, ← → move along the tabs, Esc closes the
  panel, and the focus returns to where it was. In the chat, Enter asks and Shift + Enter starts a new line.

## Settings

On the page: the drive window only. The rest is in `lens/catalog.py`, with a comment on each; override any of it with a
`lens_config.json` in [`LENS-data`](#a-new-version-with-nothing-lost):

```json
{ "settings": { "drive_window_s": 120, "software_window_s": 1800, "compare_window_s": 600 }, "confidence": { "no_6006": 5 } }
```

## Speed

Having Windows word every event's message is what took most of the time: it looks each one up separately, and no verdict
needs the words. So LENS now reads the bare events first (several logs at once), shows the case, and adds the messages in the
background; a line under the case name says so while it runs.

| 218,626 events, 701 power cycles (110 MB of XML, simulated), on a Mac laptop | |
|---|---|
| from the click to the finished Overview | 6.5 s |
| of it reading / analysing / saving | 2.4 / 1.4 / 1.5 s |
| opening the case again, or any tab | under 0.4 s |

Looking at every kind of event came later and adds about half a second to the analysis of a log of that size.

**Not measured: Windows itself.** The step that changed (`wevtutil`) only exists there. Data quality shows, for every case, how
many seconds the analysis took and how many of them were reading.

A saved case keeps its events in compressed blocks of 256 with a small index (`events.jsonl.gz` stays one ordinary gzip
file): an open case holds only the index, and each request decodes just the blocks it needs. A case saved by an earlier
version still opens as it was; where today's rules say more, LENS offers to analyse it again.

## Security

- **Only its own page:** for one person the server listens on `127.0.0.1`. It answers nothing under `/api` to another site, another
  host name or a form post. Without a session it answers only the sign-in.
- **For a team:** HTTPS only (TLS 1.2 or later), and a session cookie no script can read. Only people on the list come in, after Jira has
  checked their password; 20 wrong sign-ins from one PC in five minutes and that PC waits. Nobody can name a path on the PC that runs LENS:
  logs are uploaded, checked to be event logs, and limited in size. `cases/_log/lens.log` keeps who did what and when, never a
  password or a session. What was asked of the AI, by whom, and its answer is in `cases/_ai/log.jsonl` on that PC.
- **The page can only talk to LENS:** its Content-Security-Policy allows no script, style sheet, frame or call from or to
  anywhere else. Text from a log is always shown as text.
- **Logs are not trusted:** XML with a document type or entities (an "entity bomb") is refused, a file name never becomes
  part of a command, and text that a spreadsheet would run as a formula is marked as text in the CSV export.
- **No secrets in the code or its history.** Passwords are never stored or logged; sessions are kept as hashes. A test looks for
  keys and tokens in every file.
- **Reports leave out people's account names** unless you tick them, wherever the log or the AI names them. Kept: the engineers who
  answered. The browser that prints a PDF is kept off the network: it looks up no address, not even its maker's.

`tests/test_security.py` and `tests/test_team.py` try each of these.

## Where the rules come from

Windows' behaviour is taken from Microsoft's documentation where there is any, and from published tests on real PCs where there
is none. What is only inferred is marked.

| Rule | Source |
|---|---|
| Event 41, its fields, and what a 0 in them means | [Microsoft: event ID 41](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart), [its field list](https://geoffchappell.com/studies/windows/km/ntoskrnl/events/microsoft-windows-kernel-power.htm) |
| 41's power button time is the last press; whether it was held down is a field of its own | [Microsoft: diagnostic events](https://learn.microsoft.com/en-us/windows/privacy/required-diagnostic-events-fields-windows-11-22h2), which describe both |
| Kernel-Boot 27: type 0 cold start, 1 Fast Startup, 2 resume from hibernate | [Microsoft: Fast Startup and wake from hibernation](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/distinguishing-fast-startup-from-wake-from-hibernation) |
| Event 42's target state: 4 sleep, 5 hibernate, 6 Fast Startup; Kernel-Boot 29 when a Fast Startup fails | [tested on Windows 10 22H2 and 11 23H2](https://qiita.com/QiitaYkuyo/items/f39a2fc071a17f7ab233), matching [SYSTEM_POWER_STATE](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ne-wdm-_system_power_state) |
| 41 after a normal shutdown whose Fast Startup failed | [Dell community: 29 and 41 after a normal shutdown](https://www.dell.com/community/XPS/XPS-9570-Fast-startup-False-Kernel-Errors/td-p/6234098) |
| **Inferred:** 41's `SleepInProgress` is the state Windows was going to (4 sleep, 5 hibernate, 6 shutdown with Fast Startup), its `BootAppStatus` why the next start could not use what was saved | the numbers of SYSTEM_POWER_STATE; two owners whose PCs log 6 after normal shutdowns ([one](https://learn.microsoft.com/en-us/answers/questions/3755671/), [two](https://www.windowsphoneinfo.com/threads/event-41-kernel-power-the-system-has-rebooted.30754/)). Not documented. [A third](https://learn.microsoft.com/en-us/answers/a/7739031) logged it when a game had crashed and the button was pressed: hence no verdict when the button was pressed right before the start |
| 27 can be missing on Windows 11 | [Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/635753/) |
| 6008 holds the time Windows was last known to run | [Microsoft Q&A](https://learn.microsoft.com/en-us/answers/a/5386202) |
| 6013 is the uptime in seconds, at every start and daily | [SEMS: reboots from event logs](https://sems.org/2023/04/how-to-find-reboot-information-from-event-logs-via-powershell/) |
| Which crash codes point at the drive, and what 0x7A's and 0x77's parameters say | each code's own page under [Microsoft: bug check codes](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-code-reference2) |
| 41 with code 0 is no proof that Windows did not crash; volmgr 46 means no crash dump was set up | [Microsoft: event ID 41](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart), [event ID 46](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/event-id-46-start-a-computer) |
| **Inferred:** volmgr 161 (writing the dump failed) means Windows had crashed | its own text, and [Microsoft](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/memory-dump-file-options) names a Stop error as the only reason to write a dump. No page explains 161 itself |
| Disk 158, two disks with the same ID, has no impact. The Virtual Disk Service's event 1 can be ignored | Microsoft: [event 158](https://learn.microsoft.com/en-us/troubleshoot/windows-client/backup-and-storage/event-id-158-for-identical-disk-guids), [VDS event 1](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/windows-server/vds-basic-provider-event-id-1) |
| Windows logs a fatal hardware error after the restart: the hardware keeps its record until then | [Microsoft: error record persistence](https://learn.microsoft.com/en-us/windows-hardware/drivers/whea/error-record-persistence-mechanism). That Kernel-Power 142 is the watchdog's reset is its own message text |
| What was installed: MsiInstaller 1033, 1036 and 11707, and which results mean that it worked. Windows Update 19, Servicing 2, UserPnp 20001, Service Control Manager 7045, Kernel-General 12 | Microsoft: [Windows Installer's events](https://learn.microsoft.com/en-us/windows/win32/msi/event-logging), [its results](https://learn.microsoft.com/en-us/windows/win32/msi/error-codes); the others by their own message texts |
| **LENS's own limits, from no source:** 10 s for a stuck request, 7 days before a failure (`stuck_io_s`, `days_before` in `lens/catalog.py`) | chosen for LENS. Change them in `lens_config.json` |
| Disk 153: a request failed and was retried. 129: the drive did not answer and was reset | Microsoft's debugging team: [153](https://learn.microsoft.com/en-us/archive/blogs/ntdebugging/interpreting-event-153-errors), [129](https://learn.microsoft.com/en-us/archive/blogs/ntdebugging/understanding-storage-timeouts-and-event-129-errors) |
| RADAR is Windows' own diagnosis of memory leaks: its Memory Leak Diagnoser "provides information about applications that are diagnosed as having memory leaks" | [Microsoft: Resource Exhaustion Detection and Resolution](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc774661(v=ws.10)) |
| **Not documented:** the event name `RADAR_PRE_LEAK_64` itself | [a user's log](https://learn.microsoft.com/en-us/answers/questions/3873924/radar-pre-leak-64) shows it as an Information event whose first field is the app. That a leak goes on until memory runs out is only said when event 2004 is there too |
| 2004 names the three processes that hold the most memory; a PC whose memory is used up can freeze | Microsoft: [event 2004](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-application-service-memory-leaks), [page files and the commit limit](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/introduction-to-the-page-file) |
| ESENT 507 to 510 and 533: a read or write of a Windows database took too long | [Microsoft's community pages](https://techcommunity.microsoft.com/blog/exchange/windows-disk-timeouts-and-exchange-server-2010/602702). **Assumption:** one that waited across a sleep says nothing of the drive |
| The codes of `LiveKernelEvent` | [Microsoft: kernel live dump codes](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/kernel-live-dump-code-reference) |
| `0xC0000006`: a piece of a program's file could not be read | [Microsoft: The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20081204-00/?p=19963) |
| **Community sources only:** Kernel-Power 42, 107, 506 and 507, Kernel-Boot 20 and 29, WHEA-Logger's IDs, Storport 5xx | the providers' own message texts, and [Kernel-Power's fields](https://geoffchappell.com/studies/windows/km/ntoskrnl/events/microsoft-windows-kernel-power.htm). Microsoft has no page for them |
| **Inferred:** a Fast Startup shutdown logs no 6006 or 13 | fits [Microsoft Q&A](https://learn.microsoft.com/en-us/answers/a/7562933); not documented |
| **Unknown:** whether 107 or 27 comes first after a Fast Startup | no source found. The verdict does not depend on it: the simulated PCs log both orders |
| **Assumption:** event 109's action 5 is a restart, 6 a power-off | follows [POWER_ACTION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-power_action); not documented for 109, so it costs 15 points unless the same log confirms it |

## What has been checked, and what has not

**Checked**, by the tests in `tests/` (`python -m unittest discover -s tests -v`; they need nothing installed, no network and no
Windows):

- Every combination of the 11 kinds of evidence around a stop (2,048 of them) gets a verdict whose points add up.
- Simulated PCs (`tests/winsim.py`) log what the sources above say, and LENS's verdict is compared with what really happened. The
  tests do this for 2,100 power cycles, a longer run on fresh ones gave:

  | Log | Power cycles | Right | Undetermined, or named as either | Not visible: its records are gone | Wrong |
  |---|---|---|---|---|---|
  | complete, in English, Korean and German | 72,000 | 72,000 | 0 | 0 | **0** |
  | 1 event in 20 missing | 24,000 | 23,890 | 110 | 0 | **0** |
  | 1 event in 10 missing | 24,000 | 23,728 | 271 | 1 | **0** |
  | whole stretches missing | 24,000 | 22,870 | 349 | 781 | **0** |
  | stretches and 1 event in 20 missing | 24,000 | 22,732 | 451 | 817 | **0** |
  | far worse than any log should be: 1 event in 5 missing | 16,000 | 15,497 | 480 | 23 | **0** |
  | 2 events in 5 missing | 16,000 | 14,007 | 1,673 | 315 | **5** |
  | five times as many stretches missing, with and without 1 event in 5 | 32,000 | 25,070 | 2,190 | 4,733 | **7** |

  Three of the twelve wrong ones were scored 80% or more, all with 2 events in 5 missing. The table shows that the rules follow the
  documented behaviour, and leave open what a damaged log can't show. It does not prove 100% on real logs: see below.
- A new version in the old one's place (`tests/test_data.py`): the program deleted, unpacked and started again, with the same cases, answers and
  model; a full disk, a copy that is not whole, a list that cannot be read, a LENS that still runs, and data in both places. The same by Git (`tests/test_update.py`), with a version that does not start, a file changed
  by hand and the way back. On a Mac, not on Windows.
- Six event 41s from real PCs, posted publicly by their owners (`REAL_41` in `tests/test_accuracy.py`): the event only, not
  their whole logs.
- Microsoft's own examples of event 153's and 51's raw bytes, and each crash code's documented parameters.
- Every number in the Overview's bullets and in a comparison is counted again from the events.
- Issues: every pair of signs with every kind of crash, and hundreds of random failures; the rules' verdict and LENS's sentence never say
  different things.
- Quiet and late signs, the days before, and what was new before the first failure (`tests/test_signs.py`, `tests/test_changes.py`), each also with
  a log that has the event and must not count it.
- No person's name in a question to the AI or in any export, also cut short, in Korean, or in what the AI answered (`tests/test_people.py`).
- Events LENS has no rule for: 400 simulated PCs, each with about 170 kinds of event that mean nothing. LENS wrongly called one a sign on 3 of them.
  An event put before the hard shutdowns on purpose was found on all 320 that had enough failures to compare. The tests repeat this on 40 PCs.
- LENS for a team: [six people at the same moment](#measured), sign-ins, the list, uploads, the line, two answers at once, trainings while
  answers come in, and every refusal, over real HTTPS connections on one PC (`tests/test_team.py`).

**Not checked yet:**

- **The scripts for Windows** (`host\*.cmd`, the firewall's rule, the start in the background, trusting the certificate). They follow Microsoft's
  documentation, and their tests (`tests/test_pc.py`) use a stand-in for Windows' programs. The first start on a Windows PC is their
  first real one: `python run_lens.py host --check` says what works.
- **The real Jira and the real CodeMate with several people at once.** The tests use stand-ins for both.

- **Real claim logs.** The simulation follows documented behaviour; a real PC can log something nobody has documented. Run LENS on
  20–30 closed claims with known answers, and on lab PCs where you trigger each kind of power cycle on purpose, then tune
  `catalog.py`. Check in particular that the Storport events name the drive.
- **Reading time on Windows** (see [Speed](#speed)).

What no log can show: a power cut, a PC that froze and a drive that froze at once all look the same. LENS says so instead of
choosing one.

## Project layout

```
run_lens.py            start the UI (for one person; host: for a team)
host/                  for a team, on Windows: start-lens.cmd, setup.cmd (firewall, background), for-the-team/ (each colleague's PC, once)
lens/
  parser.py            .evtx (wevtutil / PowerShell / python-evtx) and .xml -> events; which logs a folder gives
  prepare.py, models.py  the events as every later step reads them: one time zone, no duplicates, cleaned values
  messages.py          Windows' own words for each event, added in the background once the case is open
  catalog.py           event IDs, thresholds, confidence points, drive vendors, software events  <- tune here
  reference.py         what each event ID means (References tab, a click on an ID)
  engine.py            timeline, integrity, starts, sessions, classification, sleep, drive identity +
                       correlation, software trigger, the check against Windows' uptime counter
  codes.py             crash codes, their parameters, disk events' raw bytes and Storport's summaries, as Microsoft documents them
  bugchecks.py         Windows' own name for every crash code
  confidence.py        why each score is what it is: the reasons, in words
  issues.py            what went wrong, by name; how it lines up with the failures; what was logged, in a sentence
  update.py            update-lens.cmd: the newest version by Git, or the one before
  build.py             which LENS this is: version, build and date, as the menu under your initials shows them
  data.py              where the cases, the answers, the model and the settings are: LENS-data, outside the program
  patterns.py          any event that goes with the failures, whatever its level: what LENS has no rule for
  changes.py           what was installed or updated in the days before the first failure
  known.py             what the team knows of an issue: its name, its ticket, whose problem, on how many PCs
  brief.py             the case in bullets (Overview, reports), counted from the analysis, without an AI
  compare.py           a failed power cycle beside one that passed
  report.py, pdf.py    PDF / HTML / Excel / CSV / JSON export (no dependencies)
  people.py            whose names a case holds, to keep them out of the AI's questions and the exports
  ai.py                the AI connection: the CodeMate proxy (or OpenCode's program), the connection test, the log
  proxy.py             the CodeMate proxy's client: find it, its key, ask, cancel, start / stop
  ai_tasks.py          what LENS asks the AI and how each answer is checked (review, event learner, summary, chat)
  decision.py          the decision layer: rules x ML model x AI reviewer, engineers' answers, retraining
  learning.py          the self-learning loop: new event types, asked of the AI and tested against the logs
  ml.py                the ML model (pure Python): features, training, versions
  auth.py              sign-in: the SECDS username and password checked by Samsung Jira; LENS's own 12-hour sessions
  seal.py              the sign-in page's username and password, encrypted in the browser for LENS's server alone
  server.py            local HTTP server + API (every route but health and sign-in needs a session)
  host.py              LENS for a team: settings, certificate, daily copy, the proxy, --check
  teamserver.py        ... its server: HTTPS, people, uploads, limits, log
  team.py, turns.py    ... the list of people, and the fair line
  work.py              an analysis from start to end; for a team, each in a process of its own, and the one trainer
  certs.py             ... the certificate LENS makes for itself
  pc.py                ... what LENS may change on the Windows PC that runs it (setup.cmd), and takes back
  store.py, disk.py    cases saved in LENS-data: events in compressed blocks + index, read a block at a time; whole files or none
  demo.py              synthetic demo logs with expected verdicts
web/                   UI (vanilla HTML/CSS/JS, works offline): app.js, compare.js, ai.js, decisions.js, team.js, auth.js
tests/                 unittest suite: rules (test_engine, test_accuracy, test_codes), scores (test_confidence), verdicts against the
                       truth (test_truth, with winsim.py), bullets and comparison (test_compare), reading and messages
                       (test_reading, with fake_wevtutil.py), security (test_security), the AI (test_ai, test_decisions,
                       test_learning, with fake_proxy.py and fake_opencode.py), the sign-in (test_auth, with fake_jira.py), issues by
                       name (test_issues), events nobody told LENS about (test_patterns), quiet and late signs (test_signs), the days before
                       (test_changes), people's names (test_people) and LENS for a team (test_team, test_pc)
docs/src/              LENS-for-a-team.html: the guide for whoever runs LENS for a team (HTML; print command at the top). The team
                       walkthrough and the technical reference are from an earlier version: this README is the current description
```
