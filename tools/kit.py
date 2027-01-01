"""What PUSH.cmd does: it sends LENS to your team's GitHub in six steps, one step each time it is started.

Every commit is there already, with its own date and message (tools/lens.bundle). A step sends the next few of them. Which one is next is read from
GitHub itself, so it does not matter on which day or how often this runs. Nothing goes out before you press Enter.

  first start   asks for the repository's address, and puts your name and e-mail into the commits, as this PC's Git has them. Dates stay as they are
  steps 1 to 5  the work of December
  step 6        asks for the numbers only the team knows (claims, hours), writes them into the pages, and sends the rest with the tag v1.0.0
  afterwards    change the numbers, score CodeMate's answers, or send what you changed yourself in the LENS folder
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import date

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LENS, BUNDLE, STATE = os.path.join(KIT, "LENS"), os.path.join(KIT, "tools", "lens.bundle"), os.path.join(KIT, "tools", "state.json")
STEPS = [("2026-12-08-every-event", "Every event of the drive and the apps"), ("2026-12-12-ai-decision-layer", "The AI decision layer"),
         ("2026-12-16-secds-sign-in", "Sign-in with SECDS"), ("2026-12-23-self-learning", "Self-learning"),
         ("2026-12-24-team", "LENS for the team"), ("v1.0.0", "Version 1.0.0")]
LAST = len(STEPS)


class Problem(Exception):
    """What went wrong and what to do, in plain words. Nothing half-done is left behind."""


def say(text: str = "") -> None:
    print("\n".join(f"  {x}" if x else "" for x in text.split("\n")), flush=True)


def ask(question: str, default: str = "") -> str:
    try:
        return input(f"  {question} ").strip() or default
    except EOFError:
        raise Problem("Stopped. Nothing more was sent")


def go(question: str) -> None:
    if ask(question + " To stop, type n, or close this window."):
        raise Problem("Stopped. Nothing was sent")


# ------------------------------------------------------------------ Git, with its errors in plain words
TOLD = [(r"could not resolve|failed to connect|couldn't connect|timed out|connection (was )?reset|unable to access .*(port|proxy)",
         "This PC does not reach that address. Is it on the company's network (or VPN)?"),
        (r"repository .*not found|does not appear to be a git repository|returned error: 404",
         "There is no repository at that address, or your account may not see it."),
        (r"authentication failed|could not read (username|password)|invalid username|returned error: 40[13]|permission .*denied|access denied|interactivity has been disabled",
         "GitHub did not take the sign-in, or your account may not write there. Start this again and sign in when Git asks."),
        (r"without .?workflow.? scope", "Your access token may not send the file with the tests. Make one with the boxes repo and workflow ticked\n"
          "(on GitHub: Settings, Developer settings, Personal access tokens), start this again, and give it when Git asks."),
        (r"pre-receive hook declined|protected branch|push declined|GH0\d\d", "The repository has a rule that refuses this. Its own words are below."),
        (r"non-fast-forward|fetch first|stale info", "Somebody changed the repository just now. Start this again.")]


def plain(err: str) -> str:
    err = "\n".join(x for x in err.replace("\r", "\n").split("\n") if x.strip() and not x.startswith(("To ", "hint:")))[:1200]
    for pattern, words in TOLD:
        if re.search(pattern, err, re.I):
            return f"{words}\n\nGit said:\n{err}"
    return err or "Git stopped without a word"


def git(*args, cwd: str = None, data: bytes = None, ok: bool = True) -> str:
    """What Git prints. A sign-in window or question of Git's own is the person's to answer."""
    asks = {"push", "ls-remote"} & set(args)
    try:
        p = subprocess.run(["git", "-C", cwd or LENS, *args], capture_output=True, env={**os.environ, "LC_ALL": "C"},
                           **({"input": data} if data is not None else {"stdin": sys.stdin if asks else subprocess.DEVNULL}))
    except FileNotFoundError:
        raise Problem("Git is not on this PC. Install Git for Windows, then start this again")
    err = p.stderr.decode("utf-8", "replace")
    if p.returncode and re.search("SSL certificate problem|unable to get local issuer", err) and os.name == "nt" and "http.sslBackend=schannel" not in args:
        return git("-c", "http.sslBackend=schannel", *args, cwd=cwd, data=data, ok=ok)        # the certificates Windows trusts, in place of Git's own list
    if p.returncode and ok:
        raise Problem(plain(err))
    return p.stdout.decode("utf-8", "replace").strip() if p.returncode == 0 else ""


def commit(tag: str) -> str:
    return git("rev-parse", ("main" if tag == STEPS[-1][0] else tag) + "^{commit}")


def messages(old: str, new: str) -> list:
    """[(day, message)], the oldest first."""
    return [tuple(x.split("\t", 1)) for x in git("log", "--reverse", "--date=format:%d %b", "--format=%ad%x09%s", f"{old}..{new}" if old else new).splitlines()]


# ------------------------------------------------------------------ the first start
def load() -> dict:
    try:
        with open(STATE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save(state: dict) -> None:
    with open(STATE, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2)


def who() -> tuple:
    """Your name and e-mail, as this PC's Git has them or as you type them."""
    name, email = (git("config", "--global", f"user.{x}", cwd=KIT, ok=False) for x in ("name", "email"))
    while True:
        if name and email:
            say(f"The commits will carry this name:  {name} <{email}>")
            if ask("Right? Press Enter. To change it, type n:").lower() != "n":
                return name, email
        name = re.sub(r"[<>\n]", "", ask("Your name:", name))
        email = re.sub(r"[<>\s]", "", ask("Your e-mail (the one of your account on the DS GitHub):", email))


def with_name(stream: bytes, name: str, email: str) -> bytes:
    """Git's export with another name and e-mail on every commit. Dates, messages and files are passed on as they are."""
    out, i, person = [], 0, f"{name} <{email}>".encode()
    while i < len(stream):
        j = stream.index(b"\n", i) + 1
        line = stream[i:j]
        if line.startswith(b"data "):                     # a file or a message: not looked into
            j += int(line[5:])
            out.append(stream[i:j])
        else:
            m = re.match(rb"(author|committer|tagger) [^<]*<[^>]*> (\d+ [+-]\d{4})\n", line)
            out.append(b"%s %s %s\n" % (m.group(1), person, m.group(2)) if m else line)
        i = j
    return b"".join(out)


def prepare(state: dict) -> None:
    """The LENS folder, made once from tools/lens.bundle."""
    if state.get("email") and os.path.isdir(os.path.join(LENS, ".git")):
        return
    name, email = who()
    say("\nPreparing the LENS folder, once ...")
    if os.path.exists(LENS):                              # came along with a copy of this folder: kept, under another name
        n = next(n for n in range(1, 99) if not os.path.exists(f"{LENS}-before-{n}"))
        os.rename(LENS, f"{LENS}-before-{n}")
    with tempfile.TemporaryDirectory() as tmp:
        git("clone", "-q", "--mirror", BUNDLE, os.path.join(tmp, "from"), cwd=KIT)
        p = subprocess.run(["git", "-C", os.path.join(tmp, "from"), "fast-export", "--all"], capture_output=True)
        if p.returncode:
            raise Problem("tools/lens.bundle is damaged: get this folder once more")
        git("init", "-q", LENS, cwd=KIT)
        git("symbolic-ref", "HEAD", "refs/heads/main")
        git("fast-import", "--quiet", data=with_name(p.stdout, name, email))
    for k, v in (("user.name", name), ("user.email", email)):
        git("config", k, v)
    git("reset", "-q", "--hard")
    state.update(name=name, email=email)
    save(state)


def address(state: dict) -> str:
    while True:
        a = ask("The address of your empty repository on the DS GitHub\n  (on its page: the green Code button, HTTPS. Copy it, and paste it here with a right click):").strip("\"'").rstrip("/")
        a = re.sub(r"^(https?://)[^@/]+@", r"\1", a)                    # never keep a password or a token
        a = re.sub(r"^(https?://[^/]+/[^/]+/[^/?#]+)[/?#].*$", r"\1", a)  # the address of one of its pages
        host = re.sub(r"^([a-z]+://)?([^@/]+@)?", "", a.lower()).split("/")[0].split(":")[0]
        if host in ("github.com", "www.github.com"):
            say("That is the public GitHub. The team's numbers must not go there: take the company's.\n")
        elif re.match(r"(https://[^/]+/[^/]+/[^/]+$|ssh://|[\w.-]+@[\w.-]+:.+)", a) or os.path.isabs(a) and os.path.isdir(a):
            state["address"] = a
            save(state)
            return a
        else:
            say("That is not a repository's address. It looks like https://<the GitHub>/<owner>/<repository>.git\n")


def page(state: dict) -> str:
    """The repository's page in the browser."""
    return re.sub(r"\.git$", "", re.sub(r"^(?:ssh://)?[\w.-]+@([\w.-]+)[:/](?:\d+/)?", r"https://\1/", state["address"]))


# ------------------------------------------------------------------ what GitHub has, and the next step
def there(state: dict) -> tuple:
    """-> (the repository's main branch, its newest commit or "" when it is empty)."""
    branch, tips = "main", {}
    for x in git("ls-remote", "--symref", state["address"]).splitlines():
        left, _, ref = x.partition("\t")
        if left.startswith("ref: ") and ref == "HEAD":
            branch = left[len("ref: refs/heads/"):]
        else:
            tips[ref] = left
    return branch, tips.get(f"refs/heads/{branch}", "")


def has(newest: str, c: str) -> bool:
    """Is commit c in what GitHub has?"""
    return bool(newest) and subprocess.run(["git", "-C", LENS, "merge-base", "--is-ancestor", c, newest], capture_output=True).returncode == 0


def ours(c: str) -> bool:
    return not c or bool(git("rev-parse", "--verify", "-q", c + "^{commit}", ok=False)) and has(git("rev-parse", "main"), c)


def push(state: dict, branch: str, was: str, c: str, tag: str = "", instead: bool = False) -> None:
    only_if = [f"--force-with-lease=refs/heads/{branch}:{was}"] if instead else []          # as it was when YES was typed
    git("push", "-q", *only_if, state["address"], f"{c}:refs/heads/{branch}", *([f"+refs/tags/{tag}"] if tag else []))     # + : one of ours from an earlier try
    if there(state)[1] != c:
        raise Problem("GitHub took it, but does not show it yet. Look at its page, then start this again")


def step(state: dict, n: int, branch: str, was: str, instead: bool) -> None:
    tag, name = STEPS[n - 1]
    say(f"\nSTEP {n} OF {LAST}: {name}")
    if n == LAST:
        say("\nFirst the numbers that only your team knows. They go into the README and the KPI page.\nEnter skips one: you can fill it in later, by starting PUSH again.\n")
        numbers(state)
        score(state)
        mine()
        git("tag", "-f", tag, "main")
    c = commit(tag)
    new = messages("" if instead else was, c)
    say(f"\nThese {len(new)} commits go to {page(state)}:\n\n" + "\n".join(f"  {day}  {what}" for day, what in new) + "\n")
    go("Press Enter to send them.")
    say("Sending ... (the first time, Git may open a window to sign in)")
    push(state, branch, was, c, tag, instead)
    state.setdefault("sent", {})[tag] = date.today().isoformat()
    save(state)
    say(f"\nDONE. Step {n} is on GitHub:  {page(state)}/commits/{branch}")
    if n < LAST:
        say(f"Next time: step {n + 1} of {LAST}. Start PUSH again tomorrow, or later today.")
    else:
        say(f"All {LAST} steps are there.\n\nTwo things to look at:\n  {page(state)}/actions   the tests: a green tick after some minutes (the guide says what to do if not)\n"
            f"  {page(state)}   opened by a colleague: can they read it?")


def start(state: dict) -> None:
    branch, newest = there(state)
    instead = not ours(newest)
    if instead:
        say(f"\nThe repository is not empty: it has something that LENS does not know, perhaps the README that GitHub offers to make.\n"
            f"Is anything in it that you need? Look first:  {page(state)}")
        if ask("To put LENS in its place, type YES:") != "YES":
            raise Problem("Nothing was changed. An empty repository is the easiest: make a new one without a README")
    n = next((i for i, (tag, _) in enumerate(STEPS, 1) if instead or not has(newest, git("rev-parse", f"{tag}^{{commit}}"))), 0)
    if n:
        return step(state, n, branch, newest, instead)
    say(f"\nAll {LAST} steps are on GitHub:  {page(state)}\n")
    edited = changed()
    say("1  change the team's numbers (KPI and ROI)\n2  score CodeMate's answers (its proxy has to run)" + ("\n3  send what you changed in the LENS folder: " + ", ".join(edited[:6]) if edited else ""))
    what = ask("1, 2" + (", 3" if edited else "") + ", or Enter for nothing:")
    if what == "1":
        numbers(state)
    elif what == "2":
        score(state, sure=True)
    elif what == "3":
        mine()
    c = git("rev-parse", "main")
    if c == newest:
        return say("Nothing new to send.")
    say("\n" + "\n".join(f"  {day}  {x}" for day, x in messages(newest, c)) + "\n")
    go("Press Enter to send this.")
    push(state, branch, newest, c)
    say(f"\nDONE:  {page(state)}/commits/{branch}")


# ------------------------------------------------------------------ the pages
def changed() -> list:
    """The files somebody changed or added in the LENS folder."""
    asked = (("diff", "--name-only", "HEAD"), ("ls-files", "--others", "--exclude-standard"))
    return [x for what in asked for x in git("-c", "core.quotepath=off", *what).splitlines()]


def keep(message: str, *paths) -> bool:
    """A commit of these files (all: no paths). False when nothing in them changed."""
    git("add", "-A", "--", *(paths or (".",)))
    if not git("diff", "--cached", "--name-only"):
        return False
    git("commit", "-q", "-m", message)
    return True


def mine() -> None:
    files = changed()
    if files:
        say("\nYou changed these files yourself:\n" + "\n".join(f"  {x}" for x in files[:20]))
        keep(ask("What did you change? One line (Enter: docs: corrections):", "docs: corrections"))


def put(path: str, block: str) -> None:
    """Between the two marks in a page, with the page's own line ends."""
    full = os.path.join(LENS, *path.split("/"))
    with open(full, encoding="utf-8", newline="") as fh:
        text = fh.read()
    end = "\r\n" if "\r\n" in text else "\n"
    new, n = re.subn(r"(<!-- numbers: start -->\r?\n).*?(\r?\n<!-- numbers: end -->)", lambda m: m.group(1) + block.replace("\n", end) + m.group(2), text, flags=re.S)
    if n != 1:
        raise Problem(f"{path} has lost its marks <!-- numbers: start --> and <!-- numbers: end -->")
    with open(full, "w", encoding="utf-8", newline="") as fh:
        fh.write(new)


def typed(said: str) -> str:
    """1,000 is a thousand, 0,5 is a half."""
    return said.replace(",", "") if re.fullmatch(r"[1-9]\d{0,2}(,\d{3})+(\.\d+)?", said) else said.replace(",", ".")


def number(question: str, old, whole: bool = False, most: float = None):
    while True:
        said = typed(ask(question + (f" [{old:g}]" if old is not None else "") + ":"))
        if not said:
            return old
        try:
            v = int(said) if whole else float(said)
            if v >= 0 and (most is None or v <= most):
                return v
        except ValueError:
            pass
        say("A number, please" + (f" from 0 to {most:g}" if most is not None else "") + ", such as " + ("12" if whole else "2.5") + ". Enter skips it.")


def numbers(state: dict) -> None:
    n = state.setdefault("numbers", {})
    n["claims"] = number("Claims with Windows logs in a month", n.get("claims"))
    n["by_hand"] = number("Hours for the logs of one claim by hand", n.get("by_hand"))
    n["with_lens"] = number("Hours for the same with LENS", n.get("with_lens"))
    n["closed"] = number("Closed claims with a known answer that you have put through LENS (0: none yet)", n.get("closed"), whole=True)
    if n["closed"]:
        n["right"] = number("  On how many did LENS point to what you had found", n.get("right"), True, n["closed"])
        n["blamed"] = number("  On how many did it blame the drive wrongly", n.get("blamed"), True, n["closed"] - (n["right"] or 0))
    if any(n.get(k) is not None for k in ("claims", "by_hand", "with_lens")) or n["closed"]:
        n["counted"] = ask("Are these numbers counted (c) or estimated (e)? [e]:", "c" if n.get("counted") else "e").lower().startswith("c")
    save(state)
    with open(os.path.join(LENS, "docs", "kpi-roi.md"), encoding="utf-8") as fh:
        short, long = blocks(n, assumptions(fh.read()), date.today())
    put("README.md", short)
    put("docs/kpi-roi.md", long)
    say("\nThe README says now:\n" + re.sub(r"\*\*|\[([^\]]*)\]\([^)]*\)", r"\1", short))
    keep("docs: the team's own numbers for KPI and ROI", "README.md", "docs/kpi-roi.md")


def assumptions(text: str) -> list:
    """[(share of claims, share of the saving, hours a month)] for the three cases, as they stand in docs/kpi-roi.md."""
    rows = []
    for name in ("Share of claims done with LENS", "Share of the saving really reached", "Hours a month to look after LENS"):
        m = re.search(rf"^\| {name} \|([^|]+)\|([^|]+)\|([^|]+)\|", text, re.M)
        if not m:
            raise Problem(f'docs/kpi-roi.md has lost its line "{name}"')
        rows.append([float(x.strip().rstrip("%")) / (100 if "%" in x else 1) for x in m.groups()])
    return list(zip(*rows))


def _n(x: float) -> str:
    return f"{x:,.0f}" if abs(x) >= 20 or x == int(x) else f"{x:,.1f}"


def blocks(n: dict, cases: list, today: date) -> tuple:
    """-> (for the README, for docs/kpi-roi.md): what the team has counted, and what follows from it."""
    when, how = f"{today:%B %Y}", "counted" if n.get("counted") else "estimated"
    claims, hand, lens, closed, right, blamed = (n.get(k) for k in ("claims", "by_hand", "with_lens", "closed", "right", "blamed"))
    hours, judged = hand is not None and lens is not None, bool(closed) and right is not None
    if not hours and not judged:
        return ("**In the team's daily work:** not measured yet. What is counted, and how, is in [KPI and ROI](docs/kpi-roi.md).",
                "**Not measured yet.** KPI 1 and 2 need the team's own claims: how many there are in a month, the hours for one by hand and with LENS, and closed claims whose answer is known.")
    short, rows, more = [], [], ""
    if hours:
        short.append(f"the logs of a claim take **{_n(lens)} hours with LENS** and {_n(hand)} by hand")
        rows.append(f"| 1 Hours for a claim | {_n(hand)} | {_n(hand / 2)} or less | **{_n(lens)}** | {how} by the team's engineers, {when} | {f'the claims of a month: {_n(claims)}' if claims else 'not noted'} |")
    if judged:
        short.append(f"on closed claims LENS pointed to what the engineers had found in **{right} of {closed}**" + (f", and blamed the drive wrongly in {blamed}" if blamed is not None else ""))
        rows.append(f"| 2 Right on real claims | does not apply | 9 of 10 | **{right} of {closed}** ({100 * right / closed:.0f}%) | closed claims put through LENS, against the engineers' own finding, {when} | {closed} claims |")
        if blamed is not None:
            rows.append(f"| 2 Drive blamed wrongly on real claims | does not apply | 0 | **{blamed} of {closed}** | the same claims | {closed} claims |")
    table = "| | Before LENS | Target | Result | How it was measured | Sample |\n|---|---|---|---|---|---|\n" + "\n".join(rows)
    if hours and claims:
        c = [(claims * s, (hand - lens) * r, h) for s, r, h in cases]
        saved = [a * b for a, b, _ in c]
        net = [x - h for x, (_, _, h) in zip(saved, c)]
        short.append(f"with {_n(claims)} claims a month that is {_n(min(net))} to {_n(max(net))} hours back each month, the hours to look after LENS already taken off")

        def line(what, xs):
            return f"| {what} | " + " | ".join(xs) + " |"
        more = "\n\n**What it gives back**, by [the formula and the assumptions below](#roi):\n\n" + "\n".join([
            "| In a month | Conservative | Base | Optimistic |", "|---|---|---|---|", line("Claims done with LENS", [_n(a) for a, _, _ in c]),
            line("Hours saved for each", [_n(b) for _, b, _ in c]), line("Hours saved", [_n(x) for x in saved]),
            line("Hours to look after LENS", [_n(h) for _, _, h in c]), line("**Net hours**", [f"**{_n(x)}**" for x in net]),
            line("ROI (net ÷ cost)", [f"{100 * x / h:,.0f}%" if h else "-" for x, (_, _, h) in zip(net, c)]),
            line("Pays from, claims in a month", [_n(h / (s * b)) if s * b > 0 else "never" for (_, b, h), (s, _, _) in zip(c, cases)])])
    text = "; ".join(short)
    return f"**In the team's daily work** ({how} by the team, {when}): {text}. [KPI and ROI](docs/kpi-roi.md)", table + more


# ------------------------------------------------------------------ CodeMate's score
def proxy_folder() -> str:
    """Where the CodeMate proxy is: as the LENS on this PC knows it, else in its usual place."""
    home, places = os.path.expanduser("~"), []
    try:
        with open(os.path.join(home, "LENS-data", "lens_ai.json"), encoding="utf-8") as fh:
            places.append(json.load(fh).get("proxy_folder") or "")
    except (OSError, ValueError, AttributeError):
        pass
    places += [os.path.join(home, "LENS", "proxy", "opencode-openai-shim"), os.path.join(os.path.dirname(KIT), "proxy", "opencode-openai-shim"),
               os.path.join(os.path.dirname(KIT), "LENS", "proxy", "opencode-openai-shim")]
    return next((p for p in places if p and os.path.isfile(os.path.join(p, "shim.mjs"))), "")


def lens(*args) -> bool:
    """LENS itself, with data of its own: the cases and the settings of the LENS you work with are not touched."""
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, "main.py", "--data", os.path.join(KIT, "tools", "ai-data"), *args], cwd=LENS, env=env).returncode == 0


def score(state: dict, sure: bool = False) -> None:
    if not sure and ask("\n  Score CodeMate's answers now? It takes some minutes, and its proxy has to run. y, or Enter to skip:").lower() != "y":
        return
    folder = proxy_folder() or ask("The proxy's folder (the one with shim.mjs in it), or Enter to skip:").strip('"')
    if not folder:
        return
    done = lens("proxy", "--folder", folder) and lens("ai-check") and lens("ai-eval", "--out", os.path.join("docs", "ai-eval.md"))
    if not done:
        say("\nNo score this time. Is the proxy running? You can do it later: start PUSH again.")
    elif ask("\n  Put this score into the repository? Enter: yes. n: no").lower() != "n":
        return keep("docs: CodeMate's score on the sample", "docs/ai-eval.md") and None
    git("checkout", "-q", "--", "docs/ai-eval.md")                       # as it was


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    say("\nLENS: the next step to GitHub\n")
    state = load()
    try:
        git("--version", cwd=KIT)
        prepare(state)
        if not state.get("address"):
            address(state)
        try:
            start(state)
        except Problem as exc:
            if "no repository at that address" not in str(exc) and "does not reach" not in str(exc):
                raise
            say(f"\n{exc}\n\nThe address is:  {state['address']}")
            if ask("Another address? y, or Enter to stop:").lower() != "y":
                return 1
            address(state)
            start(state)
    except Problem as exc:
        say(f"\n{exc}\n")
        return 1
    except OSError as exc:                                 # a file that another program holds, a full disk
        say(f"\n{exc}\n\nClose what is open in this folder, then start this again")
        return 1
    except KeyboardInterrupt:
        say("\nStopped. Nothing more was sent")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
