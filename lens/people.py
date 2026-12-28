"""Whose names a case holds, to take them out of what leaves the PC: a question to the AI (lens/ai_tasks.py) and an export that is to hold
no account names (lens/report.py).

  of       the accounts of people that a case's events name: in the fields that hold one, as profile folders and as e-mail addresses
  Names    takes them out of a text, with their domain and without, and what is a person's whatever its name: another account of one
           of those domains, an account's SID, an e-mail address
  cleaner  takes them out of a whole case, or of anything said about it

Windows' own accounts (SYSTEM, its services') are no person. An account with the name of a word that LENS's own texts use - "admin",
"samsung" - is taken out where it stands with its domain or as the value of a field; anywhere else that word is no name.
"""
from __future__ import annotations

import os
import re
from collections import Counter
from typing import Callable, Dict, Iterable, List, Optional, Set

HIDDEN = "[user account]"
MOST = 200            # accounts of a case, those that are named most often
PROFILE = re.compile(r"(?i)([\\/]users[\\/]{1,2})([^\\/:*?\"<>|\s]+(?: [^\\/:*?\"<>|\s]+){1,3}(?=\\)|[^\\/\s\"'()]+)")       # C:\Users\Name Surname\...
SID = re.compile(r"(?i)\bS-1-(?:5-21|12-1)-[\d-]*\d")          # an account of this PC, its domain or Entra ID; Windows' own are shorter
MAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}")
# the events whose fields have no names -> where the account is, and its domain (0: with the account)
BY_PLACE = {("user32", 1073): (1, 0), ("user32", 1074): (7, 0), ("user32", 1076): (6, 0),
            ("microsoft-windows-distributedcom", 10016): (7, 6), ("microsoft-windows-distributedcom", 10036): (2, 1),
            ("service control manager", 7038): (2, 0), ("service control manager", 7041): (2, 0)}
# the names of the fields that hold one: SubjectUserName, TargetUserName, AccountName, SamAccountName, UserContext, User ...
BY_NAME = re.compile(r"(?i)^(\w*?)(?:user_?name|account_?name|sam_?name|user_?context|user)$")
# accounts and folders that are no person, beside windows_accounts in lens/catalog.py
NOBODY = {"localsystem", "localservice", "networkservice", "trustedinstaller", "anonymous logon", "everyone", "public", "default", "all users",
          "default user", "defaultapppool", "wdagutilityaccount", "administrator", "guest", "unavailable", "n/a", "none", "null", "temp"}
_ODD = re.compile(r"(?i)^(?:dwm|umfd)-\d+$|^defaultuser\d*$|^s-1-|\$$")
# words a PC is often set up under, beside those of LENS's own texts
COMMON = {"home", "office", "work", "laptop", "desktop", "notebook", "tablet", "student", "school", "gaming", "gamer", "lab", "hewlett", "packard",
          "asus", "acer", "msi", "fujitsu", "huawei", "honor", "xiaomi", "gigabyte", "razer", "sony", "intel", "realtek", "microsoft", "chrome",
          "google", "teams", "onedrive"}
END = r"(?![A-Za-z0-9_\u00C0-\u024F-])"       # a name ends here; in Korean the next word can follow it without a space
# where LENS cuts a long value short, a name can be cut too: C:\Users\...\Outlook\name.sur
CUT = re.compile(r"(?<=[\\=])[^\\\s=\u2026]{3,}(?=[\s\u2026]|$)|(?<=\s)[^\\\s=\u2026]{3,}(?=\u2026)")
_words: Set[str] = set()


def words() -> Set[str]:
    """Every word in LENS's own texts."""
    if not _words:
        here, got = os.path.dirname(os.path.abspath(__file__)), set(COMMON)
        for f in os.listdir(here):
            if f.endswith(".py"):
                with open(os.path.join(here, f), encoding="utf-8") as fh:
                    got.update(re.findall(r"[^\W\d_]{3,}", fh.read().lower()))
        _words.update(got)
    return _words


def _person(account: str) -> bool:
    name = account.rsplit("\\", 1)[-1].strip().lower()
    return len(name) >= 2 and name not in NOBODY and not _ODD.search(name)


def find(events: Iterable[tuple], windows: Callable[[str], bool]) -> List[str]:
    """The accounts of people in these events (provider, event ID, fields): "DOMAIN\\name" where the domain is logged, those named most
    often first. windows(account): whether it is one of Windows' own."""
    got, n = {}, Counter()
    asks: Dict[str, Optional[str]] = {}      # a field's name -> its domain's field, None when it holds no account

    def add(name, domain="") -> None:
        there, _, name = str(name or "").strip().rpartition("\\")
        domain = there or str(domain or "").strip()
        a = f"{domain}\\{name}" if domain not in ("", ".", "-") else name
        if name and len(a) <= 120 and not re.search(r"[/:*?\"<>|\r\n]", a) and _person(name) and not windows(a):
            n[a.lower()] += 1
            got.setdefault(a.lower(), a)

    placed = {eid for _, eid in BY_PLACE}
    for provider, eid, data in events:
        place = BY_PLACE.get((provider.lower(), eid)) if eid in placed else None
        if place:
            add(data.get(f"param{place[0]}"), data.get(f"param{place[1]}"))
        for k, v in data.items():
            if k not in asks:
                m = BY_NAME.match(k)
                asks[k] = f"{m.group(1)}DomainName" if m else None
            if asks[k] is not None:
                add(v, data.get(asks[k]))
            elif isinstance(v, str):
                if "sers\\" in v or "SERS\\" in v:
                    for _, name in PROFILE.findall(v):
                        add(name)
                if "@" in v:
                    for address in MAIL.findall(v):
                        add(address)
    full = {k.rsplit("\\", 1)[1] for k in n if "\\" in k}         # the same account without its domain is no second one
    return [got[k] for k, _ in sorted(n.items(), key=lambda kv: (-kv[1], kv[0])) if "\\" in k or k not in full][:MOST]


def of(result: dict) -> List[str]:
    """The accounts of people in a case's events, read from them when they are first asked for and kept beside it (people.json)."""
    from . import store                   # these two read much more than this module, which they need not know
    from .engine import account_kind
    cid, made = str(result.get("id") or ""), result.get("generated")
    kept = store.note(cid, "people.json") if cid else {}
    if cid and (kept.get("made") != made or "people" not in kept):
        kept = {"made": made, "people": find(((e["provider"], e["eid"], e.get("data") or {}) for e in store.every(cid)), lambda a: account_kind(a) != "user")}
        try:
            store.note(cid, "people.json", kept)
        except OSError:                   # the case was deleted meanwhile, or the disk is full: read again the next time
            pass
    return kept.get("people") or []


class Names:
    """Takes these accounts out of a text. put(account) -> what stands in its place; put(None): for a person who is none of them."""

    def __init__(self, accounts: Iterable[str], put: Callable[[Optional[str]], str]):
        self.put, self.of, own, fields, domains = put, {}, [], [], set()
        accounts = [a for a in accounts if _person(a)]
        for a in accounts:
            domain = a.rpartition("\\")[0]
            if domain:
                self.of.setdefault(a.lower(), a)
                own.append(a)
                domains.add(domain)
        for a in accounts:
            name = a.rpartition("\\")[2]
            if len(name) >= (3 if re.search(r"[^\W\d_]", name) else 7) and name.lower() not in self.of:
                self.of[name.lower()] = a
                (fields if name.lower() in words() else own).append(name)

        def one_of(xs) -> str:
            return "(?:" + "|".join(re.escape(x) for x in sorted(xs, key=lambda x: (-len(x), x))) + ")"
        at = [before + one_of(xs) for before, xs in ((r"(?<![\w-])", own), (r"(?<==)", fields)) if xs]
        self.known = re.compile("(?:" + "|".join(at) + ")" + END, re.I) if at else None
        # another account of a domain, or one that was cut short; not a folder (CORP\share\file)
        self.others = re.compile(r"(?<![\w\\:.-])" + one_of(domains) + r"\\(?![^\\\s]*\\)[^\\\s\"'<>|,;()]*[^\\\s\"'<>|,;().:]", re.I) if domains else None
        self.starts = {x[:n]: a for x, a in self.of.items() if "\\" not in x for n in range(3, len(x)) if x[:n] not in words()}

    def __call__(self, text: str) -> str:
        if "@" in text:
            text = MAIL.sub(lambda m: self.put(self.of.get(m.group(0).lower())), text)
        if "-1-" in text:
            text = SID.sub(lambda m: self.put(None), text)
        if self.known:
            text = self.known.sub(lambda m: self.put(self.of.get(m.group(0).lower())), text)
        if self.others and "\\" in text:
            text = self.others.sub(lambda m: self.put(None) if _person(m.group(0)) else m.group(0), text)
        if self.starts:
            text = CUT.sub(lambda m: self.put(self.starts[m.group(0).lower()]) if m.group(0).lower() in self.starts else m.group(0), text)
        return text


def cleaner(result: dict) -> Callable:
    """What takes people's names out of anything of this case, also those of the accounts that asked for a shutdown: each becomes
    HIDDEN, and so does a profile folder in a path (C:\\Users\\<name>\\...). Kept: the engineers who answered ("by"), who sign it."""
    from .engine import account_kind
    names = set()
    for it in result.get("items", []):
        init = (it.get("software") or {}).get("initiator") or {}
        u = (init.get("user") or "").strip()
        if u and (init.get("account_kind") or account_kind(u)) == "user":
            names.add(u)
    pats = [(n, re.compile(r"(?<![\w.\\-])" + re.escape(n) + r"(?![\w.-])")) for n in sorted(names, key=len, reverse=True)]
    known = Names([*sorted(names), *of(result)], lambda who: HIDDEN)

    def clean(v):
        if isinstance(v, str):
            v = known(v)
            for n, p in pats:
                if n in v:
                    v = p.sub(HIDDEN, v)
            return PROFILE.sub(lambda m: m.group(1) + HIDDEN, v) if "\\" in v or "/" in v else v
        if isinstance(v, list):
            return [clean(x) for x in v]
        if isinstance(v, dict):
            return {k: x if k == "by" else clean(x) for k, x in v.items()}
        return v

    return clean
