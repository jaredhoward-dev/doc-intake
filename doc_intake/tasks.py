"""Task files: profile fields pulled from documents, previewed and approved by the user, then read with a reason.

`fields` reads each named document in a bounded child, refuses one holding secret material (holding it when it is
in the inbox), extracts only the profile's allowlisted fields (fields.py), records where each value sits on its
page (locate.py) and writes <state>/tasks/<profile>-<date>.json, unapproved. `approve` asks the user on the
desktop (approval.py) and seals the content with a hash; `read` prints an approved, unchanged task file (or
extract) whose source documents are unchanged, and logs the read; `status` lists task files with counts and no
values; `wrong` (the user's, in their own terminal) marks one value of one document wrong and re-runs fields for
that document without it; `keep`, `cleanup` and `extract` (a redacted extract of named pages, only when the user
asks) complete it.
Stdlib only.
"""
import datetime as dt
import hashlib
import json
import os
import re
import sys
from collections import Counter

from . import approval, detect, fields as fx, llm, locate, places, preview, reader
from .config import CFG
from .dates import document_date
from .places import DocError, clean_part, inbox, inside, load_index, log_access, rel, root, save_index, state_dir
from .places import write_private
from .taskfiles import _amount, _load_task, resolve_output, task_summary, typed_records  # noqa: F401  (hosts too)

from .scan import HELD, Uncapped, hold

WARNING = ("WARNING: redaction is pattern-based and can miss things: names, addresses and phone numbers in other\n"
           "#   layouts than the detectors know, and numbers broken up by OCR errors, are not caught. The model pass,\n"
           "#   when used, is best-effort and nondeterministic.")


def resolve_record(name):
    """A document under the records root (not the state folder, not held)."""
    cands = [name] if os.path.isabs(name) else [os.path.join(root(), name), os.path.join(inbox(False), name), name]
    for p in cands:
        if os.path.isfile(p):
            break
    else:
        raise DocError(f"no such file under the records folder: {name}")
    if not inside(p, root()):
        raise DocError(f"only files under {CFG.root_name} are read")
    if inside(p, os.path.join(root(), CFG.state)) or inside(p, os.path.join(inbox(False), HELD)):
        raise DocError("held files and the intake's own files are never read")
    return os.path.realpath(p)


def _refuse_secret(p, counts):
    if detect.has_credentials(counts):
        if inside(p, inbox(False)):
            idx = load_index()
            hold({"path": p, "name": os.path.basename(p), "sha256": places.sha256(p), "counts": counts}, idx)
            save_index(idx)
        raise DocError(f"{os.path.basename(p)} holds secret material ({detect.fmt_counts(counts)}): {CFG.held_note}")


def _task_path(task):
    d = state_dir("tasks")
    base = os.path.join(d, f"{task}-{dt.date.today().isoformat()}")
    p, n = base + ".json", 2
    while os.path.exists(p):
        p, n = f"{base}-{n}.json", n + 1
    return p


def missing_fields(prof, records, plans):
    have = {(r["group"], r["plan"], r["field"]) for r in records}
    out = []
    for f in prof.get("fields", []):
        g = f["group"]
        targets = plans.get(g) or [None] if prof["groups"][g].get("per_plan") else [None]
        for p in targets:
            if f["name"] != "plan_name" and (g, p, f["name"]) not in have:
                out.append({"group": g, "plan": p, "field": f["name"], "type": f["type"]})
    return out


def _apply_model(prof, wanted, cands, records, plans, dropped, src_of_page, pages=(), seen=None):
    """Keep the local model's candidates for the fields asked for; a sensitive one is dropped and counted once per
    hidden value (fields.value_drop_key), sharing seen with the extraction of the same document."""
    seen = set() if seen is None else seen
    spans = {}  # page -> find_spans, filled on the first sensitive value on that page
    allowed = {(f["group"], f["name"]): f["type"] for f in prof.get("fields", [])}
    want = {(w["group"], w["plan"], w["field"]) for w in wanted}
    added = 0
    for pno, g, plan, field, value in cands:
        if (g, plan, field) not in want or (g, field) not in allowed:
            continue  # only fields that were asked for, and only profile fields
        ftype = allowed[(g, field)]
        if plan is not None and plan not in plans.get(g, []):
            continue
        if not fx.valid_value(ftype, value):
            continue
        value = fx.normalize(ftype, value)
        kind = fx.sensitive(value, field)
        if kind:
            fx.count_drop(dropped, seen, *fx.value_drop_key(pages, pno, value, kind, spans))
            continue
        records.append({"group": g, "plan": plan, "row": None, "field": field, "value": value,
                        "file": src_of_page, "page": pno, "label": "local model"})
        want.discard((g, plan, field))
        added += 1
    return added


def _replace_target(old, task_name):
    """fields --replaces OLD: (path to write, old path to mark superseded or None). An unapproved OLD is
    overwritten in place; an approved one is kept, marked superseded, and the new file gets a -vN name."""
    p, kind = resolve_output(old)
    if kind != "task":
        raise DocError("--replaces names a task file")
    t = _load_task(p)
    if t.get("task") != task_name:
        raise DocError(f"{os.path.basename(p)} is a {t.get('task')} task, not {task_name}")
    if t.get("superseded_by"):
        raise DocError(f"{os.path.basename(p)} is already superseded by {t['superseded_by']}")
    if t.get("approved") is not True:
        return p, None
    stem = re.sub(r"-v\d+$", "", p[:-5])
    n = 2
    while os.path.exists(f"{stem}-v{n}.json"):
        n += 1
    return f"{stem}-v{n}.json", p


def cmd_labels(prof, args, out=print):
    """Debug: per file and page, which profile labels and known senders matched, with line and column. Never a
    value, never the line's text: only whether a value of the field's type follows on the line or below."""
    fields = fx._compile(prof)
    uncapped = Uncapped()
    for name in args.files:
        p = resolve_record(name)
        doc = reader.read_bounded_or_fail(p)
        _refuse_secret(p, reader.sensitive_counts(doc))
        kv = fx.known_vendor(doc["pages"])
        out(f"{os.path.basename(p)}: {doc['total']} pages, text {doc['method']}; known sender: "
            + (f"yes ({kv[2]}, p.{kv[1]})" if kv else "no"))
        red = detect.redact("\n".join(t for _, t in doc["pages"]))[0]
        soon = CFG.today() + dt.timedelta(days=60)
        kinds = []
        for m in re.finditer(fx.DATE, red, re.I):
            d = fx.parse_date(m.group(0))
            if d:
                far = d > soon.isoformat()
                ren = bool(fx._RENEWAL.search(red[max(0, m.start() - 40):m.start()]))
                kinds.append(("far" if far else "near") + ("+renewal" if ren else ""))
        dd = document_date(red)
        out(f"  dates in the redacted text, in order: {', '.join(kinds) or 'none'}; scan's document date: "
            + ("none" if not dd else ("far-future" if dd > soon.isoformat() else "past or near")))
        for pno, text in doc["pages"]:
            for st, en, kind in labels_hits(detect.find_spans(text)):
                ls = text.rfind("\n", 0, st) + 1
                near = text[max(0, st - 60):min(len(text), en + 60)]
                ln_no = text.count(chr(10), 0, st)
                hdr = mail_header_of(text.split("\n"), ln_no)
                out(f"  p.{pno} line {ln_no + 1} col {st - ls + 1}: detector {kind} after "
                    f"\"{label_words(text[ls:st])}\"" + (f" in mail header {hdr}" if hdr else "")
                    + f"; length {en - st}; routing/bank word within 60 chars: "
                    + ("yes" if re.search(r"(?i)\b(?:routing|aba|bank|transit|rtn)\b", near) else "no"))
            lines = text.split("\n")
            for i, line in enumerate(lines):
                for f in fields:
                    for _, lab, _, rx in f["_labels"]:
                        for m in rx.finditer(line):
                            after = bool(fx._typed(f["type"], line[m.end():])) if f["type"] not in fx.WHOLE else \
                                bool(fx._cells(line[m.end():]))
                            below = any(fx._typed(f["type"], ln) for ln in lines[i + 1:i + 4]) \
                                if f["type"] not in fx.WHOLE else None
                            rng = bool(fx.DATE_RANGE.search(text, offs_of(lines, i) + m.end(),
                                                            offs_of(lines, i) + m.end() + 80))
                            col = column_below(f["type"], lines, i, m.start(), m.end()) \
                                if f["type"] not in fx.WHOLE and not after else None
                            out(f"  p.{pno} line {i + 1} col {m.start() + 1}: {f['name']} <- \"{lab}\" "
                                f"(type {f['type']}; value on line: {'yes' if after else 'no'}"
                                + ("" if below is None else f"; below: {'yes' if below else 'no'}")
                                + ("" if col is None else f"; in its column: {col}")
                                + ("; date range after: yes" if rng else "") + ")")
        uncapped.file_done()
    uncapped.note(out)
    return 0


def labels_hits(spans):
    """For --labels: [(start, end, kind)], one per span. The pieces a span was cut into (a fused SSN cut out of an
    account number by detect._split_absorbed: _Pieces sharing the span's whole, together covering it exactly) are put
    back together as the whole span, as ssn or itin when a piece is one: a line per piece would show, by its column
    and length, where the SSN sits in the number. Any other span, a piece whose group doesn't cover its whole
    included (_chained's stretches of a chain), is listed as it is. A span carrying other values' counts (an IBAN a
    password's span hid whole: a tuple extra, detect._with_ibans) is one line at its place, naming each kind
    (password+iban), as scan counts both."""
    groups, carried = {}, {}
    for st, en, kind, tag in spans:
        if getattr(tag, "whole", None) is not None:
            groups.setdefault(tag.whole, []).append((st, en, kind))
            if isinstance(getattr(tag, "extra", None), tuple):
                carried.setdefault(tag.whole, []).extend(tag.extra)

    def named(whole, kind):
        return "+".join([kind, *carried.get(whole, ())])

    def tiles(whole, parts):
        pos = whole[0]
        for st, en, _ in parts:
            if st != pos:
                return False
            pos = en
        return pos == whole[1]

    out, done = [], set()
    for st, en, kind, tag in spans:
        whole = getattr(tag, "whole", None)
        if whole is None:
            out.append((st, en, kind))
        elif not tiles(whole, groups[whole]):
            out.append((st, en, named(whole, kind) if isinstance(getattr(tag, "extra", None), tuple) else kind))
        elif whole not in done:
            done.add(whole)
            kinds = [k for _, _, k in groups[whole]]
            out.append((whole[0], whole[1], named(whole, next((k for k in kinds if k in ("ssn", "itin")), kinds[0]))))
    return out


def column_below(ftype, lines, i, start, end, most=12):
    """For --labels: how far below the label (in non-empty lines) the first value of its type sits in the label's
    column window (the one fields' below-lookup reads), as "N non-empty lines down", or "none within 12 lines"."""
    lo, hi = max(0, start - 4), max(end, start + 24) + 4
    seen = 0
    for ln in lines[i + 1:i + 1 + most]:
        if not ln.strip():
            continue
        seen += 1
        if fx._typed(ftype, ln[lo:hi]):
            return f"{seen} non-empty line{'s' if seen > 1 else ''} down"
    return f"none within {most} lines"


LABEL_WORDS = {"receipt", "transaction", "trans", "txn", "reference", "ref", "order", "confirmation", "conf",
               "number", "no", "num", "id", "ticket", "permit", "invoice", "auth", "authorization", "approval",
               "approved", "code", "payment", "routing", "aba", "bank", "account", "acct", "seq", "sequence",
               "terminal", "merchant", "station", "lot", "zone", "space", "session", "citation", "batch", "record",
               "tracking", "booking", "reservation", "member", "customer", "card", "check", "phone", "tel", "date",
               "time", "total", "amount", "tax", "rate", "location", "transit", "trace", "rrn", "stan", "mid", "tid"}


def label_words(before):
    """The last words before a value, kept only when they are common label words; anything else is '?'."""
    words = re.findall(r"[A-Za-z]+|#", before)[-3:]
    return " ".join(w.lower() if w.lower() in LABEL_WORDS or w == "#" else "?" for w in words) or "-"


_HEADER_LINE = re.compile(r"^([A-Za-z][A-Za-z0-9-]{1,60}):")
# Header names cmd_labels may print. Any other "Word:" line is document text (a name before a colon, say), so it
# shows as "other" rather than the word itself.
MAIL_HEADERS = {"received", "message-id", "from", "to", "cc", "bcc", "reply-to", "sender", "subject", "date",
                "return-path", "delivered-to", "in-reply-to", "references", "mime-version", "content-type",
                "content-transfer-encoding", "content-disposition", "dkim-signature", "authentication-results",
                "arc-seal", "arc-message-signature", "arc-authentication-results", "received-spf", "list-unsubscribe",
                "list-id", "precedence", "x-mailer", "x-originating-ip", "x-forwarded-to", "x-forwarded-for"}


def mail_header_of(lines, i):
    """The header name (Received, Message-ID, ...) when line i is in an email's header block, else None. A name
    outside MAIL_HEADERS comes back as "other": the name itself is never printed."""
    if not lines or not _HEADER_LINE.match(lines[0]):
        return None
    for j in range(i + 1):
        if not lines[j].strip("\r"):
            return None  # past the blank line that ends the headers
    for j in range(i, -1, -1):
        m = _HEADER_LINE.match(lines[j])
        if m:
            return m.group(1) if m.group(1).lower() in MAIL_HEADERS else "other"
    return None


def offs_of(lines, i):
    return sum(len(x) + 1 for x in lines[:i])


def _profile_sha256(name):
    """sha256 of a profile file's bytes: a task records it, so a changed profile is noticed."""
    with open(fx.profile_path(name), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def cmd_fields(args, out=print):
    prof = fx.load_profile(args.task)
    if getattr(args, "labels", False):
        return cmd_labels(prof, args, out)
    target, old = _replace_target(args.replaces, prof["name"]) if getattr(args, "replaces", None) else (None, None)
    allowed = fx.allowed_fields(prof)
    task = {"task": prof["name"], "created": dt.datetime.now().isoformat(timespec="seconds"), "approved": False,
            "keep": False, "profile_sha256": _profile_sha256(prof["name"]),
            "sources": [], "values": [], "missing": [], "dropped": {}, "model": "off"}
    model = args.model or CFG.model()
    carried = _load_task(old or target).get("rejected", []) if target else []  # --replaces keeps marked values out
    rejected = []
    uncapped = Uncapped()
    for name in args.files:
        p = resolve_record(name)
        doc = reader.read_bounded_or_fail(p)
        counts = reader.sensitive_counts(doc)
        _refuse_secret(p, counts)
        src, sha = rel(p), places.sha256(p)
        rejs = [x for x in carried if x.get("sha256") == sha]  # values the user marked wrong (wrong) stay out
        rejected += [x for x in rejs if x not in rejected]
        seen = set()  # the document's hidden values counted so far: each counts once across every pass
        records, dropped, plans = _extract_doc(prof, doc["pages"], src, rejs, seen)
        where, _ = reader.run_bounded(locate.locate_values, p, reader.sniff(p), doc["pages"], records)
        for i, r in enumerate(records):
            r.pop("span", None)
            if where and where.get(i):
                r["where"] = where[i]
        wanted = missing_fields(prof, records, plans)
        if args.llm:
            red_pages = [(n, detect.redact(t)[0]) for n, t in doc["pages"]]
            cands, status = llm.fill_fields(red_pages, wanted, model)
            _apply_model(prof, wanted, cands, records, plans, dropped, src, doc["pages"], seen)
            records[:] = [r for r in records if not any(_is_rejected(r, x, doc["pages"], prof) for x in rejs)]
            task["model"] = status
            wanted = missing_fields(prof, records, plans)
        for r in records:
            if (r["group"], r["field"]) not in allowed:
                raise DocError(f"internal: {r['group']}.{r['field']} is not in profile {prof['name']}")
        sug = CFG.route(p, reader.sniff(p), detect.redact("\n".join(t for _, t in doc["pages"]))[0])
        task["sources"].append({"file": src, "sha256": sha, "pages": doc["total"], "text": doc["method"],
                                "suggest": {"dest": sug["dest"], "name": sug["name"]}})
        task["values"] += records
        task["missing"] += [f"{w['group']}.{w['field']}" + (f" ({w['plan']})" if w["plan"] else "") for w in wanted]
        for k, n in dropped.items():
            task["dropped"][k] = task["dropped"].get(k, 0) + n
        if doc["notes"]:
            out(f"{os.path.basename(p)}: " + "; ".join(doc["notes"]))
        uncapped.file_done()
    if rejected:
        task["rejected"] = rejected
    _write_task(task, prof, target, old, out)
    uncapped.note(out)
    return 0


def _write_task(task, prof, target, old, out):
    """Write a new or re-run task (fields, fields --replaces, wrong): in place of an unapproved target, or beside an
    approved one, which is marked superseded; then the counts line and how the user previews and approves it."""
    path = target or _task_path(prof["name"])
    if old:
        task["replaces"] = os.path.basename(old)
    elif target and _load_task(target).get("replaces"):  # re-running a -v2: it still replaces the first file
        task["replaces"] = _load_task(target)["replaces"]
    write_private(path, json.dumps(task, indent=1))
    if old:  # the approved-but-wrong file is never read again
        t = _load_task(old)
        t["superseded_by"] = os.path.basename(path)
        t["superseded_at"] = dt.datetime.now().isoformat(timespec="seconds")
        write_private(old, json.dumps(t, indent=1))
        log_access("supersede", rel(old), "superseded_by=" + os.path.basename(path))
        out(f"superseded: {os.path.basename(old)} (approved earlier; read and file now refuse it)")
    elif target:
        out(f"replaced: {os.path.basename(target)} (was not approved)")
    c = task_summary(task, prof)
    out(f"wrote {rel(path)}: {c['documents']} documents, {len(task['values'])} fields, {len(task['missing'])} missing "
        f"({c['missing_required']} required), {c['flagged']} flagged in {c['flagged_documents']} documents, "
        f"{c['complete']} complete, {sum(task['dropped'].values())} dropped as sensitive "
        f"({detect.fmt_counts(task['dropped'])}); approved: no")
    if places.is_tty():
        preview.preview_table(task, out)
    else:
        out(f"The user previews it in their own terminal: {CFG.cli} preview \"{os.path.basename(path)}\"")
        out(f"or as a page: {CFG.cli} preview --html \"{os.path.basename(path)}\"")
        out(f"then, once they have looked: {CFG.cli} approve \"" + os.path.basename(path) + "\"")
    return path


# ---------------------------------------------------------------- command: wrong
_REJECT_KEYS = ("group", "plan", "row", "field", "page", "label")


def _ftype(prof, rec):
    """The value type of rec's field in prof (a field or a table column), or None."""
    for f in prof.get("fields", []):
        if f["group"] == rec.get("group") and f["name"] == rec.get("field"):
            return f["type"]
    for t in prof.get("tables", []):
        if t["group"] == rec.get("group"):
            for c in t["columns"]:
                if c["name"] == rec.get("field"):
                    return c["type"]
    return None


def _is_rejected(rec, rej, pages, prof=None):
    """True when rec is a value the user marked wrong (fields.is_rejected: the same candidate at the same spot, or the
    same value read back from the rejected spot, for the same field)."""
    return fx.is_rejected(rec, rej, pages, _ftype(prof, rec) if prof else None)


def _extract_doc(prof, pages, src, rejs, seen=None):
    """fx.extract over one document's pages, with the values the user marked wrong kept out: each rejection goes to
    the extractor, which turns the rejected candidate away before ranking, so the field takes its next-best
    candidate or, when there is none, is missing. A record that still matches a rejection, or that lands on a
    detector's region of the text, is dropped (and the second counted, as fields does): defence in depth, so a
    rejection can never let a marked or sensitive value through. seen (fields.extract's): the hidden values counted
    so far, shared by both passes and the caller's later ones, so one value several records reach counts once."""
    seen = set() if seen is None else seen
    if not rejs:
        return fx.extract(prof, pages, src, keep_span=True, seen=seen)
    records, dropped, plans = fx.extract(prof, pages, src, keep_span=True, rejected=rejs, seen=seen)
    spans = {n: detect.find_spans(t) for n, t in pages}
    keep = []
    for r in records:
        if any(_is_rejected(r, x, pages, prof) for x in rejs):
            continue
        sp = r.get("span")
        got = fx.drop_key(r["page"], sp, spans.get(r["page"], [])) if sp else None  # as fields.offer keys and picks
        if got:
            fx.count_drop(dropped, seen, *got)
            continue
        keep.append(r)
    return keep, dropped, plans


def _missing_list(prof, records, plans):
    return [f"{w['group']}.{w['field']}" + (f" ({w['plan']})" if w["plan"] else "")
            for w in missing_fields(prof, records, plans)]


def stdin_is_tty():
    return sys.stdin is not None and sys.stdin.isatty()


def cmd_wrong(args, out=print):
    """The user marks one value of one document wrong: record it in the task (field, page, matched label and spot,
    never the value or any text), re-run fields for that document only with that candidate kept out, and write a new
    unapproved task in place of an unapproved one, or beside an approved one, which is superseded (as fields
    --replaces does). The other documents' values are carried over unchanged; approval never is.

    Only from the user's own terminal: stdin and stdout must both be terminals. approve has the desktop dialog as
    its real check; wrong releases nothing and its result still needs approve, so this gate is defence in depth, but
    stdout alone is too weak: a tool runner that can reach a controlling terminal passes it with "> /dev/tty" and
    its own pipe on stdin. Opening /dev/tty (as approval.tty_io does) would add nothing: it only shows that a
    controlling terminal exists, which the same process may have. Like every gate here it is a speed bump when the
    assistant runs as the same OS user (docs/engine.md, Limits)."""
    if not (places.is_tty() and stdin_is_tty()):  # marking a value wrong steers what fields takes: the user's call
        raise DocError(f"wrong is for the user's own terminal, after preview; {CFG.assistant} never marks values "
                       "wrong (it can say which one looks wrong and give the user the command)")
    p, kind = resolve_output(args.target)
    if kind != "task":
        raise DocError("wrong marks a value in a task file")
    name = os.path.basename(p)
    t = _load_task(p)
    prof = fx.load_profile(t.get("task", ""))
    srcs = t.get("sources", [])
    if not 1 <= args.doc <= len(srcs):
        raise DocError(f"{name} has {len(srcs)} document{'s' if len(srcs) != 1 else ''}: --doc takes 1 to "
                       f"{len(srcs)}, the card's number on the review page")
    src = srcs[args.doc - 1]
    dash = lambda x: str(x or "").replace("_", "-")  # noqa: E731  the page writes invoice-number for invoice_number
    group, _, field = args.field.rpartition(".")
    mine = [v for v in t.get("values", []) if v.get("file") == src["file"]]
    vals = [v for v in mine if dash(v.get("field")) == dash(field) and (not group or dash(v.get("group")) == dash(group))
            and (args.plan is None or v.get("plan") == args.plan) and (args.row is None or v.get("row") == args.row)]
    if not vals:
        have = sorted({f"{v['group']}.{v['field']}" for v in mine})
        raise DocError(f"document {args.doc} of {name} has no value for {args.field} (its fields: "
                       f"{', '.join(have) or 'none'}); a missing field can't be marked wrong")
    if len(vals) > 1:
        raise DocError(f"document {args.doc} of {name} has {len(vals)} values for {args.field} (one per plan or row): "
                       "add --plan or --row, as the command beside each value on the review page does")
    v = vals[0]
    target, old = _replace_target(p, prof["name"])  # refuses a superseded task, as fields --replaces does
    want_prof = _profile_sha256(prof["name"])
    if t.get("profile_sha256") and t["profile_sha256"] != want_prof:
        raise DocError(f"profile {prof['name']} changed since {name} was made: run fields --replaces on the whole "
                       "task instead")
    path = _source_path(src, load_index())
    if not path:
        raise DocError(f"document {args.doc} of {name} is no longer under the records folder: run fields on it again")
    if src.get("sha256") and places.sha256(path) != src["sha256"]:
        raise DocError(f"document {args.doc} of {name} changed since the task was made: run fields on it again")
    pp = resolve_record(path)
    uncapped = Uncapped()
    doc = reader.read_bounded_or_fail(pp)
    _refuse_secret(pp, reader.sensitive_counts(doc))
    pages, new_src = doc["pages"], rel(pp)
    rej = {"sha256": src["sha256"], **{k: v.get(k) for k in _REJECT_KEYS},
           "span": (v.get("where") or {}).get("span")}
    prior = [x for x in t.get("rejected", []) if x.get("sha256") == src["sha256"]]
    # what this document gave before (with the earlier rejections), to take its counts out of the task's totals
    base_recs, base_drop, base_plans = _extract_doc(prof, pages, new_src, prior)
    recs, dropped, plans = _extract_doc(prof, pages, new_src, prior + [rej])
    where, _ = reader.run_bounded(locate.locate_values, pp, reader.sniff(pp), pages, recs)
    for i, r in enumerate(recs):
        r.pop("span", None)
        if where and where.get(i):
            r["where"] = where[i]
    key = ("group", "plan", "row", "field")
    got = {tuple(r.get(k) for k in key) for r in recs}
    for m in mine:  # values the local model filled are kept (wrong runs no model), unless marked or found again
        if m.get("label") == "local model" and m is not v and tuple(m.get(k) for k in key) not in got:
            recs.append({**m, "file": new_src})
    values, placed = [], False
    for x in t.get("values", []):
        if x.get("file") != src["file"]:
            values.append(x)
        elif not placed:
            values += recs
            placed = True
    missing = list(t.get("missing", []))
    for m in _missing_list(prof, base_recs, base_plans):
        if m in missing:
            missing.remove(m)
    missing += _missing_list(prof, recs, plans)
    totals = dict(t.get("dropped", {}))
    for k in set(totals) | set(base_drop) | set(dropped):
        totals[k] = max(0, totals.get(k, 0) - base_drop.get(k, 0) + dropped.get(k, 0))
    task = {k: x for k, x in t.items() if k not in approval.APPROVAL_KEYS and k != "replaces"}
    task.update({"created": dt.datetime.now().isoformat(timespec="seconds"), "approved": False, "keep": False,
                 "sources": [dict(s, file=new_src) if s is src else s for s in srcs], "values": values,
                 "missing": missing, "dropped": {k: n for k, n in totals.items() if n},
                 "rejected": t.get("rejected", []) + [rej]})
    what = f"{v['group']}.{v['field']}" + (" (one plan)" if v.get("plan") else "") + (  # a plan's name is its words
        f" row {v['row']}" if v.get("row") else "")
    log_access("wrong", rel(p), f"doc={args.doc} field={what} page={v.get('page')} label={v.get('label')}",
               getattr(args, "reason", None) or "")
    out(f"marked wrong: {what} in document {args.doc} of {name}; fields re-ran for that document: "
        + ("it took the next candidate" if tuple(v.get(k) for k in key) in got else "the field is now missing"))
    uncapped.file_done()
    _write_task(task, prof, target, old, out)
    uncapped.note(out)
    return 0



def _header(p):
    out = {}
    with open(p, encoding="utf-8") as f:
        for line in f:
            if not line.startswith("# "):
                break
            if line.startswith("# ----"):
                break
            k, _, v = line[2:].partition(":")
            out.setdefault(k.strip(), v.strip())
    return out


def _set_header(p, key, value):
    with open(p, encoding="utf-8") as f:
        lines = f.read().split("\n")
    for i, line in enumerate(lines):
        if line.startswith("# ----"):
            break
        if line.startswith(f"# {key}:"):
            lines[i] = f"# {key}: {value}"
    write_private(p, "\n".join(lines))


def approval_text(t, name):
    """The confirmation dialog's text: task, documents, fields and the money totals per group, flagged count."""
    c = task_summary(t)
    try:
        types = fx.allowed_fields(fx.load_profile(t["task"]))
    except (fx.ProfileError, KeyError):
        types = {}
    groups = {}
    for v in t.get("values", []):
        g = groups.setdefault(v.get("group", "?"), [0, 0.0, False])
        g[0] += 1
        if "total" in v.get("field", "") and types.get((v.get("group"), v.get("field"))) == "money":
            try:
                g[1] += float(_amount(v.get("value")))
                g[2] = True
            except ValueError:
                pass  # not a plain number: the group shows no total rather than a wrong one
    rows = [(g, n, f"{tot:,.2f}" if has else None) for g, (n, tot, has) in sorted(groups.items())]
    return approval.summary(f"{t.get('task', '?')} ({name})", "task", c["documents"], rows, c["flagged"])


def _confirm(args, text):
    try:
        return approval.confirm("Approve document fields", text, terminal=getattr(args, "terminal_confirm", False))
    except approval.ApprovalError as e:
        raise DocError(str(e)) from e


def cmd_approve(args, out=print):
    if not places.is_tty():  # defence in depth: the desktop dialog below is the real check
        raise DocError(f"approve is for the user's own terminal, after preview; {CFG.assistant} never approves its "
                       "own reads")
    p, kind = resolve_output(args.target)
    name = os.path.basename(p)
    if kind == "task":
        t = _load_task(p)
        if t.get("superseded_by"):
            raise DocError(f"not approved: {name} is superseded by {t['superseded_by']}")
        how = _confirm(args, approval_text(t, name))
        t.update(approval.seal_task(t))
        write_private(p, json.dumps(t, indent=1))
        try:
            approval.check_task(_load_task(p), name)
        except approval.ApprovalError as e:
            raise DocError(f"approval of {name} did not save") from e
        log_access("approve", rel(p), f"{kind} via={how}")
        out(f"approved: {name} ({len(t.get('sources', []))} documents, {len(t['values'])} fields)")
        return 0
    h = _header(p)
    if h.get("needs-review") == "yes":
        out("note: this extract is marked needs-review: the user has checked its [LLM-FLAGGED] spans")
    how = _confirm(args, approval.summary(name, "extract", 1, [(f"pages {h.get('pages', '?')}", None, None)],
                                          h.get("llm-flags", "none"), question=approval.QUESTION_EXTRACT))
    with open(p, encoding="utf-8") as f:
        write_private(p, approval.seal_extract(f.read()))
    log_access("approve", rel(p), f"{kind} via={how}")
    out(f"approved: {name} (extract, pages {_header(p).get('pages', '?')})")
    return 0


def approved_word(t):
    """status's approved column: yes only when the approval hash still matches (sources are checked by read)."""
    if t.get("approved") is not True:
        return "no"
    if not t.get("approved_hash"):
        return "no hash"
    return "yes" if approval.task_digest(t) == t["approved_hash"] else "CHANGED"


def cmd_status(args, out=print):
    """Task files with approved yes/no, superseded, counts and created dates. No values."""
    d = state_dir("tasks")
    rows = [("task file", "profile", "approved", "docs", "fields", "missing", "req. missing", "flagged docs",
             "complete", "created", "note")]
    for n in sorted(os.listdir(d)):
        if not n.endswith(".json"):
            continue
        try:
            t = _load_task(os.path.join(d, n))
        except (OSError, ValueError):
            rows.append((n, "?", "?", "", "", "", "", "", "", "", "unreadable"))
            continue
        c = task_summary(t)
        note = f"superseded by {t['superseded_by']}" if t.get("superseded_by") else (
            f"replaces {t['replaces']}" if t.get("replaces") else "")
        rows.append((n, t.get("task", "?"), approved_word(t), str(c["documents"]),
                     str(c["fields"]), str(c["missing"]), str(c["missing_required"]), str(c["flagged_documents"]),
                     str(c["complete"]), (t.get("created") or "?")[:16].replace("T", " "), note))
    if len(rows) == 1:
        out("no task files")
        return 0
    w = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        out("  ".join(x.ljust(w[i]) for i, x in enumerate(r)).rstrip())
    if getattr(args, "detail", False):  # field names and flag reasons with counts, never values
        for n in sorted(os.listdir(d)):
            if not n.endswith(".json"):
                continue
            try:
                t = _load_task(os.path.join(d, n))
                prof = fx.load_profile(t["task"])
            except (OSError, ValueError, KeyError, fx.ProfileError):
                continue
            miss = Counter(t.get("missing", []))
            why = Counter()
            for src in t.get("sources", []):
                recs = typed_records(prof, [v for v in t["values"] if v.get("file") == src["file"]])
                for i, reason in fx.document_flags(recs).items():
                    why[f"{recs[i]['field']}: {reason}"] += 1
            labs = Counter(f"{v['field']} <- {v['label']}" for v in t.get("values", []))
            loc = Counter("box" if (v.get("where") or {}).get("box") else "line" if (v.get("where") or {}).get("span")
                          else "none" for v in t.get("values", []))
            out(f"{n}: missing " + (", ".join(f"{k} {c}" for k, c in sorted(miss.items())) or "none")
                + "; flagged " + (", ".join(f"{k} ({c})" for k, c in sorted(why.items())) or "none")
                + "; matched by " + ", ".join(f"{k} {c}" for k, c in sorted(labs.items()))
                + "; located: " + ", ".join(f"{k} {c}" for k, c in sorted(loc.items())))
    return 0


def _source_path(src, idx):
    """Where a task's or extract's source document is now: its recorded path, else where the index says it was
    filed (same sha256). None when neither exists."""
    for relp in (src.get("file"), (idx.get("files", {}).get(src.get("sha256")) or {}).get("path")):
        if relp and os.path.isfile(os.path.join(root(), relp)):
            return os.path.join(root(), relp)
    return None


def check_approved(t, name):
    """DocError unless the task is approved, unchanged since, and its source documents are unchanged."""
    try:
        approval.check_task(t, name)
        idx = load_index()
        approval.check_sources(t.get("sources", []), lambda s: _source_path(s, idx), places.sha256, name)
    except approval.ApprovalError as e:
        raise DocError(str(e)) from e


def cmd_read(args, out=print):
    if not args.reason or not args.reason.strip():
        raise DocError("read needs --reason")
    p, kind = resolve_output(args.target)
    name = os.path.basename(p)
    if kind == "task":
        t = _load_task(p)
        if t.get("superseded_by"):
            raise DocError(f"{name} is superseded by {t['superseded_by']}: read that one once approved")
        check_approved(t, name)
        want = {f.strip() for f in args.fields.split(",")} if args.fields else None
        vals = [{k: v[k] for k in ("group", "plan", "row", "field", "value", "file", "page", "label") if k in v}
                for v in t["values"] if not want or v["field"] in want or f"{v['group']}.{v['field']}" in want]
        log_access("read", rel(p), "fields=" + ",".join(sorted({f"{v['group']}.{v['field']}" for v in vals})),
                   args.reason)
        out(json.dumps({"task": t["task"], "sources": [s["file"] for s in t["sources"]], "values": vals,
                        "missing": t["missing"], "dropped": t["dropped"]}, indent=1))
        return 0
    with open(p, encoding="utf-8") as f:
        text = f.read()
    h = _header(p)
    try:
        approval.check_extract(h, text, name)
        idx = load_index()
        approval.check_sources([{"file": h.get("source"), "sha256": h.get("sha256")}],
                               lambda s: _source_path(s, idx), places.sha256, name)
    except approval.ApprovalError as e:
        raise DocError(str(e)) from e
    if args.fields:
        raise DocError("--fields is for task files")
    log_access("read", rel(p), f"pages={h.get('pages', '?')}", args.reason)
    out(text.rstrip("\n"))
    return 0


def cmd_keep(args, out=print):
    p, kind = resolve_output(args.target)
    if kind == "task":
        t = _load_task(p)
        t["keep"] = True
        write_private(p, json.dumps(t, indent=1))
    else:
        _set_header(p, "keep", "yes")
    log_access("keep", rel(p), kind)
    out(f"kept (cleanup skips it): {rel(p)}")
    return 0


def cmd_cleanup(args, out=print):
    now = dt.datetime.now()
    limit = dt.timedelta(days=args.older_than)
    gone, kept = [], 0
    for p in sorted(os.path.join(state_dir("tasks"), n) for n in os.listdir(state_dir("tasks"))):
        if not p.endswith(".json"):
            continue
        try:
            t = _load_task(p)
        except (OSError, ValueError):
            continue
        if args.task and t.get("task") != args.task:
            continue
        if t.get("keep"):
            kept += 1
            continue
        created = dt.datetime.fromisoformat(t.get("created", now.isoformat()))
        if now - created >= limit:
            gone.append(p)
    if not args.task:
        for n in sorted(os.listdir(state_dir("extracts"))):
            p = os.path.join(state_dir("extracts"), n)
            if not n.endswith(".txt"):
                continue
            if _header(p).get("keep") == "yes":
                kept += 1
                continue
            if now - dt.datetime.fromtimestamp(os.path.getmtime(p)) >= limit:
                gone.append(p)
    for p in gone:
        out(("would delete: " if args.dry_run else "deleted: ") + rel(p))
        if not args.dry_run:
            os.unlink(p)
    out(f"{len(gone)} {'would be ' if args.dry_run else ''}deleted, {kept} kept")
    if not args.dry_run and gone:
        log_access("cleanup", f"{len(gone)} files", f"task={args.task or 'all'} older-than={args.older_than}d")
    return 0


# ---------------------------------------------------------------- command: extract
def parse_pages(spec):
    pages = set()
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", part)
        if not m:
            raise DocError(f"--pages takes numbers and ranges such as 1-2,4, not {part!r}")
        a, b = int(m.group(1)), int(m.group(2) or m.group(1))
        if a < 1 or b < a or b - a > 200:
            raise DocError(f"bad page range {part!r}")
        pages.update(range(a, b + 1))
    if not pages:
        raise DocError("extract needs --pages (for example --pages 1-2)")
    return sorted(pages)


def _ranges(pages):
    out, start, prev = [], None, None
    for p in pages:
        if start is None:
            start = prev = p
        elif p == prev + 1:
            prev = p
        else:
            out.append(f"{start}-{prev}" if prev != start else str(start))
            start = prev = p
    if start is not None:
        out.append(f"{start}-{prev}" if prev != start else str(start))
    return ",".join(out)


def build_extract(p, pages, llm_check=False, model=None):
    """(header+text, counts, needs_review). Screens the whole file for secrets first."""
    full = reader.read_bounded_or_fail(p, whole=True)
    counts = reader.sensitive_counts(full)
    _refuse_secret(p, counts)
    doc = reader.read_bounded_or_fail(p, pages=pages, barcodes=False)
    got = [n for n, _ in doc["pages"]]
    body, red = [], Counter()
    for n, text in doc["pages"]:
        t, c = detect.redact(text)
        red.update(c)
        body.append(f"--- page {n} ---\n{t.rstrip()}")
    text = "\n\n".join(body) if any(t.strip() for _, t in doc["pages"]) else ""
    status, flags = "off", {}
    if llm_check and text:
        text, flags, status = llm.flag_spans(text, model)
    needs = bool(flags) or status.startswith("failed")
    head = ["# doc-intake redacted extract", f"# source: {rel(p)}", f"# sha256: {places.sha256(p)}",
            f"# pages: {_ranges(got) or 'none'} of {full['total']}", f"# text: {doc['method']}",
            f"# redacted: {detect.fmt_counts(dict(red))}", f"# llm-check: {status}",
            f"# llm-flags: {detect.fmt_counts(flags) if flags else 'none'}",
            f"# needs-review: {'yes' if needs else 'no'}", "# approved: no", "# keep: no",
            f"# created: {dt.datetime.now().isoformat(timespec='seconds')}", "# " + WARNING]
    if doc["notes"]:
        head.append("# notes: " + "; ".join(doc["notes"]))
    if not text.strip():
        text = "(no text could be read from these pages)"
    return "\n".join(head) + "\n# ----\n" + text + "\n", dict(red), needs, flags, status


def cmd_extract(args, out=print):
    pages = parse_pages(args.pages)
    model = args.model or CFG.model()
    uncapped = Uncapped()
    for name in args.files:
        p = resolve_record(name)
        content, red, needs, flags, status = build_extract(p, pages, args.llm_check, model)
        stem = clean_part(os.path.splitext(os.path.basename(p))[0])
        dest = os.path.join(state_dir("extracts"), f"{places.sha256(p)[:8]} - {stem} p{_ranges(pages)}.txt")
        write_private(dest, content)
        log_access("extract", rel(p), f"pages={_ranges(pages)}", "user asked")
        out(f"wrote {rel(dest)}: redacted {detect.fmt_counts(red)}; llm-check {status}; "
            f"needs-review: {'yes' if needs else 'no'}; approved: no")
        out(f"The user looks at it in their own editor, then: {CFG.cli} approve \""
            + os.path.basename(dest) + "\"")
        uncapped.file_done()
    uncapped.note(out)
    return 0


def approved_task_for(digest, kinds=("receipt", "invoice")):
    """(path, task) of the newest approved, unchanged task file of one of kinds with a source of this sha256, the
    task narrowed to that one source and its values; or None: what a host's filing step files from."""
    d = state_dir("tasks")
    best = None
    for n in sorted(os.listdir(d)):
        if not n.endswith(".json"):
            continue
        try:
            t = _load_task(os.path.join(d, n))
        except (OSError, ValueError):
            continue
        if not (t.get("task") in kinds and t.get("approved") is True and not t.get("superseded_by")
                and approval.task_digest(t) == t.get("approved_hash")):
            continue
        # a task may cover a batch of documents: take this document's source and only its values
        src = next((s for s in t.get("sources", []) if s.get("sha256") == digest), None)
        if src is None:
            continue
        one = dict(t, sources=[src], values=[x for x in t.get("values", []) if x.get("file") == src.get("file")])
        if best is None or t.get("created", "") >= best[1].get("created", ""):
            best = (os.path.join(d, n), one)
    return best


def _task_files():
    """[(task file name, task)] for every readable task file."""
    d, out = state_dir("tasks"), []
    for n in sorted(os.listdir(d)):
        if n.endswith(".json"):
            try:
                out.append((n, _load_task(os.path.join(d, n))))
            except (OSError, ValueError):
                continue
    return out


