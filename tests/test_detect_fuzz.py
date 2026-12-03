"""Seeded random fuzzing of the detectors, standard library only (stands in for ClusterFuzzLite until pip is allowed).

Each case is receipt-like filler (words, amounts, dates, dashes, digit runs, punctuation, newlines) with fake values
planted in it: valid SSN and ITIN shapes (alone, fused onto digits, dash-touched, chained, or split by a space, dot,
slash or spaced dash), Luhn-valid card numbers with issuer prefixes (plain or grouped, some with a labelled security
code after them), card security codes in tables under their column's label (a pipe table, a header with a page
number, a two-cell header), routing numbers that pass the ABA checksum (a dash may touch them, some with an IBAN that passes
mod-97 after them, compact or grouped, hidden as one [IBAN]), e-mail addresses and phone numbers, each in a
context the detectors promise to hide it in (docs/engine.md, Limits). For every case:

1. no letter or digit of a planted value is left showing by redact, and its text never appears in the output;
2. find_spans covers every letter and digit redact hides, its spans sorted and non-overlapping;
3. every digit the frozen round-5 detector (tests/_detect_r5.py) hid, through find_spans or redact, stays hidden;
4. nothing raises, and a case takes well under a second;
5. find_spans counts what redact counts, kind by kind;
6. a control run (Luhn-failing digit groups in the odd gaps a card may be written with, no issuer prefix) gets no
   span the frozen round-5 detector didn't make; with an issuer prefix the run is a misread card, a planted
   long-number that property 1 checks is hidden.

Every value is built at run time from a fixed seed, so nothing here is a real number. For a longer run:
`DOC_INTAKE_FUZZ_CASES=50000 python3 -I -m pytest -q tests/test_detect_fuzz.py` (about a minute; 5000 cases take
about 7 seconds). A failure names the case index and its text, so `_case(index)` rebuilds it. ACCEPTED_SHOWING names
any case whose plant is accepted to show (none now: 50000 cases hide every plant).
"""
import os
import random
import re
import time

import pytest

import _detect_r5 as frozen
from doc_intake import detect

SEED = 20261202
CASES = int(os.environ.get("DOC_INTAKE_FUZZ_CASES", "300"))
# Cases whose plant is accepted to show (docs/followups.md, decided): {index: kind}. Property 1 skips plants of that
# kind there; the rest holds. Case 48750 (a card one group per line in an unlabelled list) is hidden since round 18.
ACCEPTED_SHOWING = {}
SLOW = 1.0  # seconds a case may take, generous so a busy CI runner isn't flaky

WORDS = ["Total", "Subtotal", "TAX", "Qty", "Item", "Store", "Thank", "you", "Cashier", "Ref", "Order", "SKU", "Paid",
         "Visa", "Change", "Due", "Invoice", "Balance", "Smith", "ORD", "Tel", "Part", "no."]
PUNCT = [".", ",", ":", ";", "#", "/", "(", ")", "*", "$", "%", "&"]
SAFE = [" ", "\n", ", ", ": ", " (", ") ", "; ", "\t", " # ", " * "]  # contexts every detector promises to hide in


def _filler(rng):
    r = rng.random()
    if r < 0.30:
        return rng.choice(WORDS)
    if r < 0.42:
        return "$%d.%02d" % (rng.randint(0, 9999), rng.randint(0, 99))
    if r < 0.50:
        return rng.choice(["%02d/%02d/%d" % (rng.randint(1, 12), rng.randint(1, 28), rng.randint(2020, 2039)),
                           "%d-%02d-%02d" % (rng.randint(2020, 2039), rng.randint(1, 12), rng.randint(1, 28)),
                           "Jan %d, %d" % (rng.randint(1, 28), rng.randint(2020, 2039))])
    if r < 0.65:
        return "".join(rng.choice("0123456789") for _ in range(rng.randint(1, 12)))
    if r < 0.75:
        return rng.choice(["-", "--", " - ", "-" * rng.randint(3, 12)])
    if r < 0.85:
        return rng.choice(PUNCT)
    return rng.choice([" ", "  ", "\n", "\n\n", "\t", " " * rng.randint(2, 40)])


def _digits(rng, n):
    return "".join(rng.choice("0123456789") for _ in range(n))


def _ssn(rng):
    area = rng.randint(100, 899)  # never 0xx or 9xx: a 2 or 1 before it can't make a year-month stub (20xx-01, 19xx-)
    while area == 666:
        area = rng.randint(100, 899)
    shape = (str(area), "%02d" % rng.randint(1, 99), "%04d" % rng.randint(1, 9999))
    assert detect.ssn_kind(*shape) == "ssn", shape
    return "-".join(shape)


def _itin(rng):
    shape = ("9" + _digits(rng, 2), "%02d" % rng.choice(sorted(detect.ITIN_GROUPS)), "%04d" % rng.randint(1, 9999))
    assert detect.ssn_kind(*shape) == "itin", shape
    return "-".join(shape)


def _bad_shape(rng):
    shape = (rng.choice(["000", "666"]), "%02d" % rng.randint(1, 99), "%04d" % rng.randint(1, 9999))
    assert detect.ssn_kind(*shape) is None, shape
    return "-".join(shape)


ISSUERS = [("4", 16), ("4", 13), ("4", 19), ("51", 16), ("55", 16), ("2221", 16), ("2720", 16), ("34", 15),
           ("37", 15), ("6011", 16), ("65", 16), ("3528", 16), ("3589", 16), ("36", 14), ("300", 14)]


def _luhn_digit(body):
    """The check digit that makes body + it pass Luhn."""
    for d in "0123456789":
        if detect.luhn_ok(body + d):
            return d
    raise AssertionError(body)


def _card(rng):
    prefix, n = rng.choice(ISSUERS)
    body = prefix + _digits(rng, n - len(prefix) - 1)
    d = body + _luhn_digit(body)
    assert detect.is_card(d), d
    return d


def _routing(rng):
    head = "%02d" % rng.choice(sorted(detect.ABA_PREFIXES)) + _digits(rng, 6)
    w = (3, 7, 1, 3, 7, 1, 3, 7)
    d = head + str(-sum(int(c) * k for c, k in zip(head, w)) % 10)
    assert detect.aba_ok(d), d
    return d


def _email(rng):
    local = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(rng.randint(1, 10)))
    if rng.random() < 0.3:
        local += "." + "".join(rng.choice("abcdefgh") for _ in range(rng.randint(1, 5)))
    return local + "@" + rng.choice(["example.com", "example.org", "mail.example.net"])


def _phone(rng):
    a, b, c = str(rng.randint(2, 9)) + _digits(rng, 2), str(rng.randint(2, 9)) + _digits(rng, 2), _digits(rng, 4)
    return rng.choice(["(%s) %s-%s", "%s-%s-%s", "%s.%s.%s", "%s %s %s", "+1 %s-%s-%s", "1-%s-%s-%s"]) % (a, b, c)


# What may touch a plant on each side: an SSN shape is hidden whatever touches it (a fused run, a dash, a word), a
# plain card or routing number fused onto digits becomes a long number; "" lets the next filler token touch it.
SSN_LEFT = SAFE + ["", "", "-", "--", "ORD-", "Smith--", "1", "12345", "Item 12345", "1234567890", "12345-",
                   "2030-12-31-", "Ref ", "x", "SSN: ", "Acct 12345", "DL 12345"]
SSN_RIGHT = SAFE + ["", "", "-", "-Smith", "12", "1111111111", "-12", "/1234", "-30722", "--12", " -12"]
CARD_LEFT = SAFE + ["", "Card ", "x", "#", "12", "-"]
# A card security code's label and what sits between it and the card (detect._CARD_CODE). CID, CSC and a bare
# security code carry their own card cue: the card before them may be fused into a long number, no cue then.
CODE_LABELS = [" CVV: ", " cvv ", " CVC2: ", " Card CID ", " Visa security code ", " exp 12/30 CSC ", " CVV2/CVC2 ",
               " exp 12/30 cvv ", "\nCard security code: ", ", CAV2 ", " card verification code #", " CVV code: ",
               " CVV Code ",
               " cvv value ", " CVV number is ", " CVV no. ", " Security code (3 digits on back): "]
ROUTING_LEFT = SAFE + ["", "ABA ", "RTN: ", "x", "12", "-", "ABA-", "--", "12-"]
ROUTING_RIGHT = SAFE + ["", "x", "12", "-", "-22", "--", "- "]
# A split SSN (one space, dot or slash, or a spaced dash, in both gaps) is hidden only when no digit group touches it,
# so its contexts end in a character no touching gap holds: filler digits beside them can't reach the shape.
SPLIT_GAPS = [" ", ".", "/", " - "]
# A neighbour another value hides, or a token holding other characters (a date, a time), doesn't block it.
SPLIT_LEFT = ["Ref ", "SSN ", ": ", " (", "\n", "Smith ", "# ", "Qty ", " DL 1234567 ", "Date 2030-01-05 ",
              "Time 12:34:56 "]
SPLIT_RIGHT = [" end", ")", ", ", "\n", "; ", " x", " DL 7654321 "]


# Gaps a card may be written with that _CARD doesn't take (detect._odd_cards), and the plain ones it does, mixed in.
ODD_GAPS = ["/", "_", ",", "|", " - ", " / ", "  ", "   ", "\t", "\n", "\r\n", "\n\n", " \n", "\n \n", "\u00a0",
            "\u2010", "\u2013", "\u2014", " \u2013 ", "\u2009", " | ", ", ", "--", " - - ", "*", ":", ";", "'",
            "\u00b7", "\u200b", "\u2060", " " * 25, " " * 40]
PLAIN_GAPS = [" ", "-", "."]
ODD_SIZES = {16: [(4, 4, 4, 4)], 15: [(4, 6, 5)], 14: [(4, 6, 4)], 19: [(4, 4, 4, 4, 3)],
             13: [(4, 4, 4, 1), (4, 4, 5)]}


def _odd_grouped(rng, d):
    """d in groups (4-4-4-4, 4-6-5, 4-6-4, 4-4-4-4-3 or 4-4-4-1, by its length) with odd gaps: one throughout, or
    mixed (some plain), always at least one odd."""
    sizes = rng.choice(ODD_SIZES[len(d)])
    if rng.random() < 0.5:
        gaps = [rng.choice(ODD_GAPS)] * (len(sizes) - 1)
    else:
        gaps = [rng.choice(ODD_GAPS + PLAIN_GAPS) for _ in sizes[1:]]
        gaps[rng.randrange(len(gaps))] = rng.choice(ODD_GAPS)
    out, pos = d[:sizes[0]], sizes[0]
    for gap, n in zip(gaps, sizes[1:]):
        out += gap + d[pos:pos + n]
        pos += n
    return out


def _no_card_stretch(d, sizes):
    """Whether no stretch of whole groups of d (in sizes) is a card: a control run hides nothing new."""
    cuts = [0]
    for n in sizes:
        cuts.append(cuts[-1] + n)
    return not any(detect.is_card(d[cuts[i]:cuts[j]]) for i in range(len(sizes)) for j in range(i + 1, len(sizes) + 1))


def _odd_misread(rng, prefixed):
    """A card-grouped run in odd gaps whose every stretch of whole groups fails is_card: with an issuer prefix (a
    misread card, hidden as a number) or without one (a control, hidden by nothing new)."""
    while True:
        if prefixed:
            prefix, n = rng.choice([i for i in ISSUERS if i[1] in ODD_SIZES])
        else:
            prefix, n = rng.choice("0189"), rng.choice(sorted(ODD_SIZES))
        d = prefix + _digits(rng, n - len(prefix))
        if detect.card_prefix_ok(d) != prefixed:
            continue
        text = _odd_grouped(rng, d)
        if _no_card_stretch(d, [len(g) for g in re.findall(r"\d+", text)]):
            return text


# IBAN layouts by country (a letter, n a digit, c either), for IBANs built with valid mod-97 check digits
IBAN_LAYOUTS = [("GB", "aaaa" + "n" * 14), ("DE", "n" * 18), ("FR", "n" * 10 + "c" * 11 + "nn"),
                ("NL", "aaaa" + "n" * 10), ("BE", "n" * 12), ("ES", "n" * 20), ("IT", "a" + "n" * 10 + "c" * 12),
                ("NO", "n" * 11), ("CH", "n" * 5 + "c" * 12), ("PL", "n" * 24)]
IBAN_SEPS = ["", "", " ", " ", "-", "\u00a0", "\t", ".", "/", "\u2009", "\u202f"]


def _iban(rng):
    """(text, start, length): an IBAN that passes mod-97, compact or grouped by 4 (one separator throughout, maybe
    one line break at a group's end), upper case; after an IBAN label, maybe lower case, or in groups of any size
    split by column gaps and line breaks (no blank line)."""
    country, layout = rng.choice(IBAN_LAYOUTS)
    pick = {"a": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "n": "0123456789", "c": "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"}
    bban = "".join(rng.choice(pick[c]) for c in layout)
    check = 98 - int("".join(str(int(c, 36)) for c in bban + country + "00")) % 97
    value = country + "%02d" % check + bban
    assert detect.iban_ok(value), value
    sep = rng.choice(IBAN_SEPS)
    if sep:
        groups = [value[i:i + 4] for i in range(0, len(value), 4)]
        value = sep.join(groups)
        if rng.random() < 0.2:  # wrapped across a line at one group's end
            k = rng.randrange(1, len(groups))
            value = sep.join(groups[:k]) + rng.choice(["\n", "\r\n", " \n  "]) + sep.join(groups[k:])
    head = rng.choice(["", "IBAN ", "IBAN: "])
    if head and rng.random() < 0.3:  # after a label, groups of any size split by column gaps and line breaks
        compact = re.sub(r"[\s./-]", "", value)
        cuts = sorted(rng.sample(range(4, len(compact)), rng.randint(1, 5)))  # its first four stay together
        parts = [compact[a:b] for a, b in zip([0] + cuts, cuts + [len(compact)])]
        value = parts[0] + "".join(rng.choice(["  ", "   ", "\t", "\n", "\n  ", "\r\n"]) + p for p in parts[1:])
    if head and rng.random() < 0.3:
        value = value.lower()
    return head + value, len(head), len(value)


def _plant(rng):
    """(text, [(offset, length, kind)]): one planted value or chain in its context; offsets are within text. A
    control run (kind "control") is no value: it must get no span the round-5 detector didn't make."""
    r = rng.random()
    if r < 0.07:  # a card in odd gaps (detect._odd_cards)
        d = _card(rng)
        while len(d) not in ODD_SIZES:
            d = _card(rng)
        value = _odd_grouped(rng, d)
        left, right = rng.choice(SAFE), rng.choice(SAFE)
        return left + value + right, [(len(left), len(value), "card")]
    if r < 0.14:  # Luhn-failing runs in the same gaps, words on each side so nothing joins the run: with an issuer
        # prefix a misread card, hidden as a number; without one a control
        prefixed = r < 0.11
        value = _odd_misread(rng, prefixed)
        left, right = rng.choice(SAFE) + "Ref ", " end" + rng.choice(SAFE)
        return left + value + right, [(len(left), len(value), "long-number" if prefixed else "control")]
    r = rng.random()
    if r < 0.35:
        value = _ssn(rng) if rng.random() < 0.75 else _itin(rng)
        kind = detect.ssn_kind(*value.split("-"))
        left, right = rng.choice(SSN_LEFT), rng.choice(SSN_RIGHT)
        return left + value + right, [(len(left), len(value), kind)]
    if r < 0.42:  # a valid shape split by a space, dot, slash or spaced dash, the same in both gaps
        value = (_ssn(rng) if rng.random() < 0.75 else _itin(rng)).replace("-", rng.choice(SPLIT_GAPS))
        kind = detect.ssn_kind(*re.findall(r"\d+", value))
        left, right = rng.choice(SPLIT_LEFT), rng.choice(SPLIT_RIGHT)
        return left + value + right, [(len(left), len(value), kind)]
    if r < 0.50:  # a dash-joined chain of shapes holding at least one valid one
        links = []
        for _ in range(rng.randint(2, 5)):
            links.append(rng.choice([_ssn, _ssn, _itin, _bad_shape])(rng))
        if not any(detect.ssn_kind(*s.split("-")) for s in links):
            links[rng.randrange(len(links))] = _ssn(rng)
        left, right = rng.choice(SSN_LEFT), rng.choice(SSN_RIGHT)
        text, plants = left, []
        for i, s in enumerate(links):
            if i:
                text += "-"
            k = detect.ssn_kind(*s.split("-"))
            if k:
                plants.append((len(text), len(s), k))
            text += s
        return text + right, plants
    if r < 0.68:
        d = _card(rng)
        if len(d) == 16 and rng.random() < 0.5:  # grouped 4-4-4-4, only where nothing touches it
            sep = rng.choice([" ", "-"])
            value = sep.join(d[i:i + 4] for i in range(0, 16, 4))
            left, right = rng.choice(SAFE), rng.choice(SAFE)
        elif len(d) == 15 and rng.random() < 0.5:  # grouped 4-6-5
            value = " ".join((d[:4], d[4:10], d[10:]))
            left, right = rng.choice(SAFE), rng.choice(SAFE)
        else:
            value = d
            left, right = rng.choice(CARD_LEFT), rng.choice(SAFE + ["", "x", "12", "-"])
        plants = [(len(left), len(value), "card")]
        # half the cards get a labelled security code after them, drawn from the card's own generator so the
        # case's stream (and every other case's text) stays as it was
        crng = random.Random(int(d))
        if crng.random() < 0.5:
            code = _digits(crng, crng.choice((3, 4)))
            right += crng.choice(CODE_LABELS)
            plants.append((len(left) + len(value) + len(right), len(code), "card-code"))
            right += code + crng.choice(SAFE)
        return left + value + right, plants
    if r < 0.80:
        value = _routing(rng)
        left, right = rng.choice(ROUTING_LEFT), rng.choice(ROUTING_RIGHT)
        plants = [(len(left), len(value), "routing")]
        # some routing numbers get an IBAN after them, drawn from the number's own generator so the case's stream
        # (and every other case's text) stays as it was
        irng = random.Random(int(value) * 31 + 7)
        if irng.random() < 0.4:
            right += irng.choice(SAFE)
            iban, at, n = _iban(irng)
            plants.append((len(left) + len(value) + len(right) + at, n, "iban"))
            right += iban + irng.choice(SAFE)
        return left + value + right, plants
    if r < 0.90:
        value = _email(rng)
        left, right = rng.choice(SAFE + ["", "x", "Email: "]), rng.choice(SAFE)
        return left + value + right, [(len(left), len(value), "email")]
    value = _phone(rng)
    left, right = rng.choice(SAFE + ["Tel: "]), rng.choice(SAFE)
    return left + value + right, [(len(left), len(value), "phone")]


TABLE_LABELS = ["CVV", "CVV2", "CVC", "CVC2", "CAV2", "cvv"]
TABLE_HEADS = ["Name", "Cardholder", "Exp", "Expiry", "Type", "Holder name"]
TABLE_NAMES = ["J Doe", "A Smith", "Visa", "MC", "Amex", "Lee"]


def _table(rng):
    """(piece, [(offset, length, "card-code")]): a card security code in a table under its column's label: a pipe
    table (with or without a rule line), a spaced header with a page number in it, or a two-cell header over a
    two-cell row whose other cell has no digit. Columns are padded so the code sits under its label."""
    shape = rng.choice(("pipe", "page", "two"))
    label, code = rng.choice(TABLE_LABELS), _digits(rng, rng.choice((3, 4)))
    if shape == "two":
        heads, row = [rng.choice(TABLE_HEADS)], [rng.choice(TABLE_NAMES)]
    else:
        heads = rng.sample(TABLE_HEADS, 2)
        row = [rng.choice(TABLE_NAMES), "12/30"]
    at = rng.randint(0, len(heads))
    heads.insert(at, label)
    row.insert(at, code)
    widths = [max(len(h), len(r)) for h, r in zip(heads, row)]
    sep = " " * rng.randint(2, 4)
    if shape == "pipe":
        def line(cells):
            return "| " + " | ".join(c.ljust(w) for c, w in zip(cells, widths)) + " |"
        rule = ("|" + "|".join("-" * (w + 2) for w in widths) + "|\n") if rng.random() < 0.5 else ""
        head, body = line(heads) + "\n" + rule, line(row)
        offset = len(head) + 2 + sum(w + 3 for w in widths[:at])
    else:
        head = sep.join(c.ljust(w) for c, w in zip(heads, widths)).rstrip()
        if shape == "page":
            head += sep + "Page %d" % rng.randint(1, 9)
        head += "\n"
        body = sep.join(c.ljust(w) for c, w in zip(row, widths)).rstrip()
        offset = len(head) + sum(w + len(sep) for w in widths[:at])
    return head + body, [(offset, len(code), "card-code")]


def _case(index):
    """(text, plants) for case index: plants are [(start, end, kind)] in text."""
    rng = random.Random(SEED * 1_000_003 + index)
    text, plants = "", []
    for _ in range(rng.randint(1, 4)):
        for _ in range(rng.randint(0, 8)):
            text += _filler(rng)
        piece, found = _plant(rng)
        base = len(text)
        text += piece
        plants += [(base + o, base + o + n, k) for o, n, k in found]
    trng = random.Random(SEED * 7_000_003 + index)  # its own stream, so every other part of the case stays as it was
    if trng.random() < 0.2:  # a card security code in a table, on lines of its own
        piece, found = _table(trng)
        base = len(text) + 1
        text += "\n" + piece + "\n"
        plants += [(base + o, base + o + n, k) for o, n, k in found]
    for _ in range(rng.randint(0, 6)):
        text += _filler(rng)
    if rng.random() < 0.5:  # a plant at a line edge: the text's very start or end, nothing before or after it
        piece, found = _plant(rng)
        if rng.random() < 0.5:
            cut = len(piece) - len(piece.lstrip(" \t\n"))
            piece = piece[cut:]
            plants = [(s + len(piece) + 1, e + len(piece) + 1, k) for s, e, k in plants]
            plants += [(o - cut, o - cut + n, k) for o, n, k in found]
            text = piece + "\n" + text
        else:
            piece = piece.rstrip(" \t\n")
            base = len(text) + 1
            text += "\n" + piece
            plants += [(base + o, base + o + n, k) for o, n, k in found]
    return text, plants


def _covered(spans, n):
    c = [False] * n
    for s, e, _, _ in spans:
        for k in range(s, e):
            c[k] = True
    return c


def _frozen_redact_kept(text):
    """Positions in text whose characters the frozen redact left as they were (as tests/test_detect_differential.py)."""
    chars, orig = list(text), list(range(len(text)))
    for _ in range(3):
        spans = frozen.find_spans("".join(chars))
        if not spans:
            break
        nc, no, pos = [], [], 0
        for s, e, _, tag in spans:
            nc += chars[pos:s] + list(tag)
            no += orig[pos:s] + [None] * len(tag)
            pos = e
        chars, orig = nc + chars[pos:], no + orig[pos:]
    return {o for o in orig if o is not None}


def _check(index, text, plants):
    """Assert the four properties for one case; a failure names the case and its (fake) text."""
    where = "case %d (seed %d): %r" % (index, SEED, text)
    t0 = time.perf_counter()
    spans = detect.find_spans(text)
    red, counted, kept = detect._redact_map(text)
    elapsed = time.perf_counter() - t0
    kept = set(kept)
    alnum = [k for k, ch in enumerate(text) if ch.isalnum()]

    # 1. no planted value shows
    for s, e, kind in plants:
        if kind == "control" or ACCEPTED_SHOWING.get(index) == kind:
            continue
        showing = [k for k in range(s, e) if text[k].isalnum() and k in kept]
        assert not showing, "%s: %s %r shows in %r" % (where, kind, text[s:e], red)
        # a 3- or 4-digit code can occur elsewhere in the output (a card tag's last four): its positions are checked
        assert kind == "card-code" or text[s:e] not in red, "%s: %s %r in %r" % (where, kind, text[s:e], red)
        if kind == "iban":
            assert "[IBAN]" in red, "%s: IBAN %r not tagged in %r" % (where, text[s:e], red)
        if kind == "long-number":  # a misread card in odd gaps: hidden as a number
            assert "[NUMBER]" in red, "%s: misread %r not a number in %r" % (where, text[s:e], red)

    # 2. find_spans covers what redact hides, sorted and non-overlapping
    assert all(s < e for s, e, _, _ in spans), ("empty span", where)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), ("overlap", where, spans)
    cov = _covered(spans, len(text))
    short = [k for k in alnum if k not in kept and not cov[k]]
    assert not short, ("find_spans short of redact", where, short, spans)

    # 3. at least what round 5 hid
    old_cov = _covered(frozen.find_spans(text), len(text))
    digits = [k for k in alnum if text[k].isdigit()]
    assert all(cov[k] for k in digits if old_cov[k]), ("find_spans hides less than round 5", where)
    old_kept = _frozen_redact_kept(text)
    assert all(k in old_kept for k in digits if k in kept), ("redact hides less than round 5", where, red)

    # 5. the counts agree: find_spans counts what redact counts, kind by kind, as the scan tests check case by case
    got = detect.counts(spans)
    differ = {k for k in set(got) | set(counted) if got.get(k, 0) != counted.get(k, 0)}
    assert not differ, ("counts differ", where, got, counted)

    # 6. a control run (Luhn-failing, card-grouped in odd gaps) gets nothing the round-5 detector didn't hide
    for s, e, kind in plants:
        if kind == "control":
            extra = [k for k in range(s, e) if text[k].isdigit() and cov[k] and not old_cov[k] and k in old_kept]
            assert not extra, ("control run hidden beyond round 5", where, text[s:e], red)

    # 4. quick
    assert elapsed < SLOW, ("slow: %.2fs" % elapsed, where)


def test_fuzz_detectors():
    kinds = set()
    for index in range(CASES):
        text, plants = _case(index)
        try:
            _check(index, text, plants)
        except AssertionError:
            raise
        except Exception as exc:  # 4. nothing raises: name the case
            raise AssertionError("case %d (seed %d) raised %r: %r" % (index, SEED, exc, text)) from exc
        kinds.update(k for _, _, k in plants)
    # the generator does reach every kind, so the loop isn't vacuous
    assert kinds >= {"ssn", "itin", "card", "card-code", "routing", "email", "phone", "iban"} or CASES < 50, kinds


def test_cases_plant_what_they_say():
    # each recorded plant is the value it names, in the text at its offsets
    for index in range(min(CASES, 300)):
        text, plants = _case(index)
        for s, e, kind in plants:
            v = text[s:e]
            if kind in ("control", "long-number"):
                d = re.sub(r"\D", "", v)
                assert re.search(r"\d{4}\D", v) and not detect.is_card(d), (index, v)
                assert detect.card_prefix_ok(d) == (kind == "long-number"), (index, v)
            elif kind in ("ssn", "itin"):
                assert re.fullmatch(r"\d{3}(-| - |[ ./])\d{2}\1\d{4}", v), (index, v)
                assert detect.ssn_kind(*re.findall(r"\d+", v)) == kind, (index, v)
            elif kind == "card":
                assert detect.is_card(re.sub(r"\D", "", v)), (index, v)
            elif kind == "card-code":
                assert re.fullmatch(r"\d{3,4}", v), (index, v)
            elif kind == "routing":
                assert detect.aba_ok(v), (index, v)
            elif kind == "email":
                assert "@" in v, (index, v)
            elif kind == "iban":
                assert detect.iban_ok(re.sub(r"[\s./-]", "", v)), (index, v)
            else:
                assert len(re.sub(r"\D", "", v)) >= 10, (index, v)


def test_fuzz_case_is_reproducible():
    assert _case(7) == _case(7)
    assert _case(7) != _case(8)
