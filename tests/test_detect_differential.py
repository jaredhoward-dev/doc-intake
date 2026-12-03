"""The detector hides at least what the round-5 detector (tests/_detect_r5.py, frozen at 0ffa68e) hid.

Over a seeded corpus of fake texts (cards, SSNs and ITINs labelled, glued or fused into digit runs, long numbers,
dates, account, license and SSN labels, every joiner), every digit the frozen copy hid, through find_spans alone or
through redact's re-scans, is hidden by doc_intake.detect too, and no last-four tag shows a digit of a valid SSN
shape. All values are fake: test card numbers, and SSN shapes built at run time.
"""
import hashlib
import pathlib
import random
import re

import _detect_r5 as frozen
from doc_intake import detect


def _ssn(area, group, serial):
    return area + "-" + group + "-" + serial


SSNS = [_ssn("273", "81", "6495"), _ssn("518", "34", "2967"), _ssn("123", "45", "6789")]
ITIN = _ssn("912", "70", "1234")
PIECES = SSNS + [ITIN, _ssn("666", "45", "6789"), "4111-1111-1111-1111", "4111111111111111", "5555 5555 5555 4444",
                 "4111-1111-1111-1112", "4111 1111 1111 1111 912", "12345678901", "9999999999", "1234567890",
                 "123456789", "12345", "12345678", "30722", "2030", "12/29", "01/02/1990", "12.50", "3.00", "912",
                 "12-3456789", "212-555-0142", "111111118", "someone@example.com", "@example.com", "1234 5678 9012",
          "1M8GDM9AXKP042788", "X1234567", "hunter22", "abcdEFGH12345678", "12 Elm Street\nSpringfield, IL 62704",
          # published example IBANs, not real accounts: compact, grouped, and wrapped across a line
          "GB82WEST12345698765432", "DE89 3704 0044 0532 0130 00", "FR14-2004-1010-0505-0001-3M02-606",
          "NL91.ABNA.0417.1643.00", "GB82 WEST 1234\n5698 7654 32",
          # no label: mixed separators, column gaps, a compact one broken once, one broken mid-group
          "GB82 WEST-1234 5698.7654 32", "DE89  3704  0044  0532  0130  00", "GB82WEST1234\n5698765432",
          "GB82 WEST 12\n34 5698 7654 32",
          # an amount after a mixed-gap IBAN
          "GB82 WEST-1234 5698.7654 32 250.00", "DE89 3704-0044 0532.0130 00 1234",
          # dotted short runs and card codes split any way, also under a label's value
          "4111.1111.1111.12", "No.4111.1111.1111.1", "3600.000000.0001",
          "CVV: 123 4", "CVV 12 3", "CVV1 2 3", "CVV: 1-2-3", "Card CID 12 34", "CVV: 123"]
LABELS = ["IBAN: ", "Account: ", "Acct # ", "SSN: ", "SSN ", "TIN: ", "Social Security Number: ", "Driver license ",
          "DL ",
          "DOB: ", "EIN ", "Phone ", "Card ", "Ref ", "Member ID ", "someone", "Password: ", "Client secret: ",
          "Passport ", "VIN ", "Address: ", ""]
JOINS = ["-", "-", ".", " ", "/", "--", "- ", "", "\n"]


def _corpus(n, seed=20301121):
    rng = random.Random(seed)
    for _ in range(n):
        parts = []
        for _ in range(rng.randint(1, 5)):
            if rng.random() < 0.35:
                parts.append(rng.choice(LABELS))
            r = rng.random()
            if r < 0.3:  # a run with an SSN glued into it (by a dash, or fused with no separator), beside a card or a
                # long number, with or without a tail
                ssn = rng.choice(SSNS + [ITIN])
                run = rng.choice(["4111-1111-1111-1111", "4111 1111 1111 1111", "12345678901", "9999999999",
                                  "4111-1111-1111-1112", "5555-5555-5555-4444", "1234567890", "4111111111111111",
                                  "1234.5678.90", "11 1111 1111"])
                glue = rng.choice(["-", "-", ""])
                tail = rng.choice(["", "-12", "-30722", "--12", " -12", "-4111-1111", "/1234", "-12.50", "-01/02/1990"])
                side = rng.random()
                if side < 0.5:
                    body = run + glue + ssn
                elif side < 0.85:
                    body = ssn + glue + run
                else:  # glued or fused on both sides
                    body = run + glue + ssn + glue + rng.choice(["1111111111", "11 1111 1111", "1234.5678.90"])
                parts.append(body + tail)
            elif r < 0.85:
                parts.append(rng.choice(PIECES))
            else:
                parts.append("".join(rng.choice("0123456789") for _ in range(rng.randint(1, 11))))
            parts.append(rng.choice(JOINS))
        yield "".join(parts) + "end"


def _covered(spans, n):
    c = [False] * n
    for s, e, _, _ in spans:
        for k in range(s, e):
            c[k] = True
    return c


def _frozen_redact_kept(text):
    """Positions in text whose characters the frozen redact left as they were (its passes, tracked)."""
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


def _ssn_shapes(text):
    """Positions of the digits of every valid ddd-dd-dddd shape in text."""
    out = set()
    for m in re.finditer(r"(?<!\d)(\d{3})-(\d{2})-(\d{4})(?!\d)", text):
        if detect.ssn_kind(*m.groups()):
            out.update(range(m.start(), m.end()))
    return out


def _tag_free_digits(red):
    return re.sub(r"\D", "", re.sub(r"\[[A-Z0-9-]+(?:-last4:\d{4})?\]", "", red))


def _is_subsequence(small, big):
    it = iter(big)
    return all(ch in it for ch in small)


def test_hides_at_least_what_round_five_hid():
    s1, s2 = _ssn("531", "72", "4086"), _ssn("273", "81", "6495")
    # seeds: an SSN cut out of an account span, out of a license span beside a glued one, and under an e-mail span
    texts = ["Acct 12345" + s1, "DL 12345" + s1 + "12345" + s2, s1 + "-12345678901-4000someone@example.com"]
    # seeds: a shape after a run the first scan cut short (only redact's re-scans reach it): by a dash, a space or
    # nothing, an ITIN, a chain of three, and under other labels
    s3 = _ssn("219", "09", "9999")
    texts += ["DL 12345" + s2 + j + s1 for j in ("-", " ", "")]
    texts += ["DL 12345" + s2 + "-" + ITIN, "DL 12345" + s2 + "-" + s1 + "-" + s3, "DL " + s2 + "-" + s1 + "-" + s3,
              "DL 12345678901-" + s2 + "-" + s1, "Driver license 12345" + s2 + "-" + s1 + " end"]
    # seeds: IDs with letters a re-scan hides (the letters must be covered too), and a chain past the 3-pass cap
    texts += ["Passport " + s2 + " D1234567-D1234567", "DL " + s2 + " D1234567 AB123456 ",
              "Driver license 12345 D1234567 D1234567 ", "DL 12345" + s2 + "-" + s1 + "-" + s3 + "-" + ITIN]
    # seeds: a chain whose first shape is invalid, after an SSN or tax-ID label and after others (hidden either way)
    bad = _ssn("000", "12", "3456")
    for head in ("SSN: ", "ssn # ", "Social Security No. ", "TIN ", "Tax ID: ", "ITIN ", "Ref ", "Order # ", "Tel "):
        texts += [head + bad + "-" + s2 + "-" + s1, head + bad + "-" + bad + "-" + s2 + " end"]
    # seeds: a column gap after the label (46 spaces and wider), a label before digits fused onto the invalid
    # first shape, words holding TIN, and a newline after the label
    for head in ("SSN:" + " " * 8, "SSN:" + " " * 30, "SSN\t", "SSN" + " " * 46, "SSN" + " " * 47, "SSN 12345",
                 "Ref 12345", "CONTINUED ", "Martin ", "RETINA ", "Tax ID\n", "SSN\n\n"):
        texts += [head + bad + "-" + s2 + "-" + s1, head + bad + "-" + s2 + " end"]
    texts += list(_corpus(3000))
    for text in texts:
        digits = [k for k, ch in enumerate(text) if ch.isdigit()]
        alnum = [k for k, ch in enumerate(text) if ch.isalnum()]
        spans = detect.find_spans(text)
        # sorted and non-overlapping, so a cut span's pieces tile what it covered
        assert all(s < e for s, e, _, _ in spans), ("empty span", text)
        assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), ("overlap", text)
        new_cov = _covered(spans, len(text))
        old_cov = _covered(frozen.find_spans(text), len(text))
        assert all(new_cov[k] for k in digits if old_cov[k]), ("find_spans", text)

        red, _, kept = detect._redact_map(text)
        kept = set(kept)
        # every letter and digit redact hides, find_spans covers too (its re-scans' finds included: _rescanned)
        assert all(new_cov[k] for k in alnum if k not in kept), ("find_spans short of redact", text)
        old_kept = _frozen_redact_kept(text)
        assert all(k in old_kept for k in digits if k in kept), ("redact", text)
        # and, without trusting the tracking: the digits left showing are a subsequence of those the frozen copy left
        old_red, _ = frozen.redact(text)
        assert _is_subsequence(_tag_free_digits(red), _tag_free_digits(old_red)), ("redact text", text)

        # no last-four tag in find_spans takes a digit from a valid SSN shape
        shapes = _ssn_shapes(text)
        for s, e, _, tag in spans:
            if "last4:" in tag:
                last4 = [k for k in range(s, e) if text[k].isdigit()][-4:]
                assert not shapes.intersection(last4), ("tag", text, tag)
        # nor in redact: a serial that appears in the text only inside SSN shapes never shows in a tag
        for serial in re.findall(r"last4:(\d{4})", red):
            inside = sum(1 for m in re.finditer(r"(?<!\d)\d{3}-\d{2}-(\d{4})(?!\d)", text)
                         if m.group(1) == serial and detect.ssn_kind(*m.group(0).split("-")))
            if inside and text.count(serial) == inside:
                raise AssertionError(("redact tag", text, red))


def test_corpus_reaches_the_shapes():
    # the corpus does hold glued SSNs, labelled SSNs, cards and long numbers, so the test above isn't vacuous
    texts = list(_corpus(3000))
    assert sum(any(s in t for s in SSNS) for t in texts) > 500
    assert sum(bool(detect._context(t)[1]) for t in texts) > 1000
    assert sum("4111" in t for t in texts) > 500


def _s():
    return _ssn("273", "81", "6495")


REPORTED = [  # shapes a review found showing digits round 5 hid
    lambda: "SSN: " + _s() + "-" + _s() + "/1234",
    lambda: "SSN: 307224111-1111-1111-1112-0001/" + _s(),
    lambda: "TIN: 273816495-" + ITIN + "/1234-5678",
    lambda: "Social Security Number: " + ITIN + "-" + _s() + "/12345678901",
    lambda: "Driver license 12345678901-" + _s() + "--12",
    lambda: "Driver license 12345678901-" + _s() + " -12",
    lambda: "DL " + _s() + "-4111-1111-1111-1112-0001--99 12345",
    lambda: "SSN: " + _s() + "-12.50/3.00",
    lambda: "Driver license " + _s() + "-4111-1111 4111111111111111",
    lambda: "Driver license 9999999999." + _s() + "-1234 5678 9012",
    lambda: "Account: 12345678901-" + _s() + " 4111111111111111",
    lambda: "Acct # 12345-" + _s() + " 4111111111111111",
]


def test_reported_shapes_hide_at_least_what_round_five_hid():
    for make in REPORTED:
        text = make()
        digits = [k for k, ch in enumerate(text) if ch.isdigit()]
        new_cov = _covered(detect.find_spans(text), len(text))
        old_cov = _covered(frozen.find_spans(text), len(text))
        assert all(new_cov[k] for k in digits if old_cov[k]), text
        kept, old_kept = set(detect._redact_map(text)[2]), _frozen_redact_kept(text)
        assert all(k in old_kept for k in digits if k in kept), text
    # a decimal after the SSN is left whole, not cut into a hidden number and a visible .50
    red, _ = detect.redact("SSN: " + _s() + "-12.50/3.00")
    assert red == "SSN: [SSN]-12.50/3.00", red


FUSED_RUNS = ["4111-1111-1111-1111", "4111 1111 1111 1111", "4111111111111111", "5555-5555-5555-4444", "1234567890",
              "12345678901", "3782-822463-10005", "1234.5678.90", "11 1111 1111", "1234567890123456789012345"]


def test_fused_ssns_leave_no_digit_and_no_tag_digit():
    # an SSN fused with no separator onto a card or a long number (plain, dashed, dotted, spaced, longer than a card),
    # before it, after it or between two, labelled or not, with a tail: no digit of the SSN shows after redact, none
    # sits in a last-four tag, and find_spans covers every one of them
    rng = random.Random(27381)
    cases = 0
    for ssn in SSNS + [ITIN]:
        for run in FUSED_RUNS:
            for side in ("after", "before", "between"):
                for label in ("", "Acct ", "Card ", "Ref ", "SSN: ", "Member ID "):
                    tail = rng.choice(["", "-end", " end", "-12", "/1234", "-4111-1111"])
                    other = rng.choice(["1111111111", "11 1111 1111", "1234.5678.90"])
                    body = {"after": run + ssn, "before": ssn + run, "between": run + ssn + other}[side]
                    text = label + body + tail
                    at = text.index(ssn)
                    pos = set(range(at, at + len(ssn))) - {at + 3, at + 6}
                    red, _, kept = detect._redact_map(text)
                    assert not pos.intersection(kept), ("redact", text, red)
                    spans = detect.find_spans(text)
                    covered = _covered(spans, len(text))
                    assert all(covered[k] for k in pos), ("find_spans", text)
                    for s, e, _, tag in spans:  # no last-four tag takes a digit of the SSN
                        if "last4:" in tag:
                            last4 = [k for k in range(s, e) if text[k].isdigit()][-4:]
                            assert not pos.intersection(last4), (text, tag)
                    for t in re.findall(r"last4:(\d{4})", red):  # in redact, only the run's own last four could show
                        assert t in (re.sub(r"\D", "", run)[-4:], re.sub(r"\D", "", other)[-4:]), (text, red)
                    cases += 1
    assert cases == 4 * len(FUSED_RUNS) * 3 * 6


def test_tag_free_digits_strips_last_four_tags():
    assert _tag_free_digits("x [CARD-last4:1111] [ACCOUNT-last4:6789] [SSN] 7") == "7"


# sha256 of tests/_detect_r5.py below its two header lines, which equals `git show 0ffa68e:doc_intake/detect.py`.
FROZEN_SHA256 = "23da32b79fdb42bba07c00f79bb7878424534869a849d07131703df3b5f4aad8"


def test_frozen_copy_is_still_round_five():
    """The baseline can't be weakened quietly: the frozen copy must stay byte-for-byte the round-5 detector."""
    lines = (pathlib.Path(__file__).parent / "_detect_r5.py").read_text(encoding="utf-8").splitlines(keepends=True)
    assert hashlib.sha256("".join(lines[2:]).encode()).hexdigest() == FROZEN_SHA256


def test_glued_ssns_are_counted_once():
    # every glued or fused SSN or ITIN is counted, whether its digits showed, a span of its kind took it, or another
    # kind's span (an account or license value, an e-mail) hid it whole; and none twice: redact and find_spans count
    # at least what the frozen copy counted and the glued ones, at most both added up
    kinds = ("ssn", "itin")
    for text in _corpus(3000):
        glued = [g for g in detect._context(text)[1] if g[2] in kinds]
        # each valid shape of a chain, and each lone shape, is counted once too (_shape_links): at most those
        links = sum(1 for s, e, k in detect._shape_links(text) if k in kinds)
        new = sum(detect.redact(text)[1].get(k, 0) for k in kinds)
        old = sum(frozen.redact(text)[1].get(k, 0) for k in kinds)
        assert max(old, len(glued)) <= new <= old + len(glued) + links, ("redact", text)
        red_new = new
        new = sum(detect.counts(detect.find_spans(text)).get(k, 0) for k in kinds)
        old = sum(detect.counts(frozen.find_spans(text)).get(k, 0) for k in kinds)
        # find_spans also counts what redact's re-scans found (_rescanned), so its ceiling is redact's
        assert max(old, len(glued)) <= new <= max(old + len(glued) + links, red_new), ("find_spans", text)


def test_cutting_an_ssn_out_changes_no_other_count(monkeypatch):
    # every kind: cutting a hidden SSN out of the span that hid it (_split_absorbed) adds the SSN and changes no other
    # kind's count in find_spans. The re-scan spans (_rescanned) only add, and with them find_spans counts exactly
    # what redact counts, of every kind: redact counts a re-scan's span only where it hides what the first pass left
    # showing, so the value round 5's redact counted twice (DL 123-45-67894111-1111-1111-1111: the label reaching the
    # value's tail again under the first tag) counts once in both
    kinds = ("ssn", "itin")
    texts = list(_corpus(3000))
    full = [detect.counts(detect.find_spans(t)) for t in texts]
    monkeypatch.setattr(detect, "_rescanned", lambda text, spans, later: spans)
    split = [detect.counts(detect.find_spans(t)) for t in texts]
    monkeypatch.setattr(detect, "_split_absorbed", lambda spans, glued: spans)
    whole = [detect.counts(detect.find_spans(t)) for t in texts]
    monkeypatch.undo()
    for text, f, c, w in zip(texts, full, split, whole):
        assert {k: n for k, n in c.items() if k not in kinds} == {k: n for k, n in w.items() if k not in kinds}, text
        for k in set(f) | set(c):
            assert c.get(k, 0) <= f.get(k, 0), (k, text)  # the re-scan spans only add
        assert f == detect.redact(text)[1], text


def test_split_span_counts_match_redact():
    s1, s2 = _ssn("531", "72", "4086"), _ssn("273", "81", "6495")
    for text in ("Acct 12345" + s1, "Acct 12345" + s1 + s2 + "12345", "Account: " + s2 + "-12345678901 end",
                 "Acct 12345" + ITIN + " end"):
        assert detect.counts(detect.find_spans(text)) == detect.redact(text)[1], text
    # redact re-scans its output and finds a second license inside one already hidden; both count a re-scan's span
    # only where it hides digits the first pass left showing (_rescanned), so both count one license, where round 5's
    # redact counted two
    text = "DL 12345" + s1 + "12345" + s2
    assert detect.redact(text)[1] == {"drivers-license": 1, "long-number": 1, "ssn": 2}
    assert detect.counts(detect.find_spans(text)) == {"drivers-license": 1, "long-number": 1, "ssn": 2}
    assert frozen.redact(text)[1]["drivers-license"] == 2
    assert frozen.counts(frozen.find_spans(text))["drivers-license"] == 1


_HEADS = ["DL 12345", "SSN: ", "Acct # 98765", "Acct 12345678", "Tel ", "EIN ", "Card 4111 1111 1111 1111 ",
          "Card 4111111111111111", "Driver license 12345", "Ref ", "", "Tax ID: ", "ITIN "]
_SEPS = ["-", "-", "-", " ", "--", "-\n", "/"]


def _chain_corpus(n, seed=20301202):
    """Seeded fake texts: a head, then valid and invalid ddd-dd-dddd shapes joined by assorted separators."""
    rng = random.Random(seed)
    pool = SSNS + [ITIN, _ssn("000", "12", "3456"), _ssn("666", "01", "2345"), _ssn("219", "00", "9999")]
    for _ in range(n):
        shapes = [rng.choice(pool) for _ in range(rng.randint(1, 7))]
        body = shapes[0] + "".join(rng.choice(_SEPS) + sh for sh in shapes[1:])
        yield rng.choice(_HEADS) + body + rng.choice(["", " end", " Total $1.00", "-12"])


def test_chains_count_each_shape_at_most_once():
    # ssn + itin never exceeds the valid ddd-dd-dddd shapes in the text (overlapping ones included), in redact and
    # find_spans alike, and find_spans counts as redact does
    kinds = ("ssn", "itin")
    for text in _chain_corpus(2000):
        shapes = sum(1 for m in re.finditer(r"(?=(\d{3})-(\d{2})-(\d{4}))", text) if detect.ssn_kind(*m.groups()))
        rc = detect.redact(text)[1]
        fc = detect.counts(detect.find_spans(text))
        assert sum(rc.get(k, 0) for k in kinds) <= shapes, ("redact", text, rc)
        assert {k: fc.get(k, 0) for k in kinds} == {k: rc.get(k, 0) for k in kinds}, ("find_spans", text, fc, rc)


def _receipt_lines(n, seed=20301203):
    """Seeded ordinary receipt and invoice lines: prices, dates, ISO dates and times, phones, ZIP+4, quantities, and
    order, SKU, PO, policy, claim and tracking numbers in common layouts. Some of those layouts (a 4-2-4 policy or
    claim number, a 5-2-4 or 8-2-4 SKU, ORD-123-45-67890, a dashed tracking number) hold a ddd-dd-dddd shape."""
    rng = random.Random(seed)

    def d(k):
        return "".join(rng.choice("0123456789") for _ in range(k))

    pieces = [
        lambda: f"Total ${rng.randint(1, 9999)}.{d(2)}", lambda: f"Price {rng.randint(1, 99)}.{d(2)}",
        lambda: f"Qty {rng.randint(1, 20)} @ {rng.randint(1, 99)}.{d(2)}", lambda: f"Tax {rng.randint(0, 99)}.{d(2)}",
        lambda: f"on {rng.randint(1, 12):02d}/{rng.randint(1, 28):02d}/20{d(2)}",
        lambda: f"Date 20{d(2)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
        lambda: f"at 20{d(2)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:{d(2)}:{d(2)}",
        lambda: f"{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}-20{d(2)}",
        lambda: f"Call {rng.randint(2, 9)}{d(2)}-{rng.randint(2, 9)}{d(2)}-{d(4)}",
        lambda: f"Tel ({rng.randint(2, 9)}{d(2)}) {rng.randint(2, 9)}{d(2)}-{d(4)}", lambda: f"1-800-{d(3)}-{d(4)}",
        lambda: f"ZIP {d(5)}-{d(4)}", lambda: f"SKU {d(5)}-{d(2)}", lambda: f"Part {d(4)}-{d(2)}",
        lambda: f"Item {d(rng.randint(1, 5))}", lambda: f"SKU {d(3)}-{d(3)}-{d(3)}", lambda: f"Ref {d(2)}-{d(4)}",
        lambda: f"Invoice INV-20{d(2)}-{d(4)}", lambda: f"Order #{d(6)}", lambda: f"Time {rng.randint(0, 23)}:{d(2)}",
        lambda: f"Store {d(4)} Reg {d(2)} Trans {d(4)}", lambda: f"Lot {d(4)}-{d(3)}-{d(2)}",
        lambda: f"{rng.randint(1, 999)}.{d(2)}", lambda: f"Subtotal {rng.randint(1, 9)},{d(3)}.{d(2)}",
        lambda: f"Order {d(3)}-{d(7)}-{d(7)}", lambda: f"PO {d(4)}-{d(4)}", lambda: f"SKU ABC-{d(4)}-{d(2)}",
        lambda: f"Policy {rng.choice('ABCHP')}{d(9)}", lambda: f"Claim {d(2)}-{d(7)}",
        lambda: f"Claim CLM-{d(4)}-{d(6)}",
        lambda: f"ISBN 978-{d(1)}-{d(2)}-{d(6)}-{d(1)}", lambda: f"Pages {d(3)}-{d(2)}--{d(2)}",
        # layouts that hold a ddd-dd-dddd shape: hidden when it is a valid one, the accepted cost (docs/engine.md)
        lambda: f"Policy {d(4)}-{d(2)}-{d(4)}", lambda: f"Claim {d(4)}-{d(2)}-{d(4)}",
        lambda: f"SKU {d(5)}-{d(2)}-{d(4)}", lambda: f"SKU {d(8)}-{d(2)}-{d(4)}",
        lambda: f"ORD-{d(3)}-{d(2)}-{d(5)}", lambda: f"Tracking {d(10)}-{d(2)}-{d(4)}",
    ]
    return [" ".join(rng.choice(pieces)() for _ in range(rng.randint(2, 6))) for _ in range(n)]


_SHAPE = re.compile(r"(?=(\d{3})-(\d{2})-(\d{4}))")


def test_ordinary_receipt_lines_get_no_ssn():
    # a line with no valid ddd-dd-dddd shape (an invalid one, 000-12-3456, included) reads no SSN: no ssn or itin
    # count, and the output is what round 5 gave (only its own detectors, a phone for instance, hide anything). A line whose order, SKU, policy, claim or tracking
    # number holds a valid shape has it hidden (the accepted cost), and find_spans counts as redact does
    lines = _receipt_lines(400)
    shaped = [ln for ln in lines if any(detect.ssn_kind(*m.groups()) for m in _SHAPE.finditer(ln))]
    clean = [ln for ln in lines if ln not in shaped]
    assert len(clean) >= 200 and len(shaped) >= 150, (len(clean), len(shaped))
    for line in clean:
        red, c = detect.redact(line)
        assert not {"ssn", "itin"} & set(c), (line, red, c)
        assert (red, c) == frozen.redact(line), line
        assert not {"ssn", "itin"} & set(detect.counts(detect.find_spans(line))), line
    page = "\n".join(clean)
    assert detect.redact(page) == frozen.redact(page)
    for line in shaped:
        red, c = detect.redact(line)
        assert {"ssn", "itin"} & set(c), (line, red)
        assert detect.counts(detect.find_spans(line)) == c, line


def _new_shapes(n, seed=20301204):
    """Seeded fake texts of short fused runs and unreached chains: a valid shape fused onto 1 to 5 digits (before,
    after or both), and a dash-joined chain nothing reaches into (valid and invalid links, an end fused or not),
    after an ordinary label or none, with ordinary text around."""
    rng = random.Random(seed)
    pool = SSNS + [ITIN, _ssn("000", "12", "3456"), _ssn("666", "01", "2345")]
    heads = ["", "Ref ", "Item ", "Part no. ", "Order # ", "Tel ", "Note: ", "Qty 3 ", "x"]
    tails = ["", " end", " Price 12.50", " on 2030-01-05", " Total $1.00", ".", " 85701-1234"]
    for _ in range(n):
        if rng.random() < 0.5:
            ssn = rng.choice(SSNS + [ITIN])
            short = lambda: "".join(rng.choice("0123456789") for _ in range(rng.randint(1, 5)))  # noqa: E731
            body = rng.choice([short() + ssn, ssn + short(), short() + ssn + short()])
        else:
            links = [rng.choice(pool) for _ in range(rng.randint(2, 6))]
            if all(detect.ssn_kind(*sh.split("-")) is None for sh in links):
                links[rng.randrange(len(links))] = rng.choice(SSNS)
            body = "-".join(links)
            if rng.random() < 0.3:
                body = rng.choice(["1", "12", "12345"]) + body
            if rng.random() < 0.3:
                body += rng.choice(["1", "12", "1234"])
        yield rng.choice(heads) + body + rng.choice(tails)


def test_new_shapes_find_spans_covers_what_redact_hides():
    # each short fused run and unreached chain: find_spans covers every letter and digit redact hides, the two count
    # alike, no tag shows a digit, and no digit of a valid shape shows
    cases = 0
    for text in _new_shapes(600):
        spans = detect.find_spans(text)
        red, rc, kept = detect._redact_map(text)
        kept = set(kept)
        covered = _covered(spans, len(text))
        assert all(covered[k] for k, ch in enumerate(text) if ch.isalnum() and k not in kept), (text, red, spans)
        assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), spans
        assert not any(ch.isdigit() for _, _, _, tag in spans for ch in tag), spans
        assert detect.counts(spans) == rc, (text, detect.counts(spans), rc)
        for m in re.finditer(r"(?=(\d{3})-(\d{2})-(\d{4}))", text):
            if detect.ssn_kind(*m.groups()):
                assert not any(k in kept for k in range(m.start(), m.start() + 11) if text[k].isdigit()), (text, red)
        assert rc.get("ssn", 0) + rc.get("itin", 0) >= 1, (text, rc)
        cases += 1
    assert cases == 600
