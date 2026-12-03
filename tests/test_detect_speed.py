"""The detectors stay near-linear on huge pages, and the fast paths find exactly what the plain versions found.

The timing bounds are loose on purpose: the old code took well over the bound at these sizes (a regex retrying an
e-mail's local part from every start, and every candidate checked against every span already taken), the new code
a small fraction of it, so a slow CI runner still passes and a quadratic regression still fails.
"""
import random
import re
import time

from doc_intake import detect

BOUND_S = 3.0
# the e-mail pattern detect._email_spans reproduces in linear time, as its reference
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _timed(fn, *args):
    t0 = time.perf_counter()
    out = fn(*args)
    return out, time.perf_counter() - t0


def test_email_on_a_long_run_without_an_at_sign_is_fast():
    # 40k dash-joined digit groups: the old regex made find_spans take about 9 s here (about a minute at 100k)
    page = "Ref " + "-".join("1234" for _ in range(40000)) + " end"
    spans, took = _timed(detect.find_spans, page)
    assert "email" not in detect.counts(spans)
    assert took < BOUND_S, f"find_spans took {took:.1f}s"
    glued = page[:-4] + "@example.com"  # the same run as one huge local part: still one e-mail, found once
    spans, took = _timed(detect._email_spans, glued)
    assert spans == [m.span() for m in EMAIL.finditer(glued)] and len(spans) == 1
    assert took < BOUND_S


def test_many_hits_on_one_page_are_fast():
    # 40k e-mail lines: the old overlap check made find_spans take about 9 s here
    n = 40000
    page = "\n".join(f"user{i}@example.com" for i in range(n))
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == {"email": n}
    assert took < BOUND_S, f"find_spans took {took:.1f}s"
    (red, c), took = _timed(detect.redact, page)
    assert c == {"email": n} and red == "\n".join(["[EMAIL]"] * n)
    assert took < 2 * BOUND_S, f"redact took {took:.1f}s"


def test_many_fused_ssns_under_account_tags_are_fast():
    # 20k lines of an SSN fused onto a short account value (about 1 MB): cutting each SSN out of its account span
    # searched every span per SSN, and find_spans took about 32 s here
    n = 20000
    ssn = "273" + "-81-" + "6495"  # made up, built at run time
    page = "\n".join(f"Acct 12345{ssn} Total $1.00 Invoice INV-{i}" for i in range(n))
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == {"account": n, "ssn": n}
    assert took < BOUND_S, f"find_spans took {took:.1f}s"
    (red, c), took = _timed(detect.redact, page)
    assert c == {"account": n, "ssn": n} and ssn not in red
    assert took < 2 * BOUND_S, f"redact took {took:.1f}s"


def test_a_long_dash_joined_chain_is_fast():
    # 10k SSN shapes joined by dashes after a license value's cut run (about 120 kB, one run): redact's passes reach
    # three links, and the chain rule hides the rest in one sweep; iterating passes to a fixed point would take one
    # pass per link (quadratic). Measured near 1.0 s for each, linear in the links
    n = 10000
    shapes = ["273" + "-81-" + "6495", "531" + "-72-" + "4086", "912" + "-70-" + "1234"]  # made up, built at run time
    page = "DL 12345" + "-".join(shapes[i % 3] for i in range(n)) + " end"
    (red, c), took_r = _timed(detect.redact, page)
    assert not any(ch.isdigit() for ch in red)
    assert c["ssn"] + c["itin"] == n
    assert took_r < BOUND_S, f"redact took {took_r:.1f}s"
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == c
    assert took < BOUND_S, f"find_spans took {took:.1f}s"


def test_a_long_chain_of_valid_and_invalid_shapes_is_fast():
    # 10k links after a license value's cut run, every other one an invalid shape (000-12-3456): the chain goes on
    # past each invalid link, in the same one sweep
    n = 10000
    good, bad = "273" + "-81-" + "6495", "000" + "-12-" + "3456"  # made up, built at run time
    page = "DL 12345" + "-".join(good if i % 2 else bad for i in range(n)) + " end"
    (red, c), took_r = _timed(detect.redact, page)
    assert not any(ch.isdigit() for ch in red)
    assert c["ssn"] == n // 2
    assert took_r < BOUND_S, f"redact took {took_r:.1f}s"
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == c
    assert took < BOUND_S, f"find_spans took {took:.1f}s"


def test_many_short_chains_are_fast():
    # 5k lines of a four-link chain after a license value's cut run (about 360 kB; redact near 1.7 s, linear in the
    # lines): each line's fourth shape is hidden by the chain rule, past redact's three passes
    n = 5000
    a, b, d = "273" + "-81-" + "6495", "531" + "-72-" + "4086", "912" + "-70-" + "1234"  # made up, built at run time
    page = "\n".join(f"DL 12345{a}-{b}-{a}-{d} Total $1.00 Invoice INV-{i}" for i in range(n))
    (red, c), took_r = _timed(detect.redact, page)
    assert c == {"drivers-license": 3 * n, "ssn": 3 * n, "itin": n} and d not in red and "1234 " not in red
    assert took_r < 2 * BOUND_S, f"redact took {took_r:.1f}s"
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == c
    assert took < 1.5 * took_r + 0.5, f"find_spans took {took:.1f}s against redact's {took_r:.1f}s"


def test_email_scan_matches_the_regex():
    texts = ["someone@example.com", "Mail someone@example.com, other.one+tag@mail.example.org.",
             "a.b@c.de.fg", "..x@y.co", "-@a.bc", "_x@y.zz", "é1@x.co", "x@y", "x@@y.co", "x@y.co@z.org",
             "Total $1,234.56 on 2030-01-05", "a@b.com.x@y.org", "a@b.co-c@d.org", "1234-5678@example.com", ""]
    rng = random.Random(20301121)
    alpha = "ab1Z9._%+-@ é\n:x"
    texts += ["".join(rng.choice(alpha) for _ in range(rng.randint(1, 40))) for _ in range(5000)]
    for t in texts:
        assert detect._email_spans(t) == [m.span() for m in EMAIL.finditer(t)], repr(t)


def test_overlap_index_matches_brute_force():
    rng = random.Random(4111)
    for _ in range(300):
        index, held = detect._Disjoint(), []
        for _ in range(rng.randint(0, 40)):
            s = rng.randint(0, 200)
            e = s + rng.choice([0, 1, 2, 5, 9, 20])
            brute = sorted((ts, te) for ts, te in held if s < te and ts < e)
            assert index.overlapping(s, e) == brute, (held, s, e)
            if not brute:
                index.add(s, e)
                held.append((s, e))
            if rng.random() < 0.2:
                index.settle()


def test_ordinary_text_is_unchanged():
    # pinned on the code before the speed-up: the same spans, kinds and tags
    text = ("Card 4111 1111 1111 1111, mail someone@example.com, call 212-555-0142\n"
            "Account 12345678901 routing 111111118 Total $1,234.56 on 2030-01-05")
    assert [(s, e, k, tag) for s, e, k, tag in detect.find_spans(text)] == [
        (5, 24, "card", "[CARD-last4:1111]"), (31, 50, "email", "[EMAIL]"), (57, 69, "phone", "[PHONE]"),
        (78, 89, "account", "[ACCOUNT-last4:8901]"), (98, 107, "routing", "[ROUTING]")]


def test_many_shapes_after_a_cut_run_are_fast():
    # 10k lines of a license value that takes one SSN shape and stops at the dash before a second (about 600 kB): the
    # second only matches in redact's re-scans, and find_spans now covers it from those re-scans. Halved from 20k lines
    # (redact took about 3.2 s there on a CI-class runner, thin against its bound); the bound on find_spans is a ratio,
    # so the page's size is not what it tests
    n = 10000
    a, b = "273" + "-81-" + "6495", "531" + "-72-" + "4086"  # made up, built at run time
    page = "\n".join(f"DL 12345{a}-{b} Total $1.00 Invoice INV-{i}" for i in range(n))
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == {"drivers-license": n, "ssn": 2 * n}
    (red, c), took_r = _timed(detect.redact, page)
    assert c == {"drivers-license": n, "ssn": 2 * n} and b not in red
    assert took_r < 2 * BOUND_S, f"redact took {took_r:.1f}s"
    # find_spans replays redact's passes (_rescans) on top of its own scan, so it costs about what redact costs (both
    # measured near 1.6 s here, ratio about 0.9): bounded by redact's time on the same page, which a slow runner slows
    # alike, with room for noise; a quadratic step in either still fails redact's bound above
    assert took < 1.5 * took_r + 0.5, f"find_spans took {took:.1f}s against redact's {took_r:.1f}s"


def test_many_labelled_invalid_first_chains_are_fast():
    # 5k lines of an SSN label then a chain whose first shape is invalid (000-12-3456): the label reaches each chain,
    # looked for in a bounded window before its start, so the cost stays linear in the lines
    n = 5000
    bad, a, b = "000" + "-12-" + "3456", "273" + "-81-" + "6495", "531" + "-72-" + "4086"  # made up, built at run time
    page = "\n".join(f"SSN: {bad}-{a}-{b} Total $1.00 Invoice INV-{i}" for i in range(n))
    (red, c), took_r = _timed(detect.redact, page)
    assert c == {"ssn": 2 * n} and all(ln.startswith("SSN: [NUMBER]-[SSN]-[SSN] ") for ln in red.split("\n"))
    assert took_r < 2 * BOUND_S, f"redact took {took_r:.1f}s"
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == c
    assert took < 1.5 * took_r + 0.5, f"find_spans took {took:.1f}s against redact's {took_r:.1f}s"


def test_many_unreached_chains_are_fast():
    # 5k lines of a two-link chain nothing reaches into (about 200 kB): each is hidden by the chain rule, in the same
    # one sweep, so the cost stays linear in the lines
    n = 5000
    a, b = "273" + "-81-" + "6495", "531" + "-72-" + "4086"  # made up, built at run time
    page = "\n".join(f"Ref {a}-{b} Total $1.00 Invoice INV-{i}" for i in range(n))
    (red, c), took_r = _timed(detect.redact, page)
    assert c == {"ssn": 2 * n} and a not in red and b not in red
    assert took_r < 2 * BOUND_S, f"redact took {took_r:.1f}s"
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == c
    assert took < 1.5 * took_r + 0.5, f"find_spans took {took:.1f}s against redact's {took_r:.1f}s"


def test_many_short_fused_runs_are_fast():
    # 5k lines of an SSN fused onto a 5-digit item number (about 200 kB): each shape and its run are hidden
    n = 5000
    ssn = "273" + "-81-" + "6495"  # made up, built at run time
    page = "\n".join(f"Item 12345{ssn} Price 12.50 Invoice INV-{i}" for i in range(n))
    (red, c), took_r = _timed(detect.redact, page)
    assert c == {"ssn": n, "long-number": n} and ssn not in red and "12345" not in red
    assert took_r < 2 * BOUND_S, f"redact took {took_r:.1f}s"
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == c
    assert took < 1.5 * took_r + 0.5, f"find_spans took {took:.1f}s against redact's {took_r:.1f}s"


def test_many_lone_dash_touched_shapes_are_fast():
    # 10k lines of a valid shape a dash or word touches (Smith--<ssn>, ORD-<ssn>, <ssn>-): each is hidden on its own,
    # in the same one sweep as the chains
    n = 10000
    ssn, itin = "273" + "-81-" + "6495", "912" + "-70-" + "1234"  # made up, built at run time
    forms = ["Smith--{v} Total $1.00", "ORD-{v} Invoice INV-{i}", "{v}- Qty 3", "12345-{v} on 2030-01-05"]
    page = "\n".join(forms[i % 4].format(v=itin if i % 5 == 0 else ssn, i=i) for i in range(n))
    (red, c), took_r = _timed(detect.redact, page)
    assert c == {"ssn": n - n // 5, "itin": n // 5} and ssn not in red and itin not in red
    assert took_r < 2 * BOUND_S, f"redact took {took_r:.1f}s"
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == c
    assert took < 1.5 * took_r + 0.5, f"find_spans took {took:.1f}s against redact's {took_r:.1f}s"


def test_odd_separator_runs_are_fast():
    # a 200k-group run of slash-joined four-digit groups (no card: every start is cut out of the run) and 20k lines
    # of an odd-separator card: the card scan is linear in both
    page = "Ref " + "/".join("4111" for _ in range(200000)) + " end"
    spans, took = _timed(detect.find_spans, page)
    assert "card" not in detect.counts(spans)
    assert took < BOUND_S, f"find_spans took {took:.1f}s"
    n = 20000
    page = "\n".join(f"Card 4111_1111_1111_1111 Total $1.00 Invoice INV-{i}" for i in range(n))
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == {"card": n}
    assert took < BOUND_S, f"find_spans took {took:.1f}s"
    (red, c), took = _timed(detect.redact, page)
    assert c == {"card": n}
    assert took < 2 * BOUND_S, f"redact took {took:.1f}s"


def test_many_split_ssns_eins_and_dash_touched_routing_numbers_are_fast():
    # 10k lines each holding a split SSN, a labelled EIN split by a space and a routing number a dash touches under an
    # account label (about 700 kB): each account tag checks a small window for them, not the whole page
    n = 10000
    a, g, s = "531", "72", "4086"  # made up, built at run time
    page = "\n".join(f"Ref {a}.{g}.{s} EIN 12 3456789 Acct ABA-111111118 Total $1.00 Invoice INV-{i}" for i in range(n))
    (red, c), took = _timed(detect.redact, page)
    assert c == {"ssn": n, "ein": n, "account": n} and f"{a}.{g}.{s}" not in red and "3456789" not in red
    assert took < 2 * BOUND_S, f"redact took {took:.1f}s"
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == c
    assert took < BOUND_S, f"find_spans took {took:.1f}s"


def test_many_split_ssns_beside_bare_numbers_are_fast():
    # 10k lines of a split SSN beside a bare number (it stays) and beside a license value (it is hidden): whether a
    # neighbour is hidden is read off one scan of the page, not one per shape (measured near 1.8 s for redact and
    # 1.2 s for find_spans; a scan per shape would be quadratic)
    n = 10000
    a, g, s = "531", "72", "4086"  # made up, built at run time
    page = "\n".join(f"Row 12 {a} {g} {s} x DL 1234567 {a}.{g}.{s} end INV-{i}" for i in range(n))
    (red, c), took = _timed(detect.redact, page)
    assert c == {"ssn": n, "drivers-license": n}, c
    assert took < 2 * BOUND_S, f"redact took {took:.1f}s"
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == c
    assert took < BOUND_S, f"find_spans took {took:.1f}s"


def test_many_ibans_and_long_group_runs_are_fast():
    # 20k IBAN lines (a published example, not a real account) and a 40k-group run of IBAN-like 4-character groups:
    # the IBAN pattern's repeats are bounded, so each start is tried over a few dozen characters at most
    n = 20000
    page = "\n".join(f"IBAN GB82 WEST 1234 5698 7654 32 Ref {i}" for i in range(n))
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == {"iban": n}
    assert took < BOUND_S, f"find_spans took {took:.1f}s"
    (red, c), took = _timed(detect.redact, page)
    assert c == {"iban": n} and "WEST" not in red
    assert took < 2 * BOUND_S, f"redact took {took:.1f}s"
    run = "Ref " + " ".join("GB82" for _ in range(40000)) + " end"
    spans, took = _timed(detect._iban_spans, run)
    assert spans == [] and took < BOUND_S
    # every start tries a line break with up to 40 blanks on each side, once: bounded, so still linear
    loose = "\n".join("IBAN DE89 3704  0044\n" + " " * 40 + "0532 0130 0x" for _ in range(20000))
    spans, took = _timed(detect._iban_spans, loose)  # after a label any gaps: still a few dozen characters a start
    assert spans == [] and took < BOUND_S, f"_iban_spans took {took:.1f}s"
    gaps = "".join("GB82 WEST" + " " * 40 + "\n" + " " * 40 for _ in range(20000))
    spans, took = _timed(detect._iban_spans, gaps)
    assert spans == [] and took < BOUND_S, f"_iban_spans took {took:.1f}s"


def test_many_unlabelled_mixed_gap_ibans_are_fast():
    # with no label, mixed separators, column gaps of up to 16 and one line break (a published example, not a real
    # account): each start reads a bounded number of characters, so linear in the page
    n = 20000
    page = "\n".join(f"Pay GB82  WEST-1234 5698.7654\t\t32 Ref x{i}" for i in range(n))
    spans, took = _timed(detect.find_spans, page)
    assert detect.counts(spans) == {"iban": n}
    assert took < BOUND_S, f"find_spans took {took:.1f}s"
    near = "".join("GB82 -./ WEST" + " " * 16 + "\n" + " " * 16 + "12-34 5x " for _ in range(n))
    spans, took = _timed(detect._iban_spans, near)
    assert spans == [] and took < BOUND_S, f"_iban_spans took {took:.1f}s"
