"""The detectors (detect.py), scan and the held folder, duplicates against the records and within a batch, the
records fingerprint cache, file sniffing, a missing tesseract, and a real PDF through pdftotext, all through the
fake host (tests/host.py) against a throwaway records root.

Every value here is fake (see tests/helpers.py).
"""
import bisect
import json
import os
import random
import re
import shutil
from collections import Counter

import pytest

import host
from doc_intake import detect, fields, fingerprints, places, reader, tasks
from doc_intake.config import CFG
from doc_intake.places import DocError
from helpers import ACCOUNT, CARD, CARD_SPACED, EIN, FAKES, IBAN, MBI, ROUTING, SSN, drop, inbox, mode, run

INBOX = host.INBOX
STATE = host.STATE



def test_approve_refuses_without_a_terminal(rec, capsys):
    # the assistant's shell is not a terminal: approve must refuse there, so it can never approve its own reads
    rc = host.main(["approve", "no-such-task"], ask_fn=lambda _p: "")
    assert rc != 0
    assert "user's own terminal" in capsys.readouterr().err


# ---------------------------------------------------------------- detectors
@pytest.mark.parametrize("text,kind", [
    (f"SSN {SSN}", "ssn"),
    (f"social security number {SSN.replace('-', '')}", "ssn"),
    (f"card {CARD}", "card"),
    (f"card {CARD_SPACED}", "card"),
    ("amex 378282246310005", "card"),
    ("card 4111.1111.1111.1111", "card"),
    ("card 5555.5555.5555.4444", "card"),
    ("amex 3782.822463.10005", "card"),
    ("Card No.6011.1111.1111.1117.", "card"),
    (f"routing {ROUTING}", "routing"),
    (f"Account number: {ACCOUNT}", "account"),
    ("Date of birth: 01/02/1980", "dob"),
    ("DOB Jan 2, 1980", "dob"),
    (f"Medicare number {MBI}", "medicare"),
    ("Passport No. C12345678", "passport"),
    ("P<USAEXAMPLE<<SAMPLE<<<<<<<<<<<<<<<<<<<<<<<<", "passport"),
    ("Driver's license A12-34-5678", "drivers-license"),
    ("Member ID: XYZ123456789", "member-id"),
    ("Group number 0012345", "member-id"),
    ("Employee ID 00123456", "employee-id"),
    (f"EIN {EIN}", "ein"),
    ("mail someone@example.com", "email"),
    ("Password: hunter22", "password"),
    ("Your PIN is 4821", "pin"),
    ("api_key = abcdefgh12345678", "secret"),
    ("AKIA" + "ABCDEFGHIJKLMNOP", "api-key"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", "private-key"),
    ("otpauth://totp/Example:me?secret=JBSWY3DPEHPK3PXP", "2fa"),
    ("Save these backup codes", "2fa"),
    (f"IBAN {IBAN}", "iban"),
])
def test_each_detector(text, kind):
    assert kind in detect.counts(detect.find_spans(text))


def test_luhn_rejects_random_digits():
    rng = random.Random(7)
    checked = 0
    for _ in range(500):
        d = "4" + "".join(rng.choice("0123456789") for _ in range(15))
        if detect.luhn_ok(d):
            continue
        checked += 1
        assert "card" not in detect.counts(detect.find_spans(f"card {d}"))
    assert checked > 400
    assert not detect.is_card("4111111111111112")
    assert detect.is_card(CARD)


def test_aba_rejects_random_digits():
    rng = random.Random(11)
    checked = 0
    for _ in range(500):
        d = "".join(rng.choice("0123456789") for _ in range(9))
        if detect.aba_ok(d):
            continue
        checked += 1
        assert "routing" not in detect.counts(detect.find_spans(f"number {d}"))
    assert checked > 400
    assert not detect.aba_ok("123456789") and detect.aba_ok(ROUTING)


def test_dotted_card_needs_luhn_and_card_groups():
    assert detect.counts(detect.find_spans("card 4111.1111.1111.1112")) == {"long-number": 1}  # fails Luhn
    for t in ("1.234.567", "1,234.56", "$4,111.11", "v1.2.3.4", "192.168.1.1", "2030.01.05", "Total 4111.11",
              "4111.1111", "1234.5678.90"):
        assert detect.find_spans(t) == [], t
    assert "card" not in detect.counts(detect.find_spans("pi 3.14159265358979"))
    assert detect.find_spans("build 2024.1234.5678.9") == []  # dotted 13 digits failing Luhn, no issuer prefix


@pytest.mark.parametrize("text", [
    "Ref 4111.1111.1111.2 end",  # 4.4.4.1, a 13-digit Visa prefix
    "card 4111.1111.1111.1",
    "Ref 3600.000000.0001",  # 4.6.4, a 14-digit Diners prefix
    "Ref 3600.0000.0000.01.",  # 4.4.4.2, a sentence's full stop after it
    "(4111.1111.1111.2)",
    # an issuer prefix at another length, as the spaced and dashed forms hide 4111 1111 1111 12
    "4111.1111.1111.12", "5111.1111.1111.1", "3411.1111.1111.12", "Ref 4111.1111.1111.11",
    "No.4111.1111.1111.1", "Ref No.4111.1111.1111.12 x",  # a dot after a word of letters
])
def test_dotted_luhn_failing_13_or_14_digits_with_a_prefix_are_a_number(text):
    red, c = detect.redact(text)
    assert c == {"long-number": 1} and detect.counts(detect.find_spans(text)) == c, (red, c)
    assert not re.search(r"\d", red), red


@pytest.mark.parametrize("text", [
    "4111.1111.1111",  # 12 digits: no card is that short, and spaced 4111 1111 1111 stays too
    "a.b.4111.1111.1111.1", "x1.4111.1111.1111.1", "www.example.4111.1111.1111.1",  # a dotted name before it
    "1.2.3.4",
    "v4111.1111.1111.2", "1.4111.1111.1111.2", "4111.1111.1111.2.5", "4111.1111.1111.2-3",
    "build 2024.1234.5678.9", "192.168.10.200", "12.345.678", "v2.10.3", "1.234.567,89",
    "Ref 4111.1111 1111.2",  # mixed separators
])
def test_dotted_short_runs_that_are_no_misread_card_stay(text):
    assert detect.find_spans(text) == [] and detect.redact(text) == (text, {}), text


def test_dotted_luhn_valid_13_digits_stay_a_card():
    assert detect.counts(detect.find_spans("Visa 4222.2222.2222.2")) == {"card": 1}


def _card_only(text):
    red, c = detect.redact(text)
    return c, re.sub(r"\[CARD-last4:\d{4}\]", "", red)


@pytest.mark.parametrize("text", [
    "Visa,4111.1111.1111.1111,12/30",  # a CSV row with the expiry after it
    "card 4111.1111.1111.1111.12/30",
    "1,4111.1111.1111.1111",
    "4111.1111 1111 1111", "4111-1111.1111-1111", "4111 1111.1111 1111",  # mixed separators
    "card 4111 1111 1111 1111 12/30",
    "4000.0000.0000.0000.006",  # 19-digit Visa
    "Diners 3600.000000.0008",  # 4-6-4
    "4222.2222.2222.2",  # 13-digit Visa, 4-4-4-1
    "1.4111.1111.1111.1111",  # a list number glued on: the card is still cut out
    "4111.1111.1111.1111.5",  # a trailing digit group is cut off the card
])
def test_card_in_a_run_of_groups_is_cut_out_and_redacted(text):
    c, rest = _card_only(text)
    assert c == {"card": 1}, text
    assert not re.search(r"\d{3}", rest), text  # nothing but a stray list or expiry digit or two is left


@pytest.mark.parametrize("text", ["4000.0000.0000.0000.007", "3782.822463.10006", "Order 2030.1111.2222.3333"])
def test_grouped_digits_failing_luhn_are_a_number_not_a_card(text):
    assert detect.counts(detect.find_spans(text)) == {"long-number": 1}


@pytest.mark.parametrize("text", ["4111 1111 1111 1111 5555 5555 5555 4444",
                                  "4111.1111.1111.1111.5555.5555.5555.4444",
                                  "4111-1111-1111-1111,5555-5555-5555-4444"])
def test_two_cards_in_one_run_are_both_found(text):
    assert detect.counts(detect.find_spans(text)) == {"card": 2}  # snapshots black out find_spans once
    red, _ = detect.redact(text)
    assert re.fullmatch(r"\[CARD-last4:1111\][ .,-]\[CARD-last4:4444\]", red), red


@pytest.mark.parametrize("text", ["ID-4111 1111 1111 1111", "Visa-4111 1111 1111 1111", "4111 1111 1111 1111-VISA",
                                  "4111-1111-1111-1111-"])
def test_card_touching_a_hyphen(text):
    c, rest = _card_only(text)
    assert detect.counts(detect.find_spans(text)) == {"card": 1} and c == {"card": 1}, text
    assert not re.search(r"\d{3}", rest), text


@pytest.mark.parametrize("text,want", [("2030-0042-0017-0003-0001", {}), ("Invoice INV-2030-0042", {}),
                                       ("123-45-6789", {"ssn": 1}), ("800-555-0142", {"phone": 1}),
                                       ("2030-01-05", {}), ("1.234.567", {}), ("192.168.1.1", {})])
def test_ordinary_hyphenated_numbers_stay_clean(text, want):
    assert detect.counts(detect.find_spans(text)) == want


@pytest.mark.parametrize("text", ["Visa 4111 1111 1111 1112 12 30", "Exp 12 30 4111 1111 1111 1112",
                                  "12 4111 1111 1111 1112", "1 4111-1111-1111-1112", "4111.1111.1111.1112 123"])
def test_misread_card_beside_other_groups_is_a_number(text):
    assert detect.counts(detect.find_spans(text)) == {"long-number": 1}
    red, _ = detect.redact(text)
    assert not re.search(r"\d{4}", red), text


@pytest.mark.parametrize("text,card,want", [
    ("2315 2594 2487 3782 822463 10005 9835", "3782 822463 10005", "[CARD] 9835"),  # 9835 isn't the card's
    ("2558.4012.8888.8888.1881", "4012.8888.8888.1881", "[CARD]")])
def test_valid_stretch_overlapping_a_card_leaves_nothing(text, card, want):
    # 2315259424873782 and 2558401288888888 pass is_card by chance and overlap the real test card. The merged span's
    # tag shows no digits: which stretch is the card is unknown, so its last four could be a neighbour's.
    s0 = text.index(card)
    spans = detect.find_spans(text)
    assert all(any(s <= k < e for s, e, _, _ in spans) for k in range(s0, s0 + len(card)) if text[k].isdigit())
    red, c = detect.redact(text)
    assert c == {"card": 1} and red == want


PUBLISHED_CARDS = [(CARD, (4, 4, 4, 4)), ("5555555555554444", (4, 4, 4, 4)), ("378282246310005", (4, 6, 5)),
                   ("6011111111111117", (4, 4, 4, 4)), ("4012888888881881", (4, 4, 4, 4))]


def _random_groups(rng, k):
    return ["".join(rng.choice("0123456789") for _ in range(rng.randint(1, 6))) for _ in range(k)]


def _join(rng, parts):
    """parts joined with a separator picked per join from ' .-'; returns (text, [(start, end) of each part])."""
    text, where = "", []
    for i, part in enumerate(parts):
        if i:
            text += rng.choice(" .-")
        where.append((len(text), len(text) + len(part)))
        text += part
    return text, where


def _card_groups(card, shape):
    pos, out = 0, []
    for n in shape:
        out.append(card[pos:pos + n])
        pos += n
    return out


def _covered(spans, offset, where):
    return all(any(s <= offset + k < e for s, e, _, _ in spans) for a, z in where for k in range(a, z))


def test_card_among_random_digit_groups_is_always_covered():
    rng = random.Random(20301105)
    for _ in range(2500):
        groups = _card_groups(*rng.choice(PUBLISHED_CARDS))
        before, after = _random_groups(rng, rng.randint(0, 4)), _random_groups(rng, rng.randint(0, 3))
        if rng.random() < 0.5:
            sep = rng.choice(" .-")  # one separator throughout
            body, where = sep.join(before + groups + after), []
            pos = len(sep.join(before)) + (len(sep) if before else 0)
            for g in groups:
                where.append((pos, pos + len(g)))
                pos += len(g) + 1
        else:  # a separator picked per join
            body, all_where = _join(rng, before + groups + after)
            where = all_where[len(before):len(before) + len(groups)]
        text = "Ref " + body + " end"
        assert _covered(detect.find_spans(text), 4, where), text


def test_two_cards_among_random_digit_groups_are_always_covered():
    rng = random.Random(20301106)
    for _ in range(1500):
        first, second = _card_groups(*rng.choice(PUBLISHED_CARDS)), _card_groups(*rng.choice(PUBLISHED_CARDS))
        between = _random_groups(rng, rng.randint(0, 3))
        body, where = _join(rng, first + between + second)
        where = where[:len(first)] + where[len(first) + len(between):]
        text = "Ref " + body + " end"
        assert _covered(detect.find_spans(text), 4, where), text


def test_twenty_digit_spaced_run_is_pinned():
    # 4000 0000 0000 0000 0006: no 13-19 digit stretch passes Luhn; 4000 0000 0000 0000 is a misread with an issuer
    # prefix, so it is hidden and the extra 0006 group is left.
    red, c = detect.redact("4000 0000 0000 0000 0006")
    assert c == {"long-number": 1} and red == "[NUMBER] 0006"


def test_misread_beside_two_arbitrary_groups():
    text = "Card 4111 1111 1111 1112 1234 5678"
    assert detect.counts(detect.find_spans(text)) == {"long-number": 1}
    red, _ = detect.redact(text)
    assert "4111" not in red and "1112" not in red and red == "Card [NUMBER] 5678"  # 1234 reads as MMYY, hidden too


def test_merged_card_span_tag():
    # 5555555555554444 and 5555555544443972 are both cards and merge; 5555 4444 3972 9815 has a card prefix but fails
    # Luhn, so its part past the card (9815) is hidden as a number. The stretches end at different groups, so the tag
    # shows no digits: 3972, the merged span's last four, is the published card's neighbour, not its own.
    text = "5555-5555-5555-4444-3972-9815"
    c = detect.counts(detect.find_spans(text))
    assert c == {"card": 1, "long-number": 1}
    red, _ = detect.redact(text)
    assert red == "[CARD]-[NUMBER]"
    # stretches that end together keep the last four: they agree on it
    red, c = detect.redact("4111 1111 1111 1111 5555 5555 5555 4444")
    assert c == {"card": 2} and red == "[CARD-last4:1111] [CARD-last4:4444]"


def _ssn_like(area, group, serial):
    return area + "-" + group + "-" + serial  # built at run time, as helpers.SSN is


@pytest.mark.parametrize("text,want_red,want_counts", [
    ("Card 4111-1111-1111-1111-{ssn}", "Card [CARD-last4:1111]-[SSN]", {"card": 1, "ssn": 1}),
    ("Card {ssn}-4111-1111-1111-1111 end", "Card [SSN]-[CARD-last4:1111] end", {"ssn": 1, "card": 1}),
    ("Card 4111 1111 1111 1111-{ssn}", "Card [CARD-last4:1111]-[SSN]", {"card": 1, "ssn": 1}),
    ("Card 5555-5555-5555-4444-{ssn}-12", "Card [CARD-last4:4444]-[SSN]-12", {"card": 1, "ssn": 1}),
    ("Card 4111-1111-1111-1112-{ssn}", "Card [NUMBER]-[SSN]", {"long-number": 1, "ssn": 1}),  # a misread too
    ("Card 4111-1111-1111-1111-{itin}", "Card [CARD-last4:1111]-[ITIN]", {"card": 1, "itin": 1}),
    ("{ssn}-5555 5555 5555 4444", "[SSN]-[CARD-last4:4444]", {"ssn": 1, "card": 1}),
    ("{ssn}-4111-1111-1111-1112", "[SSN]-[NUMBER]", {"ssn": 1, "long-number": 1}),  # at the start of a misread
])
def test_ssn_glued_to_a_card_is_hidden(text, want_red, want_counts):
    # 4111111111111111417 passes is_card by chance, so the card swallowed 417 and its tag showed 1417, while 71-1725
    # stayed in the text; with another SSN the whole group stayed. The SSN-shaped group is now its own span.
    # (That 417 case is pinned in test_ssn_glued_to_a_card_pins_the_tag; here {ssn} is helpers.SSN.)
    text = text.format(ssn=SSN, itin=_ssn_like("912", "70", "1234"))
    red, c = detect.redact(text)
    assert red == want_red and c == want_counts, red
    assert detect.counts(detect.find_spans(text)) == want_counts  # one find_spans pass counts it the same


GLUED_CARDS = ["4111-1111-1111-1111", "5555-5555-5555-4444", "4012-8888-8888-1881", "3782-822463-10005"]


@pytest.mark.parametrize("card", GLUED_CARDS)
@pytest.mark.parametrize("parts", [("417", "71", "1725"), ("123", "45", "6789"), ("578", "92", "3024")])
@pytest.mark.parametrize("before", [False, True])
def test_ssn_glued_to_a_card_pins_the_tag(card, parts, before):
    ssn = _ssn_like(*parts)
    text = "Ref " + (ssn + "-" + card if before else card + "-" + ssn) + " end"
    # the third SSN before 5555-5555-5555-4444: its 3024 with 5555 5555 5555 passes Luhn by chance and overlaps the card, so
    # the run is ambiguous and the tag is bare; every other case shows the card's own last four
    tag = "[CARD]" if (parts[0], card, before) == ("578", GLUED_CARDS[1], True) else f"[CARD-last4:{card[-4:]}]"
    want = "Ref " + ("[SSN]-" + tag if before else tag + "-[SSN]") + " end"
    red, c = detect.redact(text)
    assert red == want and c == {"card": 1, "ssn": 1}, red


def test_ssn_glued_to_a_card_never_leaves_a_digit():
    rng = random.Random(780511)
    for _ in range(400):
        ssn = _ssn_like(f"{rng.randint(1, 665):03d}", f"{rng.randint(1, 99):02d}", f"{rng.randint(1, 9999):04d}")
        if detect.ssn_kind(*ssn.split("-")) is None:
            continue
        card = rng.choice(GLUED_CARDS)
        text = "Ref " + (card + "-" + ssn if rng.random() < 0.5 else ssn + "-" + card) + " end"
        red, c = detect.redact(text)
        assert c == {"card": 1, "ssn": 1}, text
        assert not re.search(r"\d", re.sub(r"\[CARD-last4:\d{4}\]", "", red)), text
        # exactly: a bare tag when an ambiguous (quiet) span covers the card, the card's own last four otherwise (an
        # overlong stretch from the card runs into the SSN, which clips it back to the card)
        quiet = set()
        detect.raw_spans(text, quiet)
        at = text.index(card)
        bare = any(s <= at < e for s, e in quiet)
        assert ("[CARD]" in red) if bare else (f"[CARD-last4:{card[-4:]}]" in red), text


# SSN-shaped groups that ssn_kind rejects (area 000 or 666, a 9xx area outside the ITIN groups, group 00, serial
# 0000) are not SSNs, so nothing new is hidden. Where the card plus the first group happens to pass Luhn as a
# 19-digit card (4111...1111912, 4111...1111417), that card still swallows the group, but its first sixteen are a
# card too, so the last four could be the neighbour's: the tag shows no digits. The rest of the group stays, as for
# any digits beside a card.
@pytest.mark.parametrize("area,group,serial,before,want", [
    ("000", "12", "3456", True, "{bad}-[CARD-last4:1111]"),
    ("000", "12", "3456", False, "[CARD-last4:1111]-{bad}"),
    ("666", "12", "3456", True, "{bad}-[CARD-last4:1111]"),
    ("666", "12", "3456", False, "[CARD-last4:1111]-{bad}"),
    ("912", "10", "1234", True, "{bad}-[CARD-last4:1111]"),
    ("912", "10", "1234", False, "[CARD]-10-1234"),
    ("417", "00", "1725", True, "{bad}-[CARD-last4:1111]"),
    ("417", "71", "0000", False, "[CARD]-71-0000"),
])
def test_invalid_ssn_shapes_beside_a_card_are_pinned(area, group, serial, before, want):
    bad = _ssn_like(area, group, serial)
    assert detect.ssn_kind(area, group, serial) is None
    card = "4111-1111-1111-1111"
    red, c = detect.redact(bad + "-" + card if before else card + "-" + bad)
    assert c == {"card": 1} and red == want.format(bad=bad), red


def test_ambiguous_card_run_tag_shows_no_digits_even_beside_a_glued_ssn():
    # Five groups g0..g4, then a dash and the SSN. g0..g3 and g1..g4 are both 16-digit Visa numbers (different
    # starts, different ends), and g2 g3 g4 plus the SSN's first five digits is a 17-digit UnionPay number, so the
    # merged card span runs into the SSN. The SSN outranks it and clips it to g0..g4: 20 digits, not a card, and the
    # span is ambiguous, so its tag shows no digits.
    def complete(partial):
        return next(partial + d for d in "0123456789" if detect.luhn_ok(partial + d))

    def build(g2):
        g0, g1 = "4000", "4111"
        g3 = complete(g0 + g1 + g2 + "123")[-4:]
        g4 = complete(g1 + g2 + g3 + "456")[-4:]
        return [g0, g1, g2, g3, g4]

    groups = next(g for g in (build(f"62{k:02d}") for k in range(100))
                  if detect.is_card("".join(g[2:]) + SSN.replace("-", "")[:5]))
    assert detect.is_card("".join(groups[:4])) and detect.is_card("".join(groups[1:]))
    text = "-".join(groups) + "-" + SSN
    quiet = set()
    detect.raw_spans(text, quiet)
    assert any(e > text.index(SSN) for _, e in quiet)  # the ambiguous merged span runs into the SSN
    red, c = detect.redact(text)
    assert red == "[CARD]-[SSN]" and c == {"card": 1, "ssn": 1}, red
    assert "last4" not in red

    # Even when the SSN clips the ambiguous span down to a piece that is itself a whole card, the tag stays bare.
    # Here g0..g3 is a Visa and g1 g2 g3 plus the SSN's first five digits a 17-digit Diners number; once the SSN
    # takes those, g0..g3 is the only card left, but which stretch was the card is still a guess, so no digits are
    # shown.
    def build_diners(k):
        g0, g1, g2 = "4000", f"38{k:02d}", "5678"
        return [g0, g1, g2, complete(g0 + g1 + g2 + "123")[-4:]]

    groups = next(g for g in (build_diners(k) for k in range(100))
                  if detect.is_card("".join(g[1:]) + SSN.replace("-", "")[:5]))
    text = "-".join(groups) + "-" + SSN
    quiet = set()
    detect.raw_spans(text, quiet)
    assert any(e > text.index(SSN) for _, e in quiet)  # the ambiguous merged span runs into the SSN
    red, c = detect.redact(text)
    assert red == "[CARD]-[SSN]" and c == {"card": 1, "ssn": 1}, red


@pytest.mark.parametrize("text,want_red,want_counts", [
    # a misread (card prefix, fails Luhn) is a hidden number, so its run gives up the glued SSN
    ("4111.1111.1111.1112-{ssn}", "[NUMBER]-[SSN]", {"long-number": 1, "ssn": 1}),
    # a run holding a plain long number (a group of 10+ digits) gives up its glued SSN too
    ("12345678901-{ssn}", "[NUMBER]-[SSN]", {"long-number": 1, "ssn": 1}),
    ("{ssn}-12345678901", "[SSN]-[NUMBER]", {"ssn": 1, "long-number": 1}),
    ("Ref 12345678901.{ssn}-2030 end", "Ref [NUMBER].[SSN]-2030 end", {"long-number": 1, "ssn": 1}),
    # a valid shape a dash touches, with no digit directly before or after it, is hidden on its own whatever the run
    # holds: card-grouped digits without an issuer prefix, an expiry, a double dash, bare 4-digit groups stay
    ("Order 2030.1111.2222.3333-{ssn}", "Order 2030.1111.2222.3333-[SSN]", {"ssn": 1}),
    ("Exp 12/29-{ssn}", "Exp 12/29-[SSN]", {"ssn": 1}),
    ("{ssn}-5555", "[SSN]-5555", {"ssn": 1}),
    ("Ref 2030--{ssn} end", "Ref 2030--[SSN] end", {"ssn": 1}),
])
def test_ssn_shaped_group_beside_a_number_without_a_card(text, want_red, want_counts):
    text = text.format(ssn=SSN)
    red, c = detect.redact(text)
    assert red == want_red.format(ssn=SSN) and c == want_counts, red


@pytest.mark.parametrize("text,want_red,want_counts", [
    # an SSN fused with no separator onto a card or a long number: the round-5 spans cut through it (a long number or
    # an account ran on into the area, the group and serial stayed, or the account tag showed SSN digits). Now the
    # shape is hidden as the SSN and the run it is fused onto as a number, and a tag that reaches into it shows no
    # digits.
    ("4111-1111-1111-1111{ssn}-end", "[NUMBER]-[SSN]-end", {"long-number": 1, "ssn": 1}),
    ("Card 4111 1111 1111 1111{ssn} end", "Card [NUMBER]-[SSN] end", {"long-number": 1, "ssn": 1}),
    ("Acct 1234567890{ssn}", "Acct [ACCOUNT]-[SSN]", {"account": 1, "ssn": 1}),
    ("{ssn}1111111111", "[SSN]-[NUMBER]", {"ssn": 1, "long-number": 1}),
    ("{ssn}4111-1111-1111-1111 end", "[SSN][NUMBER] end", {"ssn": 1, "long-number": 1}),
    # a short run, but an account span already reaches into the SSN: all of it goes, under a digitless tag
    ("Acct 12345{ssn}", "Acct [ACCOUNT]", {"account": 1, "ssn": 1}),
    # fused on both sides, onto dotted or spaced groups, onto a run longer than any card, an ITIN, after a date
    ("1234567890{ssn}1111111111", "[NUMBER]-[SSN]-[NUMBER]", {"long-number": 2, "ssn": 1}),
    ("1234.5678.90{ssn}", "[NUMBER][SSN]", {"long-number": 1, "ssn": 1}),
    ("{ssn}11 1111 1111", "[SSN][NUMBER]", {"ssn": 1, "long-number": 1}),
    ("1234567890123456789012345{ssn}", "[NUMBER]-[SSN]", {"long-number": 1, "ssn": 1}),
    ("{itin}1111111111", "[ITIN]-[NUMBER]", {"itin": 1, "long-number": 1}),
    ("Date 2030-01-05{ssn}", "Date [NUMBER][SSN]", {"long-number": 1, "ssn": 1}),
    # an SSN or taxpayer-ID label just before: hidden whatever the run's length
    ("SSN: 12345{ssn}", "SSN: [NUMBER][SSN]", {"long-number": 1, "ssn": 1}),
    ("SSN {ssn}12345", "SSN [SSN][NUMBER]", {"ssn": 1, "long-number": 1}),
    ("SSN 1{ssn}", "SSN [NUMBER][SSN]", {"long-number": 1, "ssn": 1}),
    ("Tax ID: 12{ssn}", "Tax ID: [NUMBER][SSN]", {"long-number": 1, "ssn": 1}),
    # without a label, a short run with nothing reaching in (a stray digit, a short part number) is hidden too: the
    # shape as the SSN and the run as a number (docs/engine.md, Limits)
    ("Item 12345{ssn} Price 12.50", "Item [NUMBER][SSN] Price 12.50", {"long-number": 1, "ssn": 1}),
    ("Ref 12{ssn} x", "Ref [NUMBER][SSN] x", {"long-number": 1, "ssn": 1}),
    ("1{ssn}", "[NUMBER][SSN]", {"long-number": 1, "ssn": 1}),
    ("{ssn}12", "[SSN][NUMBER]", {"ssn": 1, "long-number": 1}),
    ("Note {itin}3 x", "Note [ITIN][NUMBER] x", {"itin": 1, "long-number": 1}),
])
def test_ssn_fused_onto_a_number(text, want_red, want_counts):
    itin = _ssn_like("9" + "12", "78", "1234")  # a made-up ITIN: 9xx area, group in 70-88
    text, value = text.format(ssn=SSN, itin=itin), (itin if "{itin}" in text else SSN)
    red, c = detect.redact(text)
    assert red == want_red.format(ssn=SSN) and c == want_counts, red
    if want_counts:  # no digit of the SSN shows, and find_spans covers every one in a single pass
        assert not any(p in red for p in value.split("-")), red
        at = text.index(value)
        spans = detect.find_spans(text)
        assert all(any(s <= k < e for s, e, _, _ in spans) for k in range(at, at + len(value)) if text[k].isdigit())
        assert not any("last4" in tag for _, _, _, tag in spans)


@pytest.mark.parametrize("line", [
    "Total $12.50 Qty 3 Part 4521-88 Exp 12/29 on 2030-01-05",
    "Order 2030-0042-0017 Total 1,234.56 SKU 12345-67 Tax 3.00",
])
def test_fused_ssn_check_leaves_receipt_lines_clean(line):
    assert detect.redact(line) == (line, {}) and detect.find_spans(line) == []


@pytest.mark.parametrize("line,want", [
    # a year-month stub then a long number is a dated reference: the long number is hidden as before, and no SSN is
    # read out of 030-01-1234
    ("INV-2030-01-1234567890", "INV-2030-01-[NUMBER]"),
    ("Order 2030-01-1234567890 Total $5.00", "Order 2030-01-[NUMBER] Total $5.00"),
])
def test_fused_ssn_check_skips_a_year_month_stub(line, want):
    assert detect.redact(line) == (want, {"long-number": 1})
    assert detect.counts(detect.find_spans(line)) == {"long-number": 1}


def test_fused_ssn_without_a_year_stays_hidden():
    # 20301 is no year, so 20301-01-2345678901 reads as well as 20, a valid 301-01-2345 and 678901 as it does as a
    # reference: ambiguous, so it is hidden
    red, c = detect.redact("Ref 20301-01-2345678901 Total $5.00")
    assert red == "Ref [NUMBER][SSN]-[NUMBER] Total $5.00" and c == {"long-number": 2, "ssn": 1}


def test_valid_shape_overlapping_a_fused_one_is_hidden_with_it():
    # 123-45-6789-01-2345 holds 123-45-6789 and, overlapping it, 789-01-2345 fused onto the 6 before it: one span
    assert detect.redact("Ref 123-45-6789-01-2345 end") == ("Ref [SSN] end", {"ssn": 1})
    assert detect.redact("Date 2030-01-05" + SSN) == ("Date [NUMBER][SSN]", {"long-number": 1, "ssn": 1})


@pytest.mark.parametrize("text,want_red,want_counts", [
    # the license value (16 characters at most) runs into the SSN; redact re-scans and the label finds the rest, as
    # it did in round 5, which find_spans and redact now keep whole
    ("Driver license {ssn}-4111-1111 4111111111111111", "Driver license [SSN]-[DRIVERS-LICENSE] [CARD-last4:1111]",
     {"ssn": 1, "drivers-license": 1, "card": 1}),
    ("Driver license 9999999999.{ssn}-1234 5678 9012", "Driver license [DRIVERS-LICENSE].[DRIVERS-LICENSE] 5678 9012",
     {"drivers-license": 2, "ssn": 1}),
    ("Driver license 12345678901-{ssn}-12345678", "Driver license [DRIVERS-LICENSE][DRIVERS-LICENSE]",
     {"drivers-license": 2, "ssn": 1}),
    ("Driver license 12345678901-{ssn}--12", "Driver license [DRIVERS-LICENSE][DRIVERS-LICENSE]",
     {"drivers-license": 2, "ssn": 1}),
])
def test_glued_ssn_account_tail_digitless(text, want_red, want_counts):
    text = text.format(ssn=SSN)
    red, c = detect.redact(text)
    assert red == want_red and c == want_counts, red
    # one pass (fields.py, snapshots.py): every digit of the SSN is covered, and no tag shows a digit
    spans = detect.find_spans(text)
    at = text.index(SSN)
    assert all(any(s <= k < e for s, e, _, _ in spans) for k in range(at, at + len(SSN)) if text[k].isdigit())
    assert not any(ch.isdigit() for _, _, _, tag in spans for ch in tag if "last4" not in tag)


def test_digits_after_a_labelled_ssn():
    # an SSN found by its label, then a dash and more digits: the digits after it stay, as in round 5 (they are no
    # ddd-dd-dddd shape)
    red, c = detect.redact("SSN: " + SSN + "-30722 end")
    assert red == "SSN: [SSN]-30722 end" and c == {"ssn": 1}, red
    # a date after the dash is left whole, so the DOB label still finds it
    red, c = detect.redact("SSN 9999999999\nDOB: " + SSN + "-01/02/1990")
    assert red == "SSN [NUMBER]\nDOB: [SSN]-[DOB]" and c == {"long-number": 1, "ssn": 1, "dob": 1}, red
    # a run with a glued SSN that starts with a date's year leaves the year to the date
    red, c = detect.redact("Paid 01/02/1990-4111-1111-1111-1111-" + SSN)
    assert red == "Paid 01/02/1990-[CARD-last4:1111]-[SSN]" and c == {"card": 1, "ssn": 1}, red


def test_account_tag_never_shows_ssn_serial():
    # the account value holds an SSN-shaped group glued on both sides by dashes; its last four would be the SSN's
    # serial, so the tag shows no digits, and the shape it hides is counted as an SSN too
    red, c = detect.redact("Account: 12345-" + _ssn_like("273", "81", "6495") + "-1234")
    assert red == "Account: [ACCOUNT]-1234" and c == {"account": 1, "ssn": 1}, red
    # an SSN-shaped group that ssn_kind rejects keeps the last four
    red, c = detect.redact("Account: 12345-" + _ssn_like("666", "81", "6495"))
    assert red == "Account: [ACCOUNT-last4:6495]" and c == {"account": 1}, red


def test_glued_ssn_inside_an_email_span():
    # the digits run into an e-mail's local part: the e-mail hides it all, as in round 5
    text = SSN + "-12345678901-4000someone@example.com end"
    red, c = detect.redact(text)
    assert red == "[EMAIL] end" and c == {"email": 1, "ssn": 1}, red


@pytest.mark.parametrize("text,want_red,want_counts", [
    # with a card in the run, round 5 already took the glued SSN, so the account value lost to it (as before)
    ("Account: 12345678901-{ssn} 4111111111111111", "Account: [NUMBER]-[SSN] [CARD-last4:1111]",
     {"long-number": 1, "ssn": 1, "card": 1}),
    ("Acct # 12345-{ssn} 4111111111111111", "Acct # 12345-[SSN] [CARD-last4:1111]", {"ssn": 1, "card": 1}),
    # without one, the account value runs into the SSN: its tag showed 2345 and -6789 stayed; now the tag shows no
    # digits and the SSN's digits past the account are hidden
    ("Account: 12345678901-{ssn}", "Account: [ACCOUNT]-[SSN]", {"account": 1, "ssn": 1}),
])
def test_glued_ssn_partly_inside_account_span(text, want_red, want_counts):
    ssn = _ssn_like("123", "45", "6789")
    text = text.format(ssn=ssn)
    red, c = detect.redact(text)
    assert red == want_red and c == want_counts, red
    assert "6789" not in red and "last4:2345" not in red and "last4:6789" not in red


@pytest.mark.parametrize("text,want_red,want_counts", [
    # the SSN label finds the same group: one SSN, not two
    ("SSN: 12345678901-{ssn}", "SSN: [NUMBER]-[SSN]", {"long-number": 1, "ssn": 1}),
    ("SSN {ssn} 4111-1111-1111-1111-{ssn}", "SSN [SSN] [CARD-last4:1111]-[SSN]", {"ssn": 2, "card": 1}),
    # an EIN or phone glued by a dash isn't found (their own edges refuse a dash), as before: the owner's decision
    ("EIN 12-3456789-{ssn}-12345678901", "EIN 12-3456789-[SSN]-[NUMBER]", {"ssn": 1, "long-number": 1}),
    ("Phone 212-555-0142-{ssn}-12345678901", "Phone 212-555-0142-[SSN]-[NUMBER]", {"ssn": 1, "long-number": 1}),
    ("https://example.com/12345678901-{ssn}", "https://example.com/[NUMBER]-[SSN]", {"long-number": 1, "ssn": 1}),
])
def test_glued_ssn_beside_other_spans(text, want_red, want_counts):
    red, c = detect.redact(text.format(ssn=SSN))
    assert red == want_red and c == want_counts, red


@pytest.mark.parametrize("text,want_red,want_counts", [
    ("1234567890-{ssn}", "[NUMBER]-[SSN]", {"long-number": 1, "ssn": 1}),  # ten digits: a long number
    # nine digits is no long number, but the shape after the dash is hidden on its own; the nine digits stay
    ("123456789-{ssn}", "123456789-[SSN]", {"ssn": 1}),
    ("12345678901-{bad}", "[NUMBER]-{bad}", {"long-number": 1}),  # area 666 is no SSN: one long number only
    ("12345678901-{itin}", "[NUMBER]-[ITIN]", {"long-number": 1, "itin": 1}),
])
def test_glued_ssn_long_number_boundary(text, want_red, want_counts):
    vals = {"ssn": SSN, "bad": _ssn_like("666", "45", "6789"), "itin": _ssn_like("912", "70", "1234")}
    red, c = detect.redact(text.format(**vals))
    assert red == want_red.format(**vals) and c == want_counts, red


@pytest.mark.parametrize("text,want", [
    ("1 4111 1111 1111 1111 912", "1 [CARD]"),  # a list number: the whole run fails, so the stretch search runs
    ("12/29 4111 1111 1111 1111 912", "12/29 [CARD]"),
    ("Exp 1229 4111 1111 1111 1111 912", "Exp 1229 [CARD]"),
])
def test_overlong_card_found_inside_a_run_shows_no_digits(text, want):
    quiet, overlong = set(), set()
    detect.raw_spans(text, quiet, overlong)
    assert overlong and not quiet
    red, c = detect.redact(text)
    assert red == want and c == {"card": 1}, red


def test_quiet_and_overlong_card_shows_no_digits():
    text = "4960 4815 9100 5477 1347 724"  # random groups: stretches that merge, and a 19-digit pass with a 16 inside
    quiet, overlong = set(), set()
    detect.raw_spans(text, quiet, overlong)
    assert quiet & overlong
    red, c = detect.redact(text)
    assert red == "[CARD]" and c == {"card": 1}, red


@pytest.mark.parametrize("text", ["Total $1,234.56", "Invoice INV-2030-0042", "Qty 3 @ 4.99", "2030-01-05"])
def test_ordinary_text_stays_clean_after_glued_ssn_changes(text):
    assert detect.find_spans(text) == []


def test_card_with_a_shorter_card_inside_shows_no_digits():
    # 4111111111111111912 passes Luhn as a 19-digit Visa, and so do its first sixteen: the 912 may be a neighbour's
    red, c = detect.redact("Card 4111 1111 1111 1111 912 end")
    assert red == "Card [CARD] end" and c == {"card": 1}, red
    # clipped by a glued SSN down to the 16-digit card itself, the card's own last four show again
    red, c = detect.redact("Card 4111-1111-1111-1111-" + SSN)
    assert red == "Card [CARD-last4:1111]-[SSN]" and c == {"card": 1, "ssn": 1}, red


@pytest.mark.parametrize("text,want", [
    ("Ref 2030-{ssn}-0001", "Ref 2030-[SSN]-0001"), ("Part 12-{ssn}", "Part 12-[SSN]"), ("{ssn}-2030", "[SSN]-2030"),
])
def test_ssn_shaped_group_in_an_id_without_a_card_is_hidden(text, want):
    # a valid shape a dash joins into a plain ID is hidden on its own; the ID's other digits stay
    text = text.format(ssn=SSN)
    assert detect.redact(text) == (want, {"ssn": 1})
    assert detect.counts(detect.find_spans(text)) == {"ssn": 1}


def test_receipt_lines_stay_clean():
    assert detect.find_spans("Store 0042 Reg 03 Trans 0017 Time 12:34 Auth 4111") == []
    red, c = detect.redact("Total 4111 1111 1111 1111 $12.50")
    assert c == {"card": 1} and red == "Total [CARD-last4:1111] $12.50"


def test_card_partly_inside_a_higher_priority_span_is_still_hidden():
    # 618-91-5555 reads as an SSN first (found by the fuzz test); the card digits outside it are hidden as well
    red, c = detect.redact("Ref 384.932.618-91-5555.5555-5555.4444.062 end")
    assert c == {"ssn": 1, "card": 1} and red == "Ref 384.932.[SSN].[CARD-last4:4444].062 end"
    # the SSN takes the end of a 19-digit card: the head piece is the card's last piece, so it is the card (counted
    # once), but it doesn't end where the card ends, so its tag shows no digits
    red, c = detect.redact("Ref 4000 0000 0000 0000 006-12-3456 end")
    assert c == {"card": 1, "ssn": 1} and red == "Ref [CARD] [SSN] end"


def _luhn_complete(partial):
    return next(partial + d for d in "0123456789" if detect.luhn_ok(partial + d))


def test_card_cut_in_the_middle_counts_once():
    rng = random.Random(4019)
    for _ in range(50):
        ssn = rng.choice(["234", "345", "456"]) + "-" + rng.choice(["12", "34", "56"]) + "-" + str(rng.randint(1000, 9999))
        head = "4" + "".join(rng.choice("0123456789") for _ in range(3))
        tail = "".join(rng.choice("0123456789") for _ in range(5))
        card = _luhn_complete(head + ssn.replace("-", "") + tail)  # a 19-digit Visa
        assert detect.is_card(card)
        text = f"Ref {card[:4]} {ssn} {card[13:16]} {card[16:]} end"  # dddd ddd-dd-dddd ddd ddd
        spans = detect.find_spans(text)
        assert detect.counts(spans) == {"card": 1, "ssn": 1, "long-number": 1}, text
        digits = [k for k, ch in enumerate(text) if ch.isdigit()]
        assert all(any(s <= k < e for s, e, _, _ in spans) for k in digits), text
        tags = [tag for _, _, kind, tag in spans if kind in ("card", "long-number")]
        assert tags == ["[NUMBER]", f"[CARD-last4:{card[-4:]}]"], text  # last four only on the final piece
    # a final piece under four digits shows no digits at all, so none hidden under the SSN leak through the tag
    card = _luhn_complete("4123" + "234" + "56" + "7890" + "12")  # a 16-digit Visa
    red, c = detect.redact(f"Ref {card[:4]} {card[4:7]}-{card[7:9]}-{card[9:13]} {card[13:]} end")
    assert c == {"card": 1, "ssn": 1, "long-number": 1} and red == "Ref [NUMBER] [SSN] [CARD] end"


def test_clip_leaves_no_digit_two_cards():
    glued = "618" + "-91-" + "5555"
    cards = ["5555-5555-5555-4444", "4012-8888-8888-1881"]
    text = "Ref " + ".".join([glued, cards[0], glued, cards[1], glued]) + " end"
    spans = detect.find_spans(text)
    digits = [k for k, ch in enumerate(text) if ch.isdigit()]
    assert all(any(s <= k < e for s, e, _, _ in spans) for k in digits), detect.redact(text)[0]
    red, _ = detect.redact(text)
    assert not any(ch.isdigit() for ch in re.sub(r"\[CARD-last4:\d{4}\]", "", red)), red


@pytest.mark.parametrize("text", ["2030 0042 0017 0003 0001", "1234-5678-9012-3456-7890"])
def test_more_five_group_ids_stay_clean(text):
    assert detect.find_spans(text) == []


def test_ssn_rules():
    assert detect.ssn_kind("000", "12", "3456") is None
    assert detect.ssn_kind("666", "12", "3456") is None
    assert detect.ssn_kind("912", "70", "1234") == "itin"
    assert detect.ssn_kind("912", "10", "1234") is None


def test_plain_text_is_left_alone():
    t = "Total $1,234.56 on 2030-01-05. Deductible $500. Call before 5 pm."
    assert detect.find_spans(t) == []


def test_redaction_leaves_no_fake_value():
    text = "\n".join([f"SSN {SSN}", f"Card {CARD_SPACED}", f"Routing {ROUTING} Account {ACCOUNT}",
                      "DOB: 01/02/1980", f"Medicare {MBI}", "Passport No. C12345678", "Member ID: XYZ123456789",
                      "Employee ID 00123456", f"EIN {EIN}", "someone@example.com",
                      "Visa 5555.5555.5555.4444", "Amex 3782.822463.10005",
                      "Visa,6011.1111.1111.1117,12/30", "Mixed 5555 5555.5555-4444",
                      "Cards 4111 1111 1111 1111 5555 5555 5555 4444", "ID-3782 822463 10005", f"IBAN {IBAN}"])
    red, c = detect.redact(text)
    for v in FAKES[:-1] + ["5555.5555", "822463", "10005", "6011", "5555 5555"]:
        assert v not in red
    assert "[CARD-last4:1111]" in red and "[ACCOUNT-last4:8901]" in red and "[SSN]" in red
    assert "Visa [CARD-last4:4444]\n" in red and "Amex [CARD-last4:0005]\n" in red
    assert "Visa,[CARD-last4:1117],12/30" in red and "Mixed [CARD-last4:4444]" in red
    assert "Cards [CARD-last4:1111] [CARD-last4:4444]" in red and "\nID-[CARD-last4:0005]\n" in red
    assert c["ssn"] == 1 and c["card"] == 8 and c["iban"] == 1 and "IBAN [IBAN]" in red


# ---------------------------------------------------------------- scan and held
@pytest.mark.parametrize("body, value", [
    ("Example site\nPassword: hunter22\n", "hunter22"),
    ("Example site\nYour PIN is 4821\n", "4821"),
    ("Card ending 1111\nCVV: 123\n", "CVV: 123"),  # a card security code alone holds the file, as a PIN does
    ("Card ending 1111\nCVV482\n", "CVV482"),  # glued to its label
    ("Card ending 1111\nCVC: 4 8 2 1\n", "4 8 2 1"),  # split by single spaces
    ("Address: 12 Main St CVV: 123\n", "123"),  # hidden inside an address label's value: still held
])
def test_scan_holds_credentials(rec, capsys, body, value):
    drop(rec, "logins.txt", body)
    assert run(["scan"]) == 0
    out = capsys.readouterr().out
    assert "HELD logins.txt" in out and CFG.held_note in out
    assert value not in out
    held = rec / INBOX / ".held" / "logins.txt"
    assert held.exists() and mode(held) == 0o600 and mode(held.parent) == 0o700
    idx = json.loads((rec / STATE / "index.json").read_text())
    assert [v["status"] for v in idx["files"].values()] == ["held"]
    assert mode(rec / STATE / "index.json") == 0o600
    with pytest.raises(DocError):
        tasks.resolve_record(str(held))
    assert run(["extract", str(held), "--pages", "1"]) == 2


def test_scan_holds_2fa_qr(rec, monkeypatch, capsys):
    monkeypatch.setattr(reader, "_zxing", object)  # any non-None module stand-in
    monkeypatch.setattr(reader, "read_barcodes", lambda imgs: [("QRCode", "otpauth://totp/x?secret=ABC")])
    monkeypatch.setattr(reader, "ocr", lambda img, notes: "scan this code")
    p = inbox(rec) / "qr.png"
    p.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 20)
    run(["scan"])
    assert "HELD qr.png" in capsys.readouterr().out
    assert (rec / INBOX / ".held" / "qr.png").exists()


def test_scan_table_counts_only(rec, capsys):
    # the table shows counts of what was found, never the values; the destination comes from the host's routing
    drop(rec, "stub.txt", f"Earnings Statement\nPay date: 01/15/2030\nNet pay 1,000.00\nSSN {SSN}\n")
    run(["scan"])
    out = capsys.readouterr().out
    assert "ssn 1" in out and SSN not in out
    assert "Pay/2030" in out and "2030-01-15 - Pay stub.txt" in out


def test_inbox_created_0700(rec):
    run(["scan"])
    assert mode(rec / INBOX) == 0o700


# ---------------------------------------------------------------- duplicates of existing records and within a batch
AGREEMENT = "Purchase agreement for an example house, dated 03/01/2030\n"


def existing(root, relp, text):
    p = root / relp
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_scan_matches_a_file_filed_before_intake(rec, capsys):
    existing(rec, "Housing/old/agreement.txt", AGREEMENT)
    drop(rec, "agreement copy.txt", AGREEMENT)
    assert run(["scan"]) == 0
    out = capsys.readouterr().out
    assert "fingerprinting existing records (first run)" in out
    assert "duplicate of Housing/old/agreement.txt" in out
    assert "Remove them after checking, once the backup is verified" in out
    cache = rec / STATE / "records-hashes.json"
    assert mode(cache) == 0o600
    entry = json.loads(cache.read_text())["files"]["Housing/old/agreement.txt"]
    assert set(entry) == {"size", "mtime_ns", "sha256", "text_fp"}
    assert (rec / INBOX / "agreement copy.txt").exists()


def test_duplicates_within_a_batch(rec, capsys):
    drop(rec, "a.txt", AGREEMENT)
    drop(rec, "b.txt", AGREEMENT)
    drop(rec, "c.txt", "a different letter\n")
    run(["scan"])
    out = capsys.readouterr().out
    assert f"duplicate of {INBOX}/a.txt" in out and "1 exact copy" in out
    assert "duplicate of" not in out.split("c.txt", 1)[1].splitlines()[0]
    assert (rec / INBOX / "a.txt").exists() and (rec / INBOX / "b.txt").exists()


def test_cache_does_not_rehash_unchanged_files(rec, monkeypatch):
    for i in range(3):
        existing(rec, f"Tax/2030/form {i}.txt", f"form {i}\n")
    calls = []
    real = places.sha256
    monkeypatch.setattr(places, "sha256", lambda p: calls.append(places.rel(p)) or real(p))
    fingerprints.records_hashes()
    assert len(calls) == 3
    calls.clear()
    hashes = fingerprints.records_hashes(out=lambda s: calls.append("msg: " + s))
    assert hashes
    assert calls == []
    changed = existing(rec, "Tax/2030/form 1.txt", "form 1, corrected\n")
    os.utime(changed, ns=(1, 1))
    existing(rec, "Tax/2030/form 9.txt", "form 9\n")
    (rec / "Tax" / "2030" / "form 0.txt").unlink()
    known = fingerprints.records_hashes()
    assert sorted(calls) == ["Tax/2030/form 1.txt", "Tax/2030/form 9.txt"]
    assert "Tax/2030/form 0.txt" not in known.values()
    cache = json.loads((rec / STATE / "records-hashes.json").read_text())["files"]
    assert "Tax/2030/form 0.txt" not in cache and "Tax/2030/form 9.txt" in cache


def test_skipped_folders_are_not_hashed(rec, monkeypatch):
    # the inbox (and its dot folders), the state folder, dotfiles and dot folders are never fingerprinted
    drop(rec, "new.txt", "inbox file\n")
    for relp in (f"{INBOX}/.held/secret.txt", f"{INBOX}/.done/receipt.txt", f"{STATE}/tasks/t.json",
                 ".trackerignore", "Housing/Example/.imported.json", ".hidden/inside.txt"):
        existing(rec, relp, "x\n")
    existing(rec, "Housing/Example/notes.txt", "kept\n")
    calls = []
    real = places.sha256
    monkeypatch.setattr(places, "sha256", lambda p: calls.append(places.rel(p)) or real(p))
    known = fingerprints.records_hashes()
    assert calls == ["Housing/Example/notes.txt"]
    assert list(known.values()) == ["Housing/Example/notes.txt"]


def test_missing_tesseract_is_graceful(rec, monkeypatch, capsys):
    real = reader.have
    monkeypatch.setattr(reader, "have", lambda t: False if t == "tesseract" else real(t))
    p = inbox(rec) / "photo.jpg"
    p.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 50)
    assert run(["scan"]) == 0
    out = capsys.readouterr().out
    assert "UNSCREENED" in out and "tesseract not installed" in out and host.NO_PROFILE in out
    assert run(["extract", f"{INBOX}/photo.jpg", "--pages", "1"]) == 0
    (ex,) = (rec / STATE / "extracts").iterdir()
    body = ex.read_text()
    assert "tesseract not installed" in body and "(no text could be read" in body


def test_sniff_by_magic_not_extension(tmp_path):
    p = tmp_path / "looks.pdf"
    p.write_bytes(b"\x89PNG\r\n\x1a\n....")
    assert reader.sniff(str(p)) == "png"
    p.write_bytes(b"%PDF-1.4\n")
    assert reader.sniff(str(p)) == "pdf"
    p.write_bytes(b"PK\x03\x04....")
    assert reader.sniff(str(p)) == "zip"


# ---------------------------------------------------------------- a real PDF through pdftotext
def make_pdf(path, lines):
    """A one-page PDF with a Courier text layer, so pdftotext -layout keeps the columns."""
    def esc(s):
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    content = "BT /F1 9 Tf 11 TL 20 760 Td " + " ".join(f"({esc(ln)}) Tj T*" for ln in lines) + " ET"
    objs = ["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
            + "/Resources << /Font << /F1 5 0 R >> >> >>",
            f"<< /Length {len(content)} >>\nstream\n{content}\nendstream",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>"]
    out, offs = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += f"{i} 0 obj\n{o}\nendobj\n".encode()
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += "".join(f"{o:010d} 00000 n \n" for o in offs).encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    path.write_bytes(out)


W2_LINES = [
    "W-2 Wage and Tax Statement 2030",
    f"a Employee's social security number   {SSN}",
    "b Employer identification number (EIN)      1 Wages, tips, other compensation    2 Federal income tax withheld",
    f"{EIN}                                   52,000.00                            6,100.00",
    "                                            3 Social security wages              4 Social security tax withheld",
    "                                            54,000.00                            3,348.00",
    "                                            5 Medicare wages and tips            6 Medicare tax withheld",
    "                                            54,000.00                            783.00",
    "d Control number                            12a See instructions for box 12",
    "A1B2C3                                      D  2,000.00",
    "15 State  Employer's state ID number   16 State wages, tips, etc.   17 State income tax",
    "XX 1234567                             52,000.00                    2,500.00",
]


@pytest.mark.skipif(not shutil.which("pdftotext"), reason="pdftotext not installed")
def test_w2_pdf_fields(rec):
    p = inbox(rec) / "w2.pdf"
    make_pdf(p, W2_LINES)
    assert run(["fields", "--task", "tax_w2", f"{INBOX}/w2.pdf"]) == 0
    (t,) = (rec / STATE / "tasks").iterdir()
    task = json.loads(t.read_text())
    v = {r["field"]: r["value"] for r in task["values"]}
    assert v["box1_wages"] == "52,000.00" and v["box2_federal_income_tax_withheld"] == "6,100.00"
    assert v["box6_medicare_tax_withheld"] == "783.00" and v["box12a"] == "D 2,000.00"
    assert v["box17_state_income_tax"] == "2,500.00"
    raw = t.read_text()
    for bad in (SSN, EIN, "A1B2C3", "1234567"):
        assert bad not in raw
    assert task["approved"] is False and mode(t) == 0o600


@pytest.mark.parametrize("text,want_red,want_counts", [
    # an SSN fused onto a short account value, before or after it: the account span hides it whole, and the SSN is
    # counted too, once (a host holding files or reporting dropped values on SSN counts sees it)
    ("Acct 12345{ssn}", "Acct [ACCOUNT]", {"account": 1, "ssn": 1}),
    ("Account: 12345{ssn} end", "Account: [ACCOUNT] end", {"account": 1, "ssn": 1}),
    ("Acct {ssn}12345", "Acct [ACCOUNT]", {"account": 1, "ssn": 1}),
    ("Acct 12345{itin}", "Acct [ACCOUNT]", {"account": 1, "itin": 1}),
    # hidden inside a driver license value: counted as well
    ("DL 12345{ssn}", "DL [DRIVERS-LICENSE]", {"drivers-license": 1, "ssn": 1}),
    # already counted where its digits showed, or found by a label: still once
    ("Acct 1234567890{ssn}", "Acct [ACCOUNT]-[SSN]", {"account": 1, "ssn": 1}),
    ("Card 4111111111111111{ssn}", "Card [NUMBER]-[SSN]", {"long-number": 1, "ssn": 1}),
    ("SSN: 12345{ssn}", "SSN: [NUMBER][SSN]", {"long-number": 1, "ssn": 1}),
])
def test_fused_ssn_hidden_under_another_tag_is_counted(text, want_red, want_counts):
    itin = _ssn_like("9" + "12", "78", "1234")
    text = text.format(ssn=SSN, itin=itin)
    red, c = detect.redact(text)
    assert red == want_red and c == want_counts, (red, c)
    # find_spans reports the same kinds, once each, and still covers every digit it covered
    spans = detect.find_spans(text)
    assert detect.counts(spans) == want_counts, spans
    assert all(any(s <= k < e for s, e, _, _ in spans) for k, ch in enumerate(text) if ch.isdigit())
    assert not any(ch.isdigit() for _, _, _, tag in spans for ch in tag)


def test_dash_joined_ssn_shape_in_an_account_is_an_ssn_count():
    # a dash-joined SSN shape the account value hides whole is counted as an SSN as well, once, in both: the account
    # tag loses its digits, and find_spans cuts the shape out of the account span
    text = "Account: 12345-" + _ssn_like("273", "81", "6495") + "-1234"
    assert detect.redact(text) == ("Account: [ACCOUNT]-1234", {"account": 1, "ssn": 1})
    assert detect.counts(detect.find_spans(text)) == {"account": 1, "ssn": 1}


def test_an_ssn_fused_into_an_account_then_a_dash_joined_one_counts_alike():
    # the account takes 12345 and the fused shape; the second shape, after a dash, is hidden on its own: both counted
    # once, find_spans as redact
    text = "Acct 12345" + SSN + "-" + _ssn_like("273", "81", "6495")
    red, rc = detect.redact(text)
    assert red == "Acct [ACCOUNT]-[SSN]" and rc == {"account": 1, "ssn": 2}, (red, rc)
    assert detect.counts(detect.find_spans(text)) == rc


def test_scan_counts_an_ssn_fused_into_an_account(rec, capsys):
    # scan's table (reader.sensitive_counts over find_spans) shows the SSN hidden under the account tag, once
    drop(rec, "stmt.txt", "Statement\nAcct 12345" + SSN + "\nTotal $12.50\n")
    run(["scan"])
    out = capsys.readouterr().out
    assert "account 1" in out and "ssn 1" in out and "ssn 2" not in out and SSN not in out, out


def test_redaction_boxes_still_match_a_word_holding_a_split_ssn():
    # find_spans cuts a fused SSN out of the account span; the word list's copy of the whole value elsewhere (another
    # reading order) is still blacked out, as it was when the span was one piece
    from doc_intake import snapshots
    value = "12345" + SSN
    text = "Acct " + value
    words = [("Acct", 0, 0, 10, 5), (value, 12, 0, 60, 5), (value, 0, 50, 48, 55)]
    boxes = snapshots.redaction_boxes(text, words)
    assert (12, 0, 60, 5) in boxes and (0, 50, 48, 55) in boxes, boxes


def test_cut_span_pieces_survive_deepcopy_and_pickle():
    # a span list holding pieces cut around a fused SSN counts the same after copy.deepcopy or a pickle round trip
    import copy
    import pickle
    spans = detect.find_spans("Acct 12345" + SSN)
    want = detect.counts(spans)
    assert want == {"account": 1, "ssn": 1}
    assert detect.counts(copy.deepcopy(spans)) == want
    assert detect.counts(pickle.loads(pickle.dumps(spans))) == want


@pytest.mark.parametrize("text,cut", [
    ("Password: hunter2{ssn}", True),
    ("PIN: 1234{ssn}", True),
    ("Secret: ab{ssn}cd", True),  # letters on both sides, no digit: a lone shape, counted under the secret too
])
def test_fused_ssn_in_a_held_span_keeps_the_held_kind(text, cut):
    text = text.format(ssn=SSN)
    c = detect.counts(detect.find_spans(text))
    red, rc = detect.redact(text)
    assert detect.has_credentials(c) and detect.has_credentials(rc), (c, rc)
    assert ("ssn" in c) == cut and ("ssn" in rc) == cut, (c, rc)
    assert {k for k in c if k in detect.HOLD_KINDS} == {k for k in rc if k in detect.HOLD_KINDS}
    assert not any(p in red for p in SSN.split("-")), red


_A, _B, _C = _ssn_like("273", "81", "6495"), _ssn_like("531", "72", "4086"), _ssn_like("219", "09", "9999")
_BAD = _ssn_like("000", "12", "3456")  # no SSN (area 000), but a link of a chain


@pytest.mark.parametrize("text,want", [
    # the license value takes 12345, the first shape and its dash, and stops: the second shape, after a dash, is no SSN
    # on the first scan, only once redact's re-scan sees a tag before it
    ("DL 12345" + _A + "-" + _B, {"drivers-license": 1, "ssn": 2}),
    ("DL 12345" + _A + " " + _B, {"drivers-license": 1, "ssn": 2}),
    ("DL 12345" + _A + _B, {"drivers-license": 1, "ssn": 2}),
    ("DL 12345" + _A + "-" + _ssn_like("912", "70", "1234"), {"drivers-license": 1, "ssn": 1, "itin": 1}),
    # a chain of three: redact's re-scans hide the rest as license values, and find_spans now does too; each shape of
    # the chain is counted once as well (_chain_links), the license values as the passes found them
    ("DL 12345" + _A + "-" + _B + "-" + _C, {"drivers-license": 3, "ssn": 3}),
    ("Driver license 12345" + _A + "-" + _B + " end", {"drivers-license": 1, "ssn": 2}),
])
def test_find_spans_covers_what_redacts_rescans_hide(text, want):
    spans = detect.find_spans(text)
    red, _, kept = detect._redact_map(text)
    kept = set(kept)
    hidden = [k for k, ch in enumerate(text) if ch.isalnum() and k not in kept]
    assert all(any(s <= k < e for s, e, _, _ in spans) for k in hidden), (text, spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), spans
    assert not any(ch.isdigit() for _, _, _, tag in spans for ch in tag), spans
    c = detect.counts(spans)
    assert c == want, c
    if text.endswith(_B) and "-" + _B in text:  # the shape the issue reported: counted as redact counts it
        assert c == detect.redact(text)[1]


def test_find_spans_rescan_reaches_the_review_crop():
    # snapshots.redaction_boxes blacks out the word holding the second shape after its dash (no SSN read on its own,
    # so only a find_spans span over it boxes it): before, the review crop showed it
    from doc_intake import snapshots
    text = "DL 12345" + _A + "-" + _B
    words = [("DL", 0, 0, 10, 5), ("12345" + _A, 12, 0, 60, 5), ("-" + _B, 62, 0, 90, 5)]
    boxes = snapshots.redaction_boxes(text, words)
    assert (12, 0, 60, 5) in boxes and (62, 0, 90, 5) in boxes, boxes


@pytest.mark.parametrize("text", [
    "Passport " + _A + " D1234567-D1234567",
    "DL " + _A + " D1234567 AB123456 ",
    "Driver license 12345 D1234567 D1234567 ",
])
def test_find_spans_covers_the_letters_a_rescan_hides(text):
    # a re-scan hides an ID with letters: find_spans covers its letters too, not only its digits, so no crop shows them
    spans = detect.find_spans(text)
    kept = set(detect._redact_map(text)[2])
    hidden = [k for k, ch in enumerate(text) if ch.isalnum() and k not in kept]
    assert any(text[k].isalpha() for k in hidden), text  # the case does reach letters
    assert all(any(s <= k < e for s, e, _, _ in spans) for k in hidden), (text, spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), spans


def _chain_hides_every_shape(text, shapes):
    """No digit of any shape shows in redact, find_spans covers every letter and digit redact hides and every digit of
    every shape, each shape is counted once, and both count alike."""
    spans = detect.find_spans(text)
    red, rc, kept = detect._redact_map(text)
    kept = set(kept)
    shape_at, pos = set(), 0
    for sh in shapes:  # each shape's place in text, in order
        a = text.index(sh, pos)
        shape_at.update(range(a, a + len(sh)))
        pos = a + len(sh)
    assert not any(k in kept for k in shape_at if text[k].isdigit()), (text, red)
    assert not any(ch.isdigit() for ch in re.sub(r"last4:\d{4}", "", red)), red  # a card's own last four may show
    starts, ends = [s for s, _, _, _ in spans], [e for _, e, _, _ in spans]

    def cover(k):
        i = bisect.bisect_right(starts, k) - 1
        return i >= 0 and k < ends[i]

    hidden = [k for k, ch in enumerate(text) if ch.isalnum() and k not in kept]
    assert all(cover(k) for k in hidden), (text, spans, red)
    assert all(cover(k) for k in shape_at if text[k].isdigit()), (text, spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), spans
    want = Counter(detect.ssn_kind(*sh.split("-")) for sh in shapes)
    assert {k: rc.get(k, 0) for k in want} == dict(want), (rc, want)
    assert detect.counts(spans) == rc, (detect.counts(spans), rc)


def test_find_spans_on_a_chain_past_the_pass_cap():
    # four links after a cut run: redact's passes stop after three, each a link further, and the last left the fourth
    # shape's serial showing; every shape of a dash-joined chain the passes reach into is now hidden whole, in both
    itin = _ssn_like("912", "70", "1234")
    _chain_hides_every_shape("DL 12345" + _A + "-" + _B + "-" + _C + "-" + itin, [_A, _B, _C, itin])
    # an SSN label: each pass takes one more shape, and the fourth showed whole
    _chain_hides_every_shape("SSN: " + _A + "-" + _B + "-" + _C + "-" + itin, [_A, _B, _C, itin])


@pytest.mark.parametrize("links", [5, 12, 60])
def test_find_spans_on_a_long_chain(links):
    # any length: the shapes cycle through valid SSNs and an ITIN, after a license value's cut run or a label
    itin = _ssn_like("912", "70", "1234")
    shapes = [[_A, _B, _C, itin][i % 4] for i in range(links)]
    chain = "-".join(shapes)
    for head in ("DL 12345", "SSN: ", "Driver license 12345", "Acct 12345"):
        _chain_hides_every_shape(head + chain + " end", shapes)


def test_a_chain_after_a_fused_number_is_hidden():
    # the number value takes 12345 and the first shape is glued: the chain rule hides the second, after its dash
    _chain_hides_every_shape("SSN: 12345" + _A + "-" + _B, [_A, _B])



@pytest.mark.parametrize("head", ["SSN: ", "Acct # 98765", "DL 12345"])
def test_an_invalid_shape_mid_chain_does_not_end_it(head):
    # 000-12-3456 is no SSN, but it is still a link: the chain goes on past it, its valid shapes are hidden and counted
    # (ssn 3, itin 1), and the invalid link's digits are hidden too, as a number, not counted: it is part of the chain
    itin, bad = _ssn_like("912", "70", "1234"), _ssn_like("000", "12", "3456")
    text = head + "-".join([_A, _B, bad, _C, itin])
    _chain_hides_every_shape(text, [_A, _B, _C, itin])
    red = detect.redact(text)[0]
    assert "3456" not in red, red


@pytest.mark.parametrize("text,shapes", [
    ("Acct # 98765" + _A + "-" + _B + " " + _C + "-" + _A, [_A, _B, _C, _A]),
    ("Ref " + _A + "-" + _B + "--" + _C + "-" + _A + " end", [_A, _B, _C, _A]),
    ("Ref " + _A + "-" + _B + " " + _C + "-" + _BAD + " end", [_A, _B, _C]),
])
def test_each_part_of_a_broken_chain_is_hidden_on_its_own(text, shapes):
    # a chain is joined by single dashes only: past a double dash or a space the shapes are a separate value, and a
    # dash-joined run of them is a chain of its own, hidden whole like the first
    _chain_hides_every_shape(text, shapes)


def test_a_lone_shape_after_a_double_dash_is_hidden():
    # one shape is no chain, but a valid shape with no digit beside it is hidden on its own: the chain before the
    # break and the lone shape after it are all hidden, each counted once
    _chain_hides_every_shape("Acct # 98765" + _A + "-" + _B + "--" + _C, [_A, _B, _C])
    assert detect.redact("Acct # 98765" + _A + "-" + _B + "--" + _C)[1]["ssn"] == 3


def test_a_single_shape_is_no_chain():
    # one shape is no chain: the chain rule adds nothing for a lone shape, reached by a span or not
    for text in ("Acct # 98765" + _A + " end", "DL 12345" + _A + " end", "SSN: " + _A + " end", "Ref " + _A + " end"):
        assert detect._chain_links(text) == [], text


def test_a_part_number_chain_beside_invoice_text_is_hidden():
    # a part number of dash-joined shapes beside ordinary invoice text: hidden as SSNs (an SSN missed can't be
    # undone), the invoice text around it left as it was
    _chain_hides_every_shape("Part no. " + _A + "-" + _B + "-" + _C + " end", [_A, _B, _C])
    text = "Part no. " + _A + "-" + _B + "-" + _C + " Total $1,234.56 Invoice INV-2030-0042"
    assert detect.counts(detect.find_spans(text)) == {"ssn": 3}
    assert detect.redact(text) == ("Part no. [SSN]-[SSN]-[SSN] Total $1,234.56 Invoice INV-2030-0042", {"ssn": 3})


@pytest.mark.parametrize("head", ["Acct 12345678", "Account number 1234567890", "Card 4111 1111 1111 1111-"])
def test_a_span_that_absorbs_a_link_counts_once_per_shape(head):
    # an account or card span that runs into the chain and takes part or all of a link: each shape is counted once, as
    # its kind, and no digit of any shape shows
    itin = _ssn_like("912", "70", "1234")
    shapes = [_A, _B, _C, itin]
    _chain_hides_every_shape(head + "-".join(shapes) + " end", shapes)

def test_a_chain_nothing_reaches_is_hidden():
    # a bare dash-joined run nothing reaches into is hidden, as a lone shape (Ref <ssn>) is
    text = "Ref " + "-".join([_A, _B, _C]) + " end"
    _chain_hides_every_shape(text, [_A, _B, _C])
    assert detect.redact(text) == ("Ref [SSN]-[SSN]-[SSN] end", {"ssn": 3})


@pytest.mark.parametrize("links", [[_BAD, _BAD], [_BAD, _ssn_like("666", "12", "3456"), _BAD]])
def test_a_chain_of_invalid_shapes_only_stays(links):
    # no link is an SSN or ITIN: nothing to hide, the run stays as an ID
    text = "Ref " + "-".join(links) + " end"
    assert detect.find_spans(text) == [] and detect.redact(text) == (text, {})


@pytest.mark.parametrize("text,shapes,want", [
    # the last shape fused onto digits after it: a valid one is a fused SSN, an invalid one a number with its digits
    ("Ref " + _A + "-" + _B + "1234 end", [_A, _B], "Ref [SSN]-[SSN][NUMBER] end"),
    ("Ref " + _A + "-" + _BAD + "12 end", [_A], "Ref [SSN]-[NUMBER] end"),
    # the first shape fused onto digits before it, an invalid one: its digits go with it as one number
    ("Ref 12345" + _BAD + "-" + _A + " end", [_A], "Ref [NUMBER]-[SSN] end"),
])
def test_a_chain_with_fused_ends_is_hidden(text, shapes, want):
    _chain_hides_every_shape(text, shapes)
    assert detect.redact(text)[0] == want


def test_a_year_month_stub_is_no_link():
    # 2030-01-1234 reads as a dated reference, not 030-01-1234: no chain, and the shape after it is hidden on its own
    text = "Ref 2030-01-1234-" + _A + " end"
    assert detect._chain_links(text) == [] and detect.redact(text) == ("Ref 2030-01-1234-[SSN] end", {"ssn": 1})


@pytest.mark.parametrize("text,shapes,want", [
    # a stub then two or more valid links: the links hidden, the stub left alone
    ("Ref 2030-01-1234-" + _A + "-" + _B + " end", [_A, _B], "Ref 2030-01-1234-[SSN]-[SSN] end"),
    ("Ref 2030-01-1234-" + _A + "-" + _B + "-" + _C + " end", [_A, _B, _C], "Ref 2030-01-1234-[SSN]-[SSN]-[SSN] end"),
    # a stub-first chain whose last link is fused onto digits: the fused one's run goes with it
    ("Ref 2030-01-1234-" + _A + "-" + _B + "1234 end", [_A, _B], "Ref 2030-01-1234-[SSN]-[SSN][NUMBER] end"),
])
def test_a_stub_first_chain_hides_its_links_and_leaves_the_stub(text, shapes, want):
    _chain_hides_every_shape(text.replace("2030-01-1234-", "x-"), shapes)  # the stub's digits show, by design
    red, c = detect.redact(text)
    assert red == want, red
    assert detect.counts(detect.find_spans(text)) == c


@pytest.mark.parametrize("label", ["SSN ", "TIN: ", "Tax ID "])
def test_a_label_before_a_stub_first_chain_reads_the_stub_as_an_ssn(label):
    # as _fused_ssns reads it: after an SSN or taxpayer-ID label the stub's 030-01-1234 is an SSN, fused onto the 2,
    # and the chain after it is hidden too; the chain rule agrees (its first link is that shape)
    text = label + "2030-01-1234-" + _A + "-" + _B + " end"
    assert detect._chain_links(text)[0] == (len(label) + 1, len(label) + 12, "ssn")
    red, c = detect.redact(text)
    assert red == label + "[NUMBER][SSN]-[SSN]-[SSN] end" and c == {"long-number": 1, "ssn": 3}, (red, c)
    assert detect.counts(detect.find_spans(text)) == c


@pytest.mark.parametrize("head,stub", [("CONTINUED ", True), ("Martin ", True), ("TIN ", False), ("SSN: ", False)])
def test_only_a_whole_word_label_overrides_the_stub(head, stub):
    # CONTINUED and Martin hold TIN inside a word and are no label: 2030-01-1234567890 stays a dated reference
    text = head + "2030-01-1234567890"
    red, c = detect.redact(text)
    if stub:
        assert red == head + "2030-01-[NUMBER]" and c == {"long-number": 1}, red
    else:
        assert "ssn" in c and "1234" not in red, red
    assert detect.counts(detect.find_spans(text)) == c


@pytest.mark.parametrize("last", [_BAD, _A])
def test_a_chain_end_fused_onto_more_than_19_digits(last):
    # past 19 digits the fused tail is a long number of its own (the round-5 span); the shapes still hide whole
    tail = "1234567890" * 3
    text = "Ref " + _B + "-" + last + tail + " end"
    red, c = detect.redact(text)
    assert not any(ch.isdigit() for ch in red), red
    assert c.get("ssn", 0) == (2 if last == _A else 1), c
    assert detect.counts(detect.find_spans(text)) == c
    spans = detect.find_spans(text)
    assert all(any(s <= k < e for s, e, _, _ in spans) for k, ch in enumerate(text) if ch.isdigit())



@pytest.mark.parametrize("label", ["SSN: ", "ssn # ", "Social Security No. ", "TIN ", "Tax ID: ", "ITIN "])
@pytest.mark.parametrize("links,shapes", [([_BAD, _A, _B], [_A, _B]), ([_BAD, _BAD, _A], [_A])])
def test_a_labelled_chain_with_an_invalid_first_shape_is_hidden(label, links, shapes):
    # after an SSN or taxpayer-ID label, an invalid first shape gets no span of its own: the chain is hidden all the
    # same, each valid link counted once, invalid ones hidden as numbers and not counted, find_spans agreeing with
    # redact and covering what it hides
    text = label + "-".join(links) + " end"
    _chain_hides_every_shape(text, shapes)
    red, c = detect.redact(text)
    assert "3456" not in red and red.startswith(label), red
    assert "long-number" not in c and "number" not in c, c


@pytest.mark.parametrize("label", ["Ref ", "Part no. ", "Order # ", "Invoice No. ", "Tel "])
@pytest.mark.parametrize("links,shapes", [([_BAD, _A, _B], [_A, _B]), ([_BAD, _BAD, _A], [_A])])
def test_a_chain_after_another_label_is_hidden(label, links, shapes):
    # any label, or none: a chain holding a valid shape is hidden, its invalid links as numbers, not counted
    text = label + "-".join(links) + " end"
    _chain_hides_every_shape(text, shapes)
    red, c = detect.redact(text)
    assert "3456" not in red and red.startswith(label) and c == {"ssn": len(shapes)}, (red, c)


@pytest.mark.parametrize("gap", [" " * 8, " " * 30, "\t", ": \t  ", " " * 46, " " * 47, " " * 200])
def test_a_chain_after_any_column_gap_is_hidden(gap):
    # pdftotext -layout puts a wide column gap between a label and its value; a chain needs no label, so no gap, however
    # wide, keeps it showing
    _chain_hides_every_shape("SSN" + gap + "-".join([_BAD, _A, _B]) + " end", [_A, _B])


@pytest.mark.parametrize("label", ["SSN 12345", "Tax ID: 98765", "SSN:  12"])
def test_a_label_before_digits_fused_onto_an_invalid_first_shape(label):
    # a chain whose first shape is invalid and fused onto a short run (SSN 12345 then 000-12-3456-...): the run is
    # hidden as one number with the invalid link, not counted, and every valid link is hidden and counted once
    text = label + "-".join([_BAD, _A, _B]) + " end"
    _chain_hides_every_shape(text, [_A, _B])
    assert detect.redact(text) == (label.rstrip("0123456789") + "[NUMBER]-[SSN]-[SSN] end", {"ssn": 2})


@pytest.mark.parametrize("head", ["CONTINUED ", "Martin ", "RETINA ", "Ref 12345"])
def test_a_chain_after_a_word_holding_tin_is_hidden(head):
    # CONTINUED, Martin and RETINA hold TIN inside and are no label, but a chain needs none: hidden all the same
    text = head + "-".join([_BAD, _A]) + " end"
    _chain_hides_every_shape(text, [_A])
    assert detect.redact(text) == (head.rstrip("0123456789") + "[NUMBER]-[SSN] end", {"ssn": 1})


@pytest.mark.parametrize("label", ["Tax ID\n", "SSN\n\n", "SSN:\n" + " " * 12])
def test_a_newline_after_the_label_reaches_the_chain(label):
    # on purpose: a value on the line under its label is still the label's (the label's 6 non-word characters)
    _chain_hides_every_shape(label + "-".join([_BAD, _A]) + " end", [_A])

# Cards written with separators _CARD doesn't take (all fake test numbers): hidden as a card, counted once, with the
# last four, and find_spans agreeing with redact and covering every digit it hides.
_CARD19 = _luhn_complete("411111111111111212")  # 19-digit Visa, grouped 4-4-4-4-3; its first 16 are no card
_CARD13 = _luhn_complete("411111111111")  # 13-digit Visa, grouped 4-4-4-1
assert detect.is_card(_CARD19) and len(_CARD19) == 19 and not detect.is_card(_CARD19[:16]) and detect.is_card(_CARD13) and len(_CARD13) == 13


def _grouped(digits, sizes, gaps):
    out, pos = "", 0
    for i, n in enumerate(sizes):
        out += (gaps[(i - 1) % len(gaps)] if i else "") + digits[pos:pos + n]
        pos += n
    assert pos == len(digits)
    return out


_ODD_CARDS = [
    ("Card 4111 - 1111 - 1111 - 1111 end", "1111"),
    ("Card 4111/1111/1111/1111 end", "1111"),
    ("Card 4111_1111_1111_1111 end", "1111"),
    ("Card 4111,1111,1111,1111 end", "1111"),
    ("Card 4111  1111  1111  1111 end", "1111"),
    ("Card 4111\t1111\t1111\t1111 end", "1111"),
    ("Card 4111 1111\n1111 1111 end", "1111"),
    ("Card 4111-1111\r\n1111-1111 end", "1111"),
    ("Card 4111 1111 1111 1111 end", "1111"),  # no-break spaces
    ("Card 4111–1111–1111–1111 end", "1111"),  # en dashes
    ("Card 4111 — 1111 — 1111 — 1111 end", "1111"),  # spaced em dashes
    ("Card 4111‐1111‐1111‐1111 end", "1111"),  # U+2010 hyphens
    ("Card 4111|1111|1111|1111 end", "1111"),
    ("Card 4111 - 1111 1111 1111 end", "1111"),  # mixed gaps
    ("Card 4111 / 1111 - 1111 / 1111 end", "1111"),
    ("Card 4111\n1111\n1111\n1111 end", "1111"),  # one group per line
    ("Card 4111\n\n1111  \n1111\n \n1111 end", "1111"),  # blank lines, trailing spaces
    ("Card 5500 / 0055 / 5555 / 5559 end", "5559"),
    ("Amex 3782/822463/10005 end", "0005"),
    ("Amex 3782 822463\n10005 end", "0005"),
    ("Diners 3056_930902_5904 end", "5904"),
    ("Total $12.50 4111/1111/1111/1111 12/30", "1111"),
    ("Card " + _grouped(_CARD19, (4, 4, 4, 4, 3), ["/"]) + " end", _CARD19[-4:]),
    ("Card " + _grouped(_CARD19, (4, 4, 4, 4, 3), [" - ", "\n", "_", "|"]) + " end", _CARD19[-4:]),
    ("Card " + _grouped(_CARD13, (4, 4, 4, 1), [","]) + " end", _CARD13[-4:]),
    ("Card " + _grouped(_CARD13, (4, 4, 4, 1), [" ", "–", "\n"]) + " end", _CARD13[-4:]),
    ("Visa 4222,2222,22222 end", "2222"),  # 4-4-5, a 13-digit Visa
    ("Card 4111--1111--1111--1111 end", "1111"),  # doubled separators
    ("Card 4111 - - 1111 1111 1111 end", "1111"),
    ("Card 4111*1111*1111*1111 end", "1111"),
    ("Card 4111:1111:1111:1111 end", "1111"),
    ("Card 4111;1111;1111;1111 end", "1111"),
    ("Card 4111'1111'1111'1111 end", "1111"),
    ("Card 4111\u00b71111\u00b71111\u00b71111 end", "1111"),  # middle dots
    ("Card 4111\u200b1111\u200c1111\u2060" "1111 end", "1111"),  # zero-width space, non-joiner, word joiner
    ("Card 4111" + " " * 40 + "1111 1111 1111 end", "1111"),  # a pdftotext column gap
    ("Card 4111|1111|1111|1111|12/30 end", "1111"),  # an expiry after it: no list
]


def test_odd_card_values_print_check():
    # the built values are what they claim: a 4-4-4-4-3 19-digit and a 4-4-4-1 13-digit card in odd separators
    assert _grouped(_CARD19, (4, 4, 4, 4, 3), ["/"]) == "4111/1111/1111/1112/126"
    assert _grouped(_CARD13, (4, 4, 4, 1), [","]) == "4111,1111,1111,9"


def _odd_hidden_and_agree(text, want_counts):
    red, c = detect.redact(text)
    assert c == want_counts, (red, c)
    spans = detect.find_spans(text)
    assert detect.counts(spans) == c
    hidden = set(range(len(text))) - set(detect._redact_map(text)[2])
    assert all(any(s <= k < e for s, e, _, _ in spans) for k in hidden if text[k].isalnum()), spans
    return red


@pytest.mark.parametrize("text,last4", _ODD_CARDS)
def test_card_with_odd_separators_is_hidden(text, last4):
    red = _odd_hidden_and_agree(text, {"card": 1})
    assert f"[CARD-last4:{last4}]" in red and red.endswith((" end", " 12/30")), red
    assert not re.search(r"\d", red.replace(f"[CARD-last4:{last4}]", "").replace("$12.50", "").replace("12/30", ""))


@pytest.mark.parametrize("text,want", [
    # a short tail or a fifth group after the card: the card's sixteen digits hidden, the tail left, as the round-5
    # scan leaves it beside a space-grouped card (Card 4111 1111 1111 1111 1111)
    ("Card 4111/1111/1111/1111/1 end", "Card [CARD-last4:1111]/1 end"),
    ("Card 4111/1111/1111/1111/12 end", "Card [CARD-last4:1111]/12 end"),
    ("Card 4111/1111/1111/1111/1111 end", "Card [CARD-last4:1111]/1111 end"),
    ("Ref 2030/4111/1111/1111/1111 end", "Ref 2030/[CARD-last4:1111] end"),
    ("Card 4111 1111 1111\n1111 2030", "Card [CARD-last4:1111] 2030"),
])
def test_odd_separator_card_beside_other_groups_hides_the_card(text, want):
    assert _odd_hidden_and_agree(text, {"card": 1}) == want


def test_odd_separator_card_with_a_card_inside_shows_no_digits():
    # 4111 1111 1111 1111 110 passes as a 19-digit card, and so do its first sixteen: which is the card is a guess, so
    # the tag shows no digits, as the round-5 scan's for the same groups with single spaces
    card = _luhn_complete("411111111111111111")
    assert detect.is_card(card) and detect.is_card(card[:16])
    for gap in ("/", " - ", "\n"):
        text = "Card " + _grouped(card, (4, 4, 4, 4, 3), [gap]) + " end"
        assert _odd_hidden_and_agree(text, {"card": 1}) == "Card [CARD] end"
    assert detect.redact("Card " + _grouped(card, (4, 4, 4, 4, 3), [" "]) + " end")[0] == "Card [CARD] end"


def test_double_space_column_of_card_shaped_groups_is_hidden():
    # accepted false positive (docs/followups.md): Luhn-valid and issuer-prefixed, and a single space already hides it
    assert _odd_hidden_and_agree("Qty  4201  2033  5179  2931", {"card": 1}) == "Qty  [CARD-last4:2931]"
    assert detect.redact("Qty 4201 2033 5179 2931")[0] == "Qty [CARD-last4:2931]"


@pytest.mark.parametrize("text,want", [
    # card-grouped with an issuer prefix but failing Luhn: a misread card, hidden as a number as the round-5 scan hides
    # 4111 1111 1111 1112, a short tail left
    ("Card 4111/1111/1111/1112 end", "Card [NUMBER] end"),
    ("Card 4111 - 1111 - 1111 - 1112 end", "Card [NUMBER] end"),
    ("Card 4111|1111\u20131111\u00a01112 end", "Card [NUMBER] end"),
    ("Card 4111|1111|1111|1112 end", "Card [NUMBER] end"),
    ("Card 4111,1111,1111,1112 end", "Card [NUMBER] end"),
    ("Card 4111\n1111\n1111\n1112 end", "Card [NUMBER] end"),
    ("Card 4111/1111/1111/1112/1 end", "Card [NUMBER]/1 end"),
    ("Amex 3782|822463|10006 end", "Amex [NUMBER] end"),
])
def test_odd_separator_misread_card_is_a_number(text, want):
    assert _odd_hidden_and_agree(text, {"long-number": 1}) == want


@pytest.mark.parametrize("text", [
    "Card 1234,5678,9012,3456 end",  # no issuer prefix
    "Card 1234|5678|9012|3456 end",
    "Ref 4111|1111|1111|1112|2030|0042 end",  # a window inside a longer run: not a misread card
    "12:30:45:00 and Time 12:30:45 on 2030:01:05",
    "Steps 1*2*3*4; a;b;c 12;34",
    "Total 4,111.11\n11,111.11",
    "2542\n6991\n1950\n9313\n4517\n1614",  # store numbers one per line: a list, no card label
    "IDs 2542,6991,1950,9313,4517,1614,2030,4410",
    "Total 1,234,567,890,123.45",  # thousands
    "Dates 2030/12/31 and 12/30, 2030_12_31",
    "Version 1.2.3.4 build 2030.1201.1",
    "Row 12,34,56,78,90,12,34,56",
    "Qty,Price\n1234,5678\n9012,3456",
    "Store 0042  Reg 0003  Trans 0017  Auth 4111",
    "Lines\n1234\n5678\n9012\n3456 end",
])
def test_odd_separator_runs_that_are_no_card_stay(text):
    assert detect.find_spans(text) == [] and detect.redact(text) == (text, {})


@pytest.mark.parametrize("text,want", [
    ("Acct 12345678 4012|8888|8888|1881 end", "Acct [ACCOUNT]|[CARD-last4:1881] end"),
    ("Acct 12345678 4012 | 8888 | 8888 | 1881 end", "Acct [ACCOUNT] | [CARD-last4:1881] end"),
    ("Acct 1234 5678 4012\u20138888\u20138888\u20131881 end", "Acct [ACCOUNT]\u2013[CARD-last4:1881] end"),
])
def test_account_tag_running_into_an_odd_card_shows_no_digits(text, want):
    # the account value reaches the card's first group: its last four would be the card's, so the tag is bare; the
    # card keeps its own last four. The tag text is checked, in redact and in find_spans.
    assert _odd_hidden_and_agree(text, {"account": 1, "card": 1}) == want
    tags = [t for _, _, _, t in detect.find_spans(text)]
    assert tags == ["[ACCOUNT]", "[CARD-last4:1881]"], tags


def test_account_value_fused_onto_an_odd_card_shows_no_digits():
    # the card's first group is fused onto the account digits: the card is the first group's last four and the groups
    # after them, and the account tag, which would show that first group, shows no digits
    text = "Acct 123456784012|8888|8888|1881 end"
    assert _odd_hidden_and_agree(text, {"account": 1, "card": 1}) == "Acct [ACCOUNT]|[CARD-last4:1881] end"
    assert [t for _, _, _, t in detect.find_spans(text)] == ["[ACCOUNT]", "[CARD-last4:1881]"]


def test_cards_in_an_unlabelled_list_are_found_line_by_line():
    # a list of four-digit groups with no card label: a card that is a whole line is still found, a stretch across
    # lines (three groups a line) is not
    text = "Ref 4111 1111 1111 1111\n5555,5555,5555,4444\n2542\n6991 end"
    assert _odd_hidden_and_agree(text, {"card": 2}) == "Ref [CARD-last4:1111]\n[CARD-last4:4444]\n2542\n6991 end"
    table = "4111 1111 1111\n1111 2542 6991\n1950 9313 4517"
    assert detect.find_spans(table) == [] and detect.redact(table) == (table, {})


@pytest.mark.parametrize("text,want,n", [
    # a card one group per line at the start of an unlabelled list, other groups on its last line (fuzz case 48750)
    ("Paid (3589\r\n3060\r\n9407\r\n3966\t 4229 9548 3179 5658 end",
     "Paid ([CARD-last4:3966]\t [CARD-last4:5658] end", 2),
    ("Lines\n4111\n1111\n1111\n1111 2542 6991", "Lines\n[CARD-last4:1111] 2542 6991", 1),
    ("2542 6991 4111\n1111\n1111\n1111", "2542 6991 [CARD-last4:1111]", 1),  # at the list's end
])
def test_card_one_group_per_line_at_an_unlabelled_lists_edge_is_hidden(text, want, n):
    assert _odd_hidden_and_agree(text, {"card": n}) == want


@pytest.mark.parametrize("text", [
    "2542\n6991\n4111\n1111\n1111\n1111",  # one number per line: a column of six, no four of it a card
    "4111\n1111\n1111\n1111\n2542\n6991",
    "2542 6991\n4111\n1111\n1111\n1111 end",  # the column's top joins the line above by a line break
    "2542 4111\n1111\n1111\n1111 6991 2030",  # inside the list, not at its edge
    "4111\n1111\n1111\n\n1111 2542 6991",  # a blank line inside
    "4111,\n1111,\n1111,\n1111, 2542, 6991",  # a CSV column: commas in the gaps
    "4111\n1111\n1111\n11112 2542 6991",  # a group of five
])
def test_card_shaped_column_inside_an_unlabelled_list_stays(text):
    assert detect.find_spans(text) == [] and detect.redact(text) == (text, {})


def test_account_on_the_line_above_an_odd_card_keeps_its_digits():
    text = "Acct 12345678\n4012|8888|8888|1881 end"
    assert _odd_hidden_and_agree(text, {"account": 1, "card": 1}) == "Acct [ACCOUNT-last4:5678]\n[CARD-last4:1881] end"


def test_store_numbers_one_per_line_are_a_card_only_under_a_card_label():
    stores = "2542\n6991\n1950\n9313\n4517\n1614"
    assert detect.find_spans(stores) == [] and detect.redact(stores) == (stores, {})
    red = _odd_hidden_and_agree("Card:\n" + stores, {"card": 1})
    assert red == "Card:\n[CARD-last4:9313]\n4517\n1614", red


def test_odd_separator_card_partly_inside_another_span_counts_once():
    # an account label takes the first line's groups; the wrapped rest is still hidden, as the card, and the account
    # tag loses its digits: they are the card's second group
    text = "Acct 4111 1111\n1111 1111 end"
    red = _odd_hidden_and_agree(text, {"account": 1, "card": 1})
    assert red == "Acct [ACCOUNT]\n[CARD-last4:1111] end", red


def test_many_odd_separator_cards_are_counted_each_once():
    text = "\nItem\n".join(t for t, _ in _ODD_CARDS)
    _odd_hidden_and_agree(text, {"card": len(_ODD_CARDS)})


# ---------------------------------------------------------------- split SSNs, spaced EINs, dash-touched routing
_SA, _SG, _SS = SSN.split("-")  # the fake SSN's groups
_SPLIT_ITIN = ("912", "78", "1234")  # a made-up ITIN shape: area 9xx, group in ITIN_GROUPS


def _split_hidden_and_agree(text, want):
    """Redact text, check its counts are want and find_spans counts the same and covers what redact hides."""
    red, c = detect.redact(text)
    spans = detect.find_spans(text)
    assert c == want, (text, red, c)
    assert detect.counts(spans) == c, (text, spans, c)
    _, _, kept = detect._redact_map(text)
    covered = {k for s, e, _, _ in spans for k in range(s, e)}
    kept = set(kept)
    assert all(k in covered for k, ch in enumerate(text) if ch.isalnum() and k not in kept), (text, spans)
    return red


@pytest.mark.parametrize("sep", [" ", ".", "/", " - "])
@pytest.mark.parametrize("head, tail", [("Ref ", ""), ("", " end"), ("Qty ", " Total $1.00"), ("1. ", "."),
                                        ("Name: Smith\n", "\n"), ("(", ")")])
def test_an_unlabelled_split_ssn_is_hidden(sep, head, tail):
    text = head + sep.join((_SA, _SG, _SS)) + tail
    red = _split_hidden_and_agree(text, {"ssn": 1})
    assert red == head + "[SSN]" + tail, red


@pytest.mark.parametrize("sep", [" ", ".", "/", " - "])
def test_an_unlabelled_split_itin_is_hidden(sep):
    red = _split_hidden_and_agree("Ref " + sep.join(_SPLIT_ITIN) + " end", {"itin": 1})
    assert red == "Ref [ITIN] end", red


def test_a_labelled_split_ssn_still_counts_once():
    red = _split_hidden_and_agree(f"SSN {_SA} {_SG} {_SS}", {"ssn": 1})
    assert red == "SSN [SSN]", red


def test_an_account_value_that_is_a_split_ssn_shows_no_digits():
    # the account label takes the spaced shape: the tag would show the SSN's last four
    red = _split_hidden_and_agree(f"Acct {_SA} {_SG} {_SS}", {"account": 1, "ssn": 1})
    assert red == "Acct [ACCOUNT]", red


@pytest.mark.parametrize("text", [
    f"1 {_SA} {_SG} {_SS} 2",            # cut out of a longer run
    f"12 {_SA} {_SG} {_SS}",              # a digit group before it
    f"{_SA} {_SG} {_SS} 2",               # or after it
    f"{_SA}.{_SG}.{_SS}.5",               # a four-part version string
    f"1/{_SA}/{_SG}/{_SS}",
    f"1 - {_SA} - {_SG} - {_SS}",
    f"{_SA} {_SG}.{_SS}",                 # mixed separators
    f"{_SA}  {_SG}  {_SS}",               # a column gap is no split shape
    f"{_SA}-{_SG} {_SS}",
    "Ref 000 12 3456", "Ref 666 12 3456", "Ref 123 00 4567", "Ref 123 45 0000", "Ref 912 10 1234",  # invalid
    "Tel 520 555 0142",                # 3-3-4: a phone number
    f"ID 12345 {_SA} {_SG} {_SS}",     # a bare number showing beside it: accepted, it stays
])
def test_split_shapes_that_are_no_ssn_stay(text):
    red, c = detect.redact(text)
    assert "ssn" not in c and "itin" not in c, (text, red, c)
    assert not any(k in ("ssn", "itin") for _, _, k, _ in detect.find_spans(text)), text


@pytest.mark.parametrize("text", ["Version 123.45.6789", "Qty 123 45 6789", "Ref 123/45/6789", "Amt 123.45.6789",
                                  "Qty 123 45 6789 pcs", f"Total {_SA}.{_SG}.{_SS}"])
def test_a_valid_split_shape_in_other_text_is_hidden_as_an_ssn(text):
    # the cost, accepted: a version string, an amount or a row of quantities in a valid 3-2-4 split reads as an SSN
    red = _split_hidden_and_agree(text, {"ssn": 1})
    assert "[SSN]" in red and "6789" not in red, red


def test_several_split_ssns_are_counted_each_once():
    text = "\n".join(f"Ref {sep.join((_SA, _SG, _SS))}" for sep in (" ", ".", "/", " - "))
    red = _split_hidden_and_agree(text, {"ssn": 4})
    assert _SS not in red, red


@pytest.mark.parametrize("label", ["EIN", "EIN:", "EIN #", "FEIN", "Employer ID No.", "Employer ID", "employer "
                                   "identification number", "Federal Tax ID", "Fed. Tax ID:", "Federal Employer ID"])
@pytest.mark.parametrize("sep", [" ", "."])
def test_a_labelled_ein_split_by_a_space_or_dot_is_hidden(label, sep):
    a, b = EIN.split("-")
    red = _split_hidden_and_agree(f"{label} {a}{sep}{b} end", {"ein": 1})
    assert red == f"{label} [EIN] end", red


def test_a_dashed_ein_is_still_hidden_once():
    red = _split_hidden_and_agree(f"EIN {EIN}", {"ein": 1})
    assert red == "EIN [EIN]", red


@pytest.mark.parametrize("text", ["Ref 12 3456789", "Qty 12 3456789", "EIN 12 3456789 0", "EIN 1 12 3456789",
                                  "EIN 12 34567890", "Einstein 12 3456789", "Rein 12 3456789"])
def test_a_split_ein_without_its_label_or_touched_by_digits_stays(text):
    red, c = detect.redact(text)
    assert "ein" not in c, (text, red, c)
    assert not any(k == "ein" for _, _, k, _ in detect.find_spans(text)), text


@pytest.mark.parametrize("text, want", [
    (f"ABA-{ROUTING} end", "ABA-[ROUTING] end"),
    (f"Routing {ROUTING}- end", "Routing [ROUTING]- end"),
    (f"ABA-{ROUTING}-22", "ABA-[ROUTING]-22"),
    (f"RTN--{ROUTING}", "RTN--[ROUTING]"),
    (f"12-{ROUTING}", "12-[ROUTING]"),
])
def test_a_routing_number_a_dash_touches_is_hidden(text, want):
    red = _split_hidden_and_agree(text, {"routing": 1})
    assert red == want, red


@pytest.mark.parametrize("text", [f"ABA-{ROUTING}0", f"ABA-1{ROUTING}", "ABA-111111119 end", "Ref-123456789 end"])
def test_a_dash_touched_nine_digit_run_that_is_no_routing_number(text):
    red, c = detect.redact(text)
    assert "routing" not in c, (text, red, c)


def test_an_account_tag_over_a_dash_touched_routing_number_shows_no_digits():
    red = _split_hidden_and_agree(f"Acct ABA-{ROUTING}", {"account": 1})
    assert red == "Acct ABA-[ACCOUNT]", red


def test_a_dash_touched_routing_number_in_a_transport_header_stays():
    text = f"Received: from mx-{ROUTING}.example.net\nSubject: hi\n\nbody"
    red, c = detect.redact(text)
    assert "routing" not in c, (red, c)


def test_a_dash_touched_routing_number_a_fused_run_reaches_into_is_hidden_whole():
    # the SSN is fused onto 12 digits; its neighbour run reaches 19 digits leftwards, across the dash, and stops
    # inside the routing number: the two digits it left are hidden as the routing number, counted once
    text = f"Ref {ROUTING}-221234567890{SSN} end"
    red, c = detect.redact(text)
    assert not re.search(r"\d", red), red
    assert c.get("routing") == 1 and c.get("ssn") == 1, c
    assert detect.counts(detect.find_spans(text)) == c


def test_email_after_a_license_labels_chain_of_shapes_is_hidden():
    # the address's local part runs on from a chain of SSN shapes after a DL label (fuzz case 5831): each pass takes
    # one more link, the address never matched on its own, and its rest showed. It is hidden whole, counted once.
    text = "DL 12345266-35-8671-940-71-2293-394-73-0777-000-36-4275-666-92-5980Refab.cd@example.com end"
    red, c = detect.redact(text)
    assert "ab.cd" not in red and "example" not in red, red
    assert red.endswith("[EMAIL] end"), red
    assert c == detect.counts(detect.find_spans(text)), c
    assert c["email"] == 1, c


def test_ssn_tag_read_as_a_label_counts_no_second_ssn():
    # pass 1's [SSN] tag is an SSN label to the re-scan, which reads the run fused onto the next SSN shape
    # (128412032-10-1101) as an SSN; its digits are already hidden as that SSN and its number, so it counts nothing
    text = "SSN 389-18-5519 x 128412032-10-11015418 end"
    red, c = detect.redact(text)
    assert not re.search(r"\d", red.replace("SSN", "")), red
    assert c == detect.counts(detect.find_spans(text)) == {"ssn": 2, "long-number": 2}, c


@pytest.mark.parametrize("text, want, counted", [
    # a neighbour another value hides doesn't block a split SSN: a license, a card, another split SSN, a dashed SSN
    (f"DL 1234567 {_SA} {_SG} {_SS} DL 7654321", "DL [DRIVERS-LICENSE] [SSN] DL [DRIVERS-LICENSE]",
     {"drivers-license": 2, "ssn": 1}),
    (f"Acct 4111 1111 1111 1111 {_SA} {_SG} {_SS}", "Acct [CARD-last4:1111] [SSN]", {"card": 1, "ssn": 1}),
    (f"{_SA} {_SG} {_SS} {_SA} {_SG} {_SS}", "[SSN] [SSN]", {"ssn": 2}),
    (f"{_SA} {_SG} {_SS}-{SSN}", "[SSN]-[SSN]", {"ssn": 2}),
    # nor does a token holding other characters: a date, a time
    (f"Date 2030-01-05 {_SA} {_SG} {_SS}", "Date 2030-01-05 [SSN]", {"ssn": 1}),
    (f"Time 12:34:56 {_SA} {_SG} {_SS}", "Time 12:34:56 [SSN]", {"ssn": 1}),
])
def test_a_split_ssn_beside_a_hidden_value_or_a_date_is_hidden(text, want, counted):
    red = _split_hidden_and_agree(text, counted)
    assert red == want, red


@pytest.mark.parametrize("text, want", [
    ("DL 1234567 DL 7654321", {"drivers-license": 2}),
    ("EIN 12 3456789 EIN 98 7654321", {"ein": 2}),
    ("Acct 4111111111111111 Acct 9876543210", {"card": 1, "account": 1}),
])
def test_two_labelled_values_survive_the_re_scan(text, want):
    # redact's re-scans of its own output must not merge, drop or recount two distinct labelled values
    _split_hidden_and_agree(text, want)


# ---------------------------------------------------------------- card security codes (held, like a PIN)
@pytest.mark.parametrize("text, want, counted", [
    ("CVV: 123", "CVV: [SECRET]", {"card-code": 1}),
    ("cvv 123", "cvv [SECRET]", {"card-code": 1}),
    ("CVC2: 456", "CVC2: [SECRET]", {"card-code": 1}),
    ("Card CID 1234", "Card CID [SECRET]", {"card-code": 1}),  # CID, CSC and a bare security code need a card cue
    ("Amex security code 1234", "Amex security code [SECRET]", {"card-code": 1}),
    ("Card security code: 123", "Card security code: [SECRET]", {"card-code": 1}),
    ("Exp 12/30 CSC 123", "Exp 12/30 CSC [SECRET]", {"card-code": 1}),
    (f"{CARD} CSC 123", "[CARD-last4:1111] CSC [SECRET]", {"card": 1, "card-code": 1}),  # a card number is a cue
    ("Discover card CID 1234", "Discover card CID [SECRET]", {"card-code": 1}),
    ("PAN on file, CSC 123", "PAN on file, CSC [SECRET]", {"card-code": 1}),
    ("Security code (3 digits on back): 123", "Security code (3 digits on back): [SECRET]", {"card-code": 1}),
    # up to two filler words between the label and the code
    ("CVV code: 123", "CVV code: [SECRET]", {"card-code": 1}),
    ("CVV Code 123", "CVV Code [SECRET]", {"card-code": 1}),
    ("cvv value 123", "cvv value [SECRET]", {"card-code": 1}),
    ("CVV number is 123", "CVV number is [SECRET]", {"card-code": 1}),
    ("CVV #: 123", "CVV #: [SECRET]", {"card-code": 1}),
    ("CVV(123)", "CVV([SECRET])", {"card-code": 1}),
    ("CVV/CVC: 123", "CVV/CVC: [SECRET]", {"card-code": 1}),
    # a table: the 3 or 4 digit cell under a card-only label on a header row (no digit, three cells or more split by
    # a tab or 2+ spaces), its columns overlapping the label's give or take 3; two or more there are each hidden
    ("Name   CVV   Exp\nJ Doe  123   12/30", "Name   CVV   Exp\nJ Doe  [SECRET]   12/30", {"card-code": 1}),
    ("Name   CID   Exp\nJ Doe  1234  12/30", "Name   CID   Exp\nJ Doe  [SECRET]  12/30", {"card-code": 1}),
    ("Visa    CVV    Exp\n\n  x    123", "Visa    CVV    Exp\n\n  x    [SECRET]", {"card-code": 1}),
    ("Name\tCVV2/CVC2\tExp\nJ Doe\t123\t12/30", "Name\tCVV2/CVC2\tExp\nJ Doe\t[SECRET]\t12/30", {"card-code": 1}),
    ("Name   Card CVV   Exp\nJ Doe  123        12/30", "Name   Card CVV   Exp\nJ Doe  [SECRET]        12/30",
     {"card-code": 1}),
    ("Name   CVV   Exp\nJ Doe  123 456  12/30", "Name   CVV   Exp\nJ Doe  [SECRET] [SECRET]  12/30", {"card-code": 2}),
    # a pipe table, a rule line, a page number in the header, two cells, single spaces, a card on the row
    ("| Name | CVV | Exp |\n| J Doe | 123 | 12/30 |", "| Name | CVV | Exp |\n| J Doe | [SECRET] | 12/30 |",
     {"card-code": 1}),
    ("| Name | CVV | Exp |\n|------|-----|-----|\n| J Doe | 123 | 12/30 |",
     "| Name | CVV | Exp |\n|------|-----|-----|\n| J Doe | [SECRET] | 12/30 |", {"card-code": 1}),
    ("Name   CVV   Exp     Page 2\nJ Doe  123   12/30", "Name   CVV   Exp     Page 2\nJ Doe  [SECRET]   12/30",
     {"card-code": 1}),
    ("Name   CVV   Exp 2\nJ Doe  123   12/30", "Name   CVV   Exp 2\nJ Doe  [SECRET]   12/30", {"card-code": 1}),
    ("Visa    CVV\nVisa    123", "Visa    CVV\nVisa    [SECRET]", {"card-code": 1}),
    ("Cardholder   CVV\nJ Doe   123", "Cardholder   CVV\nJ Doe   [SECRET]", {"card-code": 1}),
    ("Visa    CVV\n\n  x    123", "Visa    CVV\n\n  x    [SECRET]", {"card-code": 1}),
    ("Visa    CVV\n123   12/30", "Visa    CVV\n[SECRET]   12/30", {"card-code": 1}),
    ("Name CVV Exp\nJ Doe 123 12/30", "Name CVV Exp\nJ Doe [SECRET] 12/30", {"card-code": 1}),
    (f"Card  CVV\n{CARD}   123", "Card  CVV\n[CARD-last4:1111]   [SECRET]", {"card": 1, "card-code": 1}),
    # a card on the row: each token on it outside the card is a code, whatever its column
    (f"Card CVV\n{CARD} 123", "Card CVV\n[CARD-last4:1111] [SECRET]", {"card": 1, "card-code": 1}),
    (f"Card number  CVV\n{CARD_SPACED}  123", "Card number  CVV\n[CARD-last4:1111]  [SECRET]",
     {"card": 1, "card-code": 1}),
    # ...but not under a label whose line holds its own code (fuzz case 19270)
    (f"CVV2/CVC2 0514\nx) {CARD}, .) Ref 0941 - 5013", "CVV2/CVC2 [SECRET]\nx) [CARD-last4:1111], .) Ref 0941 - 5013",
     {"card": 1, "card-code": 1}),
    # a code on the line after its label, beside other figures (round 15's reading, kept)
    ("Name    CVV\nJohn    123    456", "Name    CVV\nJohn    [SECRET]    456", {"card-code": 1}),
    ("Visa card    CVV\n123    7", "Visa card    CVV\n[SECRET]    7", {"card-code": 1}),
    ("Card ending 1111    CVV\n123    $45.00", "Card ending 1111    CVV\n[SECRET]    $45.00", {"card-code": 1}),
    ("Card holder  CID\n1234   99", "Card holder  CID\n[SECRET]   99", {"card-code": 1}),
    ("Receipt\nVisa CVV\nAuth 1234", "Receipt\nVisa CVV\nAuth [SECRET]", {"card-code": 1}),
    # accepted false positives, pinned: figures under a CVV header with no digit are taken as codes
    ("Total    CVV\n 100    200", "Total    CVV\n [SECRET]    [SECRET]", {"card-code": 2}),
    ("Name CVV Exp\nJ Doe 123 456 789", "Name CVV Exp\nJ Doe [SECRET] [SECRET] 789", {"card-code": 2}),
    ("verification code 1234 for your credit card", "verification code [SECRET] for your credit card",
     {"card-code": 1}),
    ("CAV2 123", "CAV2 [SECRET]", {"card-code": 1}),
    ("CVV2/CVC2 123", "CVV2/CVC2 [SECRET]", {"card-code": 1}),
    ("Card verification value: 1234", "Card verification value: [SECRET]", {"card-code": 1}),
    ("CVV is 123.", "CVV is [SECRET].", {"card-code": 1}),
    ("CVV\n123", "CVV\n[SECRET]", {"card-code": 1}),
    ("Visa verification code 123", "Visa verification code [SECRET]", {"card-code": 1}),
    (f"Card {CARD_SPACED} exp 12/30 cvv 123", "Card [CARD-last4:1111] exp 12/30 cvv [SECRET]",
     {"card": 1, "card-code": 1}),
    (f"Card {CARD} CVV 123, CVC 1234", "Card [CARD-last4:1111] CVV [SECRET], CVC [SECRET]",
     {"card": 1, "card-code": 2}),
    ("PIN 1234 CVV 123", "[SECRET] CVV [SECRET]", {"pin": 1, "card-code": 1}),
    # glued to the label: the whole run hidden, so CVV2123 shows none of its digits (CVV2 and 123, or CVV and 2123)
    ("CVV123", "CVV[SECRET]", {"card-code": 1}),
    ("cvc1234", "cvc[SECRET]", {"card-code": 1}),
    ("CVV2123", "CVV[SECRET]", {"card-code": 1}),
    ("CVC21234", "CVC[SECRET]", {"card-code": 1}),
    ("CAV2123", "CAV2[SECRET]", {"card-code": 1}),
    ("CVV2:123", "CVV2:[SECRET]", {"card-code": 1}),
    ("CVV123.", "CVV[SECRET].", {"card-code": 1}),
    ("Card CID1234", "Card CID[SECRET]", {"card-code": 1}),
    # split by single spaces
    ("CVV: 1 2 3", "CVV: [SECRET]", {"card-code": 1}),
    ("CVC 1 2 3 4", "CVC [SECRET]", {"card-code": 1}),
    ("CVV2 1 2 3", "CVV2 [SECRET]", {"card-code": 1}),
    ("Card security code: 1 2 3", "Card security code: [SECRET]", {"card-code": 1}),
    ("Visa CSC 1 2 3", "Visa CSC [SECRET]", {"card-code": 1}),
    # split any way, 3 or 4 digits in all: none of it shows
    ("CVV: 123 4", "CVV: [SECRET]", {"card-code": 1}),
    ("CVV: 1-2-3", "CVV: [SECRET]", {"card-code": 1}),
    ("CVV: 1  2  3", "CVV: [SECRET]", {"card-code": 1}),
    ("CVV: 1  2 3", "CVV: [SECRET]", {"card-code": 1}),
    ("CVV 1\u00a02\u00a03", "CVV [SECRET]", {"card-code": 1}),
    ("CVV 1\t2\t3", "CVV [SECRET]", {"card-code": 1}),
    ("CVV 12 3", "CVV [SECRET]", {"card-code": 1}),
    ("CVV 1 23", "CVV [SECRET]", {"card-code": 1}),
    ("CVV 12 34", "CVV [SECRET]", {"card-code": 1}),
    ("CVV1 2 3", "CVV[SECRET]", {"card-code": 1}),
    ("CVV2 12 3", "CVV2 [SECRET]", {"card-code": 1}),
    ("Card CID 12 34", "Card CID [SECRET]", {"card-code": 1}),
    ("CVV 123 4 items", "CVV [SECRET] items", {"card-code": 1}),
    (f"Card {CARD} CVV 4 8 2", "Card [CARD-last4:1111] CVV [SECRET]", {"card": 1, "card-code": 1}),
])
def test_labelled_card_security_code_is_hidden_and_held(text, want, counted):
    red, c = detect.redact(text)
    assert red == want, red
    assert c == counted == detect.counts(detect.find_spans(text)), (c, counted)
    assert detect.has_credentials(c)


@pytest.mark.parametrize("text", [
    "Your verification code is 1234",  # a sign-in code with no card word near: not a card code
    "Sign-in verification code: 482913",
    "CID 123456",  # a customer ID: more than 4 digits
    "CID 12",
    "Acid 123", "CIDR 123", "Ascvv 123",  # the label inside a word
    # glued: a longer run, a letter, digit or underscore after it, a decimal or a date, a 5-digit run that isn't
    # CVV2 or CVC2 and a 4-digit code, and CID or CSC with no card cue
    "CVV1234567", "CVV123456", "CVV31234", "CVV123A", "CVV123_4", "CVV123.45", "CVV123/30", "CAV212345", "CID1234",
    "Invoice CSC2030 total", "CVVX123",
    # split by spaces: too few or too many digits, a gap of two spaces, a decimal or date, no card cue
    "CVV 1 2", "CVV 1 2 3 4 5", "CVV 12 34 5", "CVV 12 3a", "CVV 12 3.50", "CVV 12-30", "CVV 12-3", "CVV 1 2 3.5",
    "CVV 1 2 3/30", "CSC 1 2 3", "CSC 12 3", "Gate security code 1 2 3 4",
    "Your verification code 1 2 3 4",
    "CVV 123.45", "CVV 12/30", "CSC 123-4567", "CVV 1,234",  # a decimal, a date, a dashed number, a thousands figure
    "Security 1234", "Verification 123",
    # CID, CSC and a bare security or verification code with no card cue near
    "Caller CID 5551", "CID 1234 caller", "Invoice CSC 2030 total", "CSC 123 Corp invoice", "Gate security code 1234",
    "Alarm security code: 4821", "Gate security code (front door): 1234", "debit 123 CSC 123", "pan CSC 123",
    "Caller  CID\nJ Doe   1234",
    # a verification code needs the cue in its own sentence, and "expires in" is a sign-in code's lifetime
    "Discover new ways. Your verification code 1234",
    "Verification code: 123 expires in 10 min. Credit your account",
    "Your verification code is 1234. Do not share. Add card to wallet",
    "Your card. Verification code 123",
    "Name   CVV\nJ Doe  x          123",  # a cell outside the label's columns
    # a label's line that isn't a header for the figures below it: prose with a digit, a figure off the label's
    # columns, cells too short to be a code, a pipe table's row holding the word
    "Please enter your CVV below\n  x  123",
    "Please enter your CVV below",
    "Item   CVV\nwidget   12   9",
    "| Item | Qty | Price |\n| CVV cable | 123 | 4.99 |",
])
def test_card_security_code_false_positives_stay(text):
    red, c = detect.redact(text)
    assert "card-code" not in c and "card-code" not in detect.counts(detect.find_spans(text)), (text, c)


# Round 15's card-code behaviour (887ad68), pinned: each table, label and next-line shape the reviews raised, with
# the spans 887ad68 hid as card-code (computed from that commit's detect.py) and today's output. Every character it
# hid stays hidden (_card_codes takes the union with its table rule, _card_codes_r15_table). Accepted false
# positives among them, hidden and held as in round 15: Total CVV 5 items over a figure, Total    CVV over two,
# and a figure after a card on the line below a CVV mention (Note CVV not stored).
@pytest.mark.parametrize("text, want, counted, r15", [
    ('Name CVV Exp Page 2\n  Bob 456 12/30',
     'Name CVV Exp Page 2\n  Bob [SECRET] 12/30', {'card-code': 1}, [(26, 29)]),
    ('Name   CVV   Exp\nJ Doe  123   12/30',
     'Name   CVV   Exp\nJ Doe  [SECRET]   12/30', {'card-code': 1}, [(24, 27)]),
    ('Name   CID   Exp\nJ Doe  1234  12/30',
     'Name   CID   Exp\nJ Doe  [SECRET]  12/30', {'card-code': 1}, [(24, 28)]),
    ('Visa    CVV\n\n  x    123',
     'Visa    CVV\n\n  x    [SECRET]', {'card-code': 1}, [(20, 23)]),
    ('Name CVV Exp\nJ Doe 123 456 789',
     'Name CVV Exp\nJ Doe [SECRET] [SECRET] 789', {'card-code': 2}, [(19, 22), (23, 26)]),
    ('Total CVV 5 items\n 100  200',
     'Total CVV 5 items\n [SECRET]  [SECRET]', {'card-code': 2}, [(19, 22), (24, 27)]),
    ('Total CVV 5 items\nAmount 123',
     'Total CVV 5 items\nAmount [SECRET]', {'card-code': 1}, [(25, 28)]),
    ('Total    CVV\n 100    200',
     'Total    CVV\n [SECRET]    [SECRET]', {'card-code': 2}, [(14, 17)]),
    ('Name    CVV\nJohn    123    456',
     'Name    CVV\nJohn    [SECRET]    456', {'card-code': 1}, [(20, 23)]),
    ('Visa card    CVV\n123    7',
     'Visa card    CVV\n[SECRET]    7', {'card-code': 1}, [(17, 20)]),
    ('Card ending 1111    CVV\n123    $45.00',
     'Card ending 1111    CVV\n[SECRET]    $45.00', {'card-code': 1}, [(24, 27)]),
    ('Card holder  CID\n1234   99',
     'Card holder  CID\n[SECRET]   99', {'card-code': 1}, [(17, 21)]),
    ('Receipt\nVisa CVV\nAuth 1234',
     'Receipt\nVisa CVV\nAuth [SECRET]', {'card-code': 1}, [(22, 26)]),
    ('Visa    CVV\nVisa    123',
     'Visa    CVV\nVisa    [SECRET]', {'card-code': 1}, [(20, 23)]),
    ('Cardholder   CVV\nJ Doe   123',
     'Cardholder   CVV\nJ Doe   [SECRET]', {'card-code': 1}, [(25, 28)]),
    ('Card  CVV\n4111111111111111   123',
     'Card  CVV\n[CARD-last4:1111]   [SECRET]', {'card': 1, 'card-code': 1}, []),
    ('Card CVV\n4111111111111111 123',
     'Card CVV\n[CARD-last4:1111] [SECRET]', {'card': 1, 'card-code': 1}, []),
    ('Card number  CVV\n4111 1111 1111 1111  123',
     'Card number  CVV\n[CARD-last4:1111]  [SECRET]', {'card': 1, 'card-code': 1}, []),
    ('Name   CVV   Exp     Page 2\nJ Doe  123   12/30',
     'Name   CVV   Exp     Page 2\nJ Doe  [SECRET]   12/30', {'card-code': 1}, [(35, 38)]),
    ('Name CVV Exp\nJ Doe 123 12/30',
     'Name CVV Exp\nJ Doe [SECRET] 12/30', {'card-code': 1}, [(19, 22)]),
    ('Name   CVV   Exp\nJ Doe  123 456  12/30',
     'Name   CVV   Exp\nJ Doe  [SECRET] [SECRET]  12/30', {'card-code': 2}, [(24, 27), (28, 31)]),
    ('Name\tCVV2/CVC2\tExp\nJ Doe\t123\t12/30',
     'Name\tCVV2/CVC2\tExp\nJ Doe\t[SECRET]\t12/30', {'card-code': 1}, [(25, 28)]),
    ('| Name | CVV | Exp |\n| J Doe | 123 | 12/30 |',
     '| Name | CVV | Exp |\n| J Doe | [SECRET] | 12/30 |', {'card-code': 1}, [(31, 34)]),
    ('| Card | CVV |\n|---|---|\n| 4111111111111111 | 123 |',
     '| Card | CVV |\n|---|---|\n| [CARD-last4:1111] | [SECRET] |', {'card': 1, 'card-code': 1}, []),
    ('Name   CVV   Exp\n\n\n  Bob  123  12/30',
     'Name   CVV   Exp\n\n\n  Bob  [SECRET]  12/30', {'card-code': 1}, [(26, 29)]),
    ('Visa    CVV\nVisa    123 x 5',
     'Visa    CVV\nVisa    [SECRET] x 5', {'card-code': 1}, [(20, 23)]),
    ('Visa   Qty   CVV\nVisa   5   123',
     'Visa   Qty   CVV\nVisa   5   [SECRET]', {'card-code': 1}, [(28, 31)]),
    ('Name   CVV   Exp\nBob   123   456',
     'Name   CVV   Exp\nBob   [SECRET]   [SECRET]', {'card-code': 2}, [(23, 26), (29, 32)]),
    ('Please verify CVV\nCard 123 5 items',
     'Please verify CVV\nCard 123 5 items', {}, []),
    ('Cardholder CVV Expiry\nBob 123 12/30',
     'Cardholder CVV Expiry\nBob 123 12/30', {}, []),
    ('Card Name   Billing   CVV\nBob  Main  123',
     'Card Name   Billing   CVV\nBob  Main  123', {}, []),
    ('CVV\n123',
     'CVV\n[SECRET]', {'card-code': 1}, [(4, 7)]),
    ('Visa    CVV\n123   12/30',
     'Visa    CVV\n[SECRET]   12/30', {'card-code': 1}, [(12, 15)]),
    ('CVV: 123',
     'CVV: [SECRET]', {'card-code': 1}, [(5, 8)]),
    ('CVV2/CVC2 0514\nx) 4111111111111111, .) Ref 0941 - 5013',
     'CVV2/CVC2 [SECRET]\nx) [CARD-last4:1111], .) Ref 0941 - 5013', {'card': 1, 'card-code': 1}, [(10, 14)]),
    ('Note CVV not stored\nVisa 4111111111111111 auth 4821',
     'Note CVV not stored\nVisa [CARD-last4:1111] auth [SECRET]', {'card': 1, 'card-code': 1}, []),
    ('Item   CVV\nwidget   12   9',
     'Item   CVV\nwidget   12   9', {}, []),
    ('Please enter your CVV below\n  x  123',
     'Please enter your CVV below\n  x  123', {}, []),
    ('Caller  CID\nJ Doe   1234',
     'Caller  CID\nJ Doe   1234', {}, []),
    ('| Item | Qty | Price |\n| CVV cable | 123 | 4.99 |',
     '| Item | Qty | Price |\n| CVV cable | 123 | 4.99 |', {}, []),
])
def test_card_codes_hide_at_least_what_round_15_hid(text, want, counted, r15):
    red, c = detect.redact(text)
    spans = detect.find_spans(text)
    assert red == want, red
    assert c == counted == detect.counts(spans), (c, counted)
    codes = {k for s, e, kind, _ in spans if kind == "card-code" for k in range(s, e)}
    assert all(k in codes for s, e in r15 for k in range(s, e)), (text, r15, red)
    assert detect.has_credentials(c) == bool(counted.get("card-code"))


def test_card_security_code_inside_another_span_is_not_counted_twice():
    # the code's digits start an e-mail address: hidden as the address, counted once, not held
    text = "cvv 123@example.com"
    red, c = detect.redact(text)
    assert red == "cvv [EMAIL]" and c == {"email": 1} == detect.counts(detect.find_spans(text))


def test_scan_holds_a_card_with_its_security_code(rec, capsys):
    drop(rec, "card.txt", f"Card {CARD_SPACED} exp 12/30 cvv 123\n")
    assert run(["scan"]) == 0
    out = capsys.readouterr().out
    assert "HELD card.txt" in out and "card-code 1" in out and "cvv 123" not in out
    assert (rec / INBOX / ".held" / "card.txt").exists()


# ---------------------------------------------------------------- IBANs (ISO 13616, mod-97), hidden whole
# Published documentation examples (the IBAN registry's and banks' own), not real accounts.
IBAN_GB, IBAN_DE, IBAN_FR, IBAN_NL = ("GB82WEST12345698765432", "DE89370400440532013000",
                                      "FR1420041010050500013M02606", "NL91ABNA0417164300")


def _iban_groups(iban, sep=" "):
    return sep.join(iban[i:i + 4] for i in range(0, len(iban), 4))


@pytest.mark.parametrize("text, want", [
    (f"IBAN {_iban_groups(IBAN_GB)}", "IBAN [IBAN]"),
    ("NO9386011117947", "[IBAN]"),  # synthetic, the shortest country length (15), a last group of 3
    (_iban_groups("NO9386011117947"), "[IBAN]"),
    (f"SSN {SSN.replace('-', ' ')} IBAN {IBAN_GB}", "SSN [SSN] IBAN [IBAN]"),
    (IBAN_GB, "[IBAN]"),
    (f"Pay to {IBAN_DE} by Friday", "Pay to [IBAN] by Friday"),
    (_iban_groups(IBAN_DE), "[IBAN]"),
    (IBAN_FR, "[IBAN]"),
    (_iban_groups(IBAN_FR), "[IBAN]"),  # its letter M in the middle of the digits
    (IBAN_NL, "[IBAN]"),
    (f"IBAN: {_iban_groups(IBAN_NL)}, BIC ABNANL2A", "IBAN: [IBAN], BIC ABNANL2A"),
    (_iban_groups(IBAN_GB, "-"), "[IBAN]"),
    (_iban_groups(IBAN_GB, " "), "[IBAN]"),
    (f"iban: {IBAN_GB.lower()}", "iban: [IBAN]"),  # lower case right after an IBAN label
    (f"IBAN {_iban_groups(IBAN_DE.lower())}", "IBAN [IBAN]"),
    (f"({IBAN_GB})", "([IBAN])"),
    (f"Acct {IBAN_GB}", "Acct [IBAN]"),  # an account label: the IBAN, not an account tag with its last four
    (f"Policy {IBAN_NL}", "Policy [IBAN]"),  # a member-id span over the same characters goes too
    (f"{_iban_groups(IBAN_DE)} 1234 end", "[IBAN] 1234 end"),  # a group past the country's length is no part of it
    (f"IBAN {IBAN_GB}\nIBAN {IBAN_DE}", "IBAN [IBAN]\nIBAN [IBAN]"),
    # after a label, a gap inside the country code and check digits too, bounded, one line break at most
    (f"IBAN: {IBAN_GB[:2]}  {IBAN_GB[2:4]}\n{IBAN_GB[4:]}", "IBAN: [IBAN]"),
    (f"IBAN: {IBAN_GB[:2]} {IBAN_GB[2:]}", "IBAN: [IBAN]"),
    (f"IBAN    {IBAN_DE[:2]}\n  {IBAN_DE[2:4]} {IBAN_DE[4:]}", "IBAN    [IBAN]"),
])
def test_iban_is_hidden_whole(text, want):
    n = want.count("[IBAN]")
    red = _split_hidden_and_agree(text, {"iban": n, **({"ssn": 1} if "[SSN]" in want else {})})
    assert red == want, red
    for iban in (IBAN_GB, IBAN_DE, IBAN_FR, IBAN_NL):
        assert iban[:4] not in red and iban[:4].lower() not in red


@pytest.mark.parametrize("iban", [IBAN_GB, IBAN_DE, IBAN_FR, IBAN_NL])
def test_iban_checksum(iban):
    assert detect.iban_ok(iban) and detect.iban_ok(iban.lower())
    k = len(iban) - 2  # a digit near the end: change it and mod-97 fails
    for d in "0123456789":
        if d != iban[k]:
            assert not detect.iban_ok(iban[:k] + d + iban[k + 1:]), d
    assert not detect.iban_ok(iban[:4] + iban[5:])  # one character short of the country's length
    assert not detect.iban_ok(iban + "0")


def _bad_digit(iban):
    k = len(iban) - 2
    return iban[:k] + str((int(iban[k]) + 1) % 10) + iban[k + 1:]


@pytest.mark.parametrize("text", [
    "GB82", "Ref GB82 total", "DE12 ABCD",  # a word, or too short
    "AB12CDEF3456",  # a product code
    "SKU XY12 3456 7890 1234 5678",  # no such country
    _bad_digit(IBAN_GB), _iban_groups(_bad_digit(IBAN_DE)), _bad_digit(IBAN_FR), _iban_groups(_bad_digit(IBAN_NL)),
    IBAN_GB.lower(), _iban_groups(IBAN_DE.lower()),  # lower case with no IBAN label
    IBAN_GB + "7", IBAN_NL[:-1],  # one longer or shorter than the country's length
    "x" + IBAN_GB, IBAN_GB + "x",  # inside a longer word
    f"Ref {IBAN_GB[:2]} {IBAN_GB[2:]}",  # a gap inside its first four with no IBAN label
    f"IBAN: {IBAN_GB[:2]}\n\n{IBAN_GB[2:]}",  # a blank line inside it
    "NO0000000000040", "NO0100000000022", "NO9900000000004",  # mod-97 passes, but check digits 00, 01 and 99 can't be
])
def test_iban_false_positives_stay(text):
    red, c = detect.redact(text)
    assert "iban" not in c and "iban" not in detect.counts(detect.find_spans(text)), (text, red, c)


def test_iban_digits_still_hidden_where_it_fails():
    # a failing IBAN keeps the round-5 behaviour: its long digit run is hidden as a number
    red, c = detect.redact(_bad_digit(IBAN_GB))
    assert red == "GB82WEST[NUMBER]" and c == {"long-number": 1}


def test_iban_beside_other_values_counts_each_once():
    text = f"SSN {SSN} IBAN {IBAN_GB} Card {CARD} Acct {ACCOUNT}"
    red, c = detect.redact(text)
    spans = detect.find_spans(text)
    assert c == detect.counts(spans)
    assert c["iban"] == 1 and c["ssn"] == 1 and c["card"] == 1 and c["account"] == 1, c
    assert "IBAN [IBAN] Card" in red


def test_iban_a_span_crossing_it_keeps_and_the_rest_is_hidden():
    # an e-mail address runs on from the IBAN's last group: the address keeps its span, the groups before it are
    # hidden, the IBAN counted once
    text = _iban_groups(IBAN_GB) + "@example.com"
    red = _split_hidden_and_agree(text, {"iban": 1, "long-number": 1, "email": 1})
    assert not re.search(r"\d", red) and "GB82" not in red and "WEST" not in red, red
    assert detect.counts(detect.find_spans(text))["iban"] == 1


def test_iban_inside_held_value_stays_held():
    # the password's span hides it whole and keeps its tag; the IBAN is still counted, once, riding on that span
    text = f"password: {IBAN_GB}"
    red, c = detect.redact(text)
    assert red == "[SECRET]" and c == {"password": 1, "iban": 1} == detect.counts(detect.find_spans(text))
    assert detect.has_credentials(c)


def test_iban_find_spans_covers_it_with_one_span():
    text = f"Pay {_iban_groups(IBAN_FR)} now"
    spans = detect.find_spans(text)
    assert [(s, e, k, t) for s, e, k, t in spans] == [(4, 4 + len(_iban_groups(IBAN_FR)), "iban", "[IBAN]")]


# ---------------------------------------------------------------- IBANs: more separators, labels, glue, a line break
@pytest.mark.parametrize("sep", ["\t", ".", "/", " ", " "])
def test_iban_other_separators(sep):
    for iban in (IBAN_GB, IBAN_FR, "NO9386011117947"):
        text = f"Pay {_iban_groups(iban, sep)} now"
        red = _split_hidden_and_agree(text, {"iban": 1})
        assert red == "Pay [IBAN] now", red


@pytest.mark.parametrize("text, want", [
    (f"IBAN number: {IBAN_GB.lower()}", "IBAN number: [IBAN]"),
    (f"IBAN no.: {IBAN_GB}", "IBAN no.: [IBAN]"),
    (f"IBAN (EUR): {_iban_groups(IBAN_DE.lower())}", "IBAN (EUR): [IBAN]"),
    (f"IBAN {IBAN_DE}x", "IBAN [IBAN]x"),  # glued to a trailing letter, after a label
    (f"IBAN {_iban_groups(IBAN_GB)}x", "IBAN [IBAN]x"),
    (f"IBAN: Ref{IBAN_DE}", "IBAN: Ref[IBAN]"),  # glued to a leading letter, after a label
    (f"IBAN {_iban_groups(IBAN_GB)[:14]}\n{_iban_groups(IBAN_GB)[15:]} end", "IBAN [IBAN] end"),  # one line break
    (f"{_iban_groups(IBAN_DE)[:9]}  \n  {_iban_groups(IBAN_DE)[10:]}", "[IBAN]"),
    (f"IBAN {_iban_groups(IBAN_FR, '.')[:19]}\r\n{_iban_groups(IBAN_FR, '.')[20:]}.", "IBAN [IBAN]."),
])
def test_iban_after_a_label_glued_or_wrapped(text, want):
    red = _split_hidden_and_agree(text, {"iban": 1})
    assert red == want, red


@pytest.mark.parametrize("text", [
    # glued to a letter with no label: no IBAN (a long number hides its digits)
    f"Ref{IBAN_DE}", f"{IBAN_DE}x", f"x{_iban_groups(IBAN_GB)}",
    f"IBAN is on the back page of the form {IBAN_GB.lower()}",  # the label too far before it
    f"IBAN\n{IBAN_GB.lower()}",  # the label on another line
    f"IBAN {IBAN_DE}5", f"IBAN 5{IBAN_DE}",  # a digit glued to it, even after a label
    f"{_iban_groups(IBAN_GB)[:9]}\n{_iban_groups(IBAN_GB)[10:14]}\n{_iban_groups(IBAN_GB)[15:]}",  # two line breaks
    f"{_iban_groups(IBAN_GB)[:9]}\n\n{_iban_groups(IBAN_GB)[10:]}",  # a blank line between
    "Version 1.2.3.4 AB12.CDEF.3456", "Total 12.34/56.78 on 01/02/2030", "Ref GB82.12.34", "DE12/ABCD/2030",
    "Tab\tGB82\tWEST\tTotal", "SKU AB12.CDEF.3456.7890.1234.56",
])
def test_iban_new_shapes_false_positives_stay(text):
    red, c = detect.redact(text)
    assert "iban" not in c and "iban" not in detect.counts(detect.find_spans(text)), (text, red, c)


# ---------------------------------------------------------------- IBANs with no label: mixed gaps, one line break
_NO_SYN = "NO9386011117947"  # synthetic, passes mod-97


@pytest.mark.parametrize("text, want", [
    ("GB82 WEST-1234 5698.7654 32", "[IBAN]"),  # mixed separators
    ("GB82.WEST/1234.5698.7654.32", "[IBAN]"),
    ("Pay GB82 - WEST 1234/5698 7654 32 now", "Pay [IBAN] now"),  # a gap of several separators
    ("GB82  WEST  1234  5698  7654  32", "[IBAN]"),  # column gaps
    ("DE89 3704 0044  0532 0130 00", "[IBAN]"),  # one column gap among single spaces
    ("Total due\tGB82\tWEST\t\t1234\t5698   7654\t32\n", "Total due\t[IBAN]\n"),
    (f"{_iban_groups(IBAN_FR, '   ')}", "[IBAN]"),
    ("GB82WEST1234\n5698765432", "[IBAN]"),  # compact, broken across one line break
    (f"Pay to {IBAN_DE[:9]}  \r\n  {IBAN_DE[9:]} by Friday", "Pay to [IBAN] by Friday"),
    (f"{_NO_SYN[:4]}\n{_NO_SYN[4:]}", "[IBAN]"),  # broken right after its first four
    ("GB82 WEST 12\n34 5698 7654 32", "[IBAN]"),  # grouped, broken once mid-group
    ("GB82-WEST-1\n234-5698-7654-32 end", "[IBAN] end"),
    ("GB82 WEST-1234 5698.7654 32, BIC WESTGB2L", "[IBAN], BIC WESTGB2L"),
    ("(GB82  WEST  1234  5698  7654  32)", "([IBAN])"),
    ("GB82 WEST-1234 5698.7654 32\nGB82WEST1234\n5698765432", "[IBAN]\n[IBAN]"),
    # an amount or digit group after it on its line: it ends at its country's length
    ("Bank GB82 WEST-1234 5698.7654 32 250.00", "Bank [IBAN] 250.00"),
    ("GB82 WEST-1234 5698.7654 32  250.00", "[IBAN]  250.00"),
    ("GB82 WEST-1234 5698.7654 32 1234", "[IBAN] 1234"),
])
def test_iban_mixed_gaps_or_one_break_with_no_label(text, want):
    red = _split_hidden_and_agree(text, {"iban": want.count("[IBAN]")})
    assert red == want, red
    for iban in (IBAN_GB, IBAN_DE, IBAN_FR, _NO_SYN):
        assert iban[:4] not in red, red


def test_iban_mixed_beside_a_strict_one_and_other_values():
    text = f"IBAN {IBAN_DE} or GB82 WEST-1234 5698.7654 32, SSN {SSN}"
    red, c = detect.redact(text)
    assert c == detect.counts(detect.find_spans(text)) and c["iban"] == 2 and c["ssn"] == 1, (red, c)
    assert red == "IBAN [IBAN] or [IBAN], SSN [SSN]", red


@pytest.mark.parametrize("text", [
    "DE 12 items", "DE12 items in stock", "GB82 WEST", "Row DE12  3456  7890  1234",  # a word, too short
    "GB82 WEST-1234 5698.7654 33",  # mod-97 fails
    "GB82 WEST-1234 5698.7654 32x", "xGB82 WEST-1234 5698.7654 32", "5GB82 WEST-1234 5698.7654 32",  # glued
    "gb82 west-1234 5698.7654 32", "Gb82  West  1234  5698  7654  32",  # lower case with no label
    "GB82 WEST-12345698.7654 32",  # a group of 8: groups make no sense
    "GB82WE ST12-3456 9876 5432",  # a gap inside a group
    "GB82 WEST" + " " * 17 + "1234 5698 7654 32",  # a gap longer than 16
    "GB82WEST1234\n5698\n765432",  # two line breaks
    "GB82WEST1234\n\n5698765432",  # a blank line
    "GB82 WEST-1234 -\n5698.7654 32",  # separators before the line break
    "GB 82WEST-1234 5698.7654 32",  # a gap inside its first four, no label
    "SKU XY12 3456-7890.1234 5678",  # no such country
])
def test_iban_mixed_false_positives_stay(text):
    red, c = detect.redact(text)
    assert "iban" not in c and "iban" not in detect.counts(detect.find_spans(text)), (text, red, c)


def test_scan_counts_an_iban_and_files_it(rec, capsys):
    # an IBAN is no secret material: the file is not held; scan prints the count, never the value
    drop(rec, "wire.txt", f"Wire transfer\nIBAN {_iban_groups(IBAN_GB)}\nTotal $12.50\n")
    run(["scan"])
    out = capsys.readouterr().out
    assert "iban 1" in out and "HELD" not in out, out
    assert IBAN_GB not in out and "GB82" not in out and "WEST" not in out and "5698" not in out, out
    assert not (rec / INBOX / ".held" / "wire.txt").exists()
    assert not detect.has_credentials(detect.counts(detect.find_spans(f"IBAN {IBAN_GB}")))


def test_iban_after_a_value_redact_takes_in_a_second_pass():
    # a license value takes the first shape and its dash; the second shape is only found by redact's next pass
    text = f"DL 12345273-81-6495-531-72-4086 IBAN {IBAN_GB}"
    red, c = detect.redact(text)
    spans = detect.find_spans(text)
    assert c == detect.counts(spans) and c["iban"] == 1, (red, c)
    assert red.endswith(" IBAN [IBAN]") and "4086" not in red and "6495" not in red, red
    _split_hidden_and_agree(text, c)


@pytest.mark.parametrize("text, want, counted", [
    (f"{IBAN_GB} {IBAN_DE}", "[IBAN] [IBAN]", {"iban": 2}),
    (f"{_iban_groups(IBAN_GB)}\n{_iban_groups(IBAN_NL)}", "[IBAN]\n[IBAN]", {"iban": 2}),
    (f"IBAN {IBAN_GB},{IBAN_DE}", "IBAN [IBAN],[IBAN]", {"iban": 2}),
    # an address runs over both: it keeps its span and nothing of either shows; each IBAN still counts once
    (f"{IBAN_GB}.{IBAN_NL}@example.com", "[EMAIL]", {"email": 1, "iban": 2}),
])
def test_two_ibans_side_by_side(text, want, counted):
    red = _split_hidden_and_agree(text, counted)
    assert red == want, red


def test_redact_ibans_merges_ibans_with_only_hidden_characters_between():
    # two IBANs whose spans go, with no character left showing between them (a tag sat there): one [IBAN] each
    # would have nowhere to go, so the two become one tag, and nothing between them shows
    out = list("a ") + ["[", "N", "]"] + ["[", "M", "]"] + list(" z")
    kept = [0, 1, 50, 51]  # positions in a 52-character text: "a " ... " z"
    kept_at = {0: 0, 1: 1, 50: 8, 51: 9}
    plan = [(2, 20, [], [], None), (21, 50, [], [], None)]
    got, left = detect._redact_ibans(plan, out, kept, kept_at)
    assert "".join(got) == "a [IBAN] z" and left == kept


@pytest.mark.parametrize("text, want, counted", [
    # a held span crossing it: the password keeps its value's first token, the rest of the IBAN is [IBAN]
    (f"password: {_iban_groups(IBAN_GB)}", "[SECRET] [IBAN] [NUMBER]", {"password": 1, "iban": 1, "long-number": 1}),
    (f"password: {IBAN_GB}", "[SECRET]", {"password": 1, "iban": 1}),  # hidden whole by it: counted on it
    # a PIN label just before it: the PIN's span ends before the IBAN, which is hidden whole
    (f"PIN 1234 {_iban_groups(IBAN_GB)}", "[SECRET] [IBAN]", {"pin": 1, "iban": 1}),
    # an SSN shape that runs out past its end (a span carrying a count): it keeps its span and its count
    (f"{_iban_groups(IBAN_GB, '-')}-1234", "[IBAN]-[NUMBER][SSN]", {"iban": 1, "long-number": 1, "ssn": 1}),
    # a held span and a counted SSN piece in it, both crossing it
    (f"password: {_iban_groups(IBAN_GB, '-')}-1234", "[SECRET]", {"password": 1, "ssn": 1, "iban": 1}),
])
def test_iban_crossing_spans_keep_theirs(text, want, counted):
    red = _split_hidden_and_agree(text, counted)
    assert red == want, red
    assert "GB82" not in red and "WEST" not in red



# ---------------------------------------------------------------- IBANs after a label: any gaps, no blank line
@pytest.mark.parametrize("text, want", [
    ("IBAN: DE89 3704 0044  0532 0130 00", "IBAN: [IBAN]"),  # a column gap
    ("IBAN DE89 3704 0044\n0532\n0130 00", "IBAN [IBAN]"),  # two line breaks
    ("IBAN DE8937 0400 4405 3201 3000", "IBAN [IBAN]"),  # irregular grouping
    ("IBAN: gb82  west 1234\r\n   5698 7654 32x end", "IBAN: [IBAN]x end"),
    ("IBAN no. NL91\tABNA 0417\n1643 00\nBIC ABNANL2A", "IBAN no. [IBAN]\nBIC ABNANL2A"),
    ("IBAN DE89 3704 0044 0532 0130 00 BIC COBADEFF", "IBAN [IBAN] BIC COBADEFF"),
])
def test_labelled_iban_with_any_gaps_is_hidden_whole(text, want):
    red = _split_hidden_and_agree(text, {"iban": 1})
    assert red == want, red


@pytest.mark.parametrize("text", [
    "IBAN DE89 3704 0044\n\n0532 0130 00",  # a blank line ends it
    "IBAN DE89 3704 0044\n  \n0532 0130 00",
    "IBAN DE89 3704 0044 0532 0130 001",  # a digit past its length
    "IBAN DE89 3704 0044 0532 0130 0",  # one short
    "IBAN DE89 3704 0044 " + " " * 50 + "0532 0130 00",  # a gap past 40 blanks
    # an all-digit ID with a country prefix, or a mod-97 failure: no IBAN
    "GB83WEST12345698765432", "NO9386011117948", "Order NO12345678901 shipped", "VAT DE123456789",
    "BIC DEUTDEFF500", "INV-2030-0042",
])
def test_iban_more_false_positives_stay(text):
    red, c = detect.redact(text)
    assert "iban" not in c and "iban" not in detect.counts(detect.find_spans(text)), (text, red, c)


def test_a_letter_glued_before_a_spaced_iban_hides_its_digits_as_a_compact_one():
    # no label: no IBAN, but its digit run is a long number, as for a compact one glued to a letter
    for text in ("xGB82 WEST 1234 5698 7654 32", "xGB82WEST12345698765432"):
        red, c = detect.redact(text)
        assert c == {"long-number": 1} and "1234" not in red and "5698" not in red, red


@pytest.mark.parametrize("text, counted", [
    # a value found after redact's passes that another span hid whole keeps its count, riding on that span
    ("Address: 12 Main St CVV: 123", {"address": 1, "card-code": 1}),
    ("Address: 12 Main St 4111.1111.1111.12", {"address": 1, "long-number": 1}),
    ("Address: 12 Main St 4111/1111/1111/1111", {"address": 1, "card": 1}),
    ("Address: 3600.000000.0001.GB82 WEST-1234 5698.7654 32 250.00 DL 123456789-end",
     {"address": 1, "long-number": 1, "iban": 1, "drivers-license": 1}),
])
def test_value_hidden_inside_another_span_keeps_its_count(text, counted):
    red, c = detect.redact(text)
    assert c == counted and detect.counts(detect.find_spans(text)) == c, (red, c)
    assert not re.search(r"\d", red), red
    assert detect.has_credentials(c) == ("card-code" in counted)


def test_code_inside_an_address_holds_and_fields_names_both_kinds():
    spans = detect.find_spans("Address: 12 Main St CVV: 123")
    carriers = [t for _, _, _, t in spans if isinstance(getattr(t, "extra", None), tuple)]
    assert len(carriers) == 1 and carriers[0].extra == ("card-code",)
    key = fields.drop_key(0, (spans[0][0], spans[0][1]), spans)
    assert key[1] == ("address", "card-code"), key
    dropped, seen = Counter(), set()
    fields.count_drop(dropped, seen, *key)
    assert dropped == Counter({"address": 1, "card-code": 1})
