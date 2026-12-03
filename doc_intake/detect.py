"""Sensitive-value detectors and redaction for document intake. Stdlib only.

Every detector reports spans (start, end, kind, tag); callers report counts per kind, never the values.
Checksums cut false positives: card numbers must pass Luhn and a known issuer prefix, routing numbers the
ABA 3-7-1 checksum and a Federal Reserve prefix. Context detectors (account, DOB, passport, driver's license,
member and employee IDs, contract and deal numbers) need their keyword shortly before the value. Vehicle
identification numbers (VINs) are 17 characters without I, O or Q, with at least one letter and one digit, and must pass the
check digit in position 9 (49 CFR 565.15); after a "VIN" label any VIN-shaped token counts (an OCR misread).

Phone numbers are US formats with separators or parentheses (bare digit runs only after a Phone/Tel/Mobile/Cell
label); street addresses are the line after an "Address:" or "Street:" label, or number + street + suffix followed
by a town and state. Redaction is pattern-based and can miss things: names are not detected, other address and
phone layouts slip through, and OCR errors can break a number so no pattern matches it.
"""
import bisect
import re
from collections import Counter

# Kinds that make a file secret material: it is held, never extracted.
HOLD_KINDS = ("private-key", "api-key", "2fa", "password", "pin", "card-code", "secret")

_MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?"
DATE_PAT = (r"(?:\d{1,2}[/-]\d{1,2}[/-](?:\d{4}|\d{2})|\d{4}-\d{1,2}-\d{1,2}"
            r"|(?i:" + _MONTH + r")\s+\d{1,2},?\s+\d{4}|\d{1,2}\s+(?i:" + _MONTH + r")\s+\d{4})")

# ---------------------------------------------------------------- credentials (held)
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
                          r"(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)?")
_API_KEY = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{20,}"
                      r"|sk_(?:live|test)_[A-Za-z0-9]{16,}|xox[abposr]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}"
                      r"|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,})")
_OTP = re.compile(r"otpauth(?:-migration)?://\S+|(?i:\b(?:backup|recovery)\s+codes?\b)")
_PASSWORD = re.compile(r"(?i:\b(?:password|passwd|passcode|pass\s?phrase|pwd)\b)\s*[:=]\s*"
                       r"(?=[^\s_]*[A-Za-z0-9])[^\s_]\S{3,}")
_PIN = re.compile(r"\b(?:PIN|Pin|pin)(?:\s*(?:code|number|#))?\s*(?:is\s+)?[:=#]?\s*\d{4,8}\b")
# A card security code (CVV, CVC, CID, ...): 3 or 4 digits after its label, past a few non-word characters, up to two
# filler words (code, value, number, no., is) and a short bracketed note, no digit glued to them and not the start of
# a decimal, a date or a dashed number. Group 1 is a card-only label, held always; group 2 (CID, CSC, a bare
# security or verification code) needs a card cue near it (_card_codes). Added after redact's passes.
_CODE_GAP = r"(?:\W{0,4}(?i:code|value|number|no|is)\b){0,2}\W{0,4}(\([^()\n]{0,30}\)\W{0,4})?"
_CARD_CODE = re.compile(r"(?i:\b(?:(cvv2?|cvc2?|cav2|card\s+security\s+code"
                        r"|card\s+verification\s+(?:value|code|number))"
                        r"|(cid|csc|security\s+code|verification\s+code))\b)" + _CODE_GAP
                        + r"(\d{3,4})(?!\d)(?![.,/-]\d)")
# A card security code glued to its label (CVV123, CVC1234, CAV2123), or split by single spaces after it (CVV: 1 2 3,
# CVC 1 2 3 4): groups as in _CARD_CODE. Glued, a CVV or CVC takes a run of 3 to 5 digits, the run hidden whole
# (CVV2123 is CVV2 and 123 or CVV and 2123; CVV21234 is CVV2 and 1234) and a 5-digit run only when it starts with
# the 2 of CVV2 or CVC2; CAV2, CID and CSC take 3 or 4 (_card_codes checks the lengths). No letter, digit or
# underscore after the run and not the start of a decimal, a date or a dashed number, so a SKU like CVV1234567 or
# CVV123A stays. Spaced, 3 or 4 single digits with one space between each and no digit after (CVV 1 2 3 4 5 stays).
_CODE_LABEL = (r"(?i:\b(?:(cvv2?|cvc2?|cav2|card\s+security\s+code|card\s+verification\s+(?:value|code|number))"
               r"|(cid|csc|security\s+code|verification\s+code))\b)")
_CARD_CODE_GLUED = re.compile(r"(?i:\b(?:(cvv|cvc|cav2)|(cid|csc)))()(\d{3,5})(?!\w)(?![.,/-]\d)")
_CARD_CODE_SPACED = re.compile(_CODE_LABEL + _CODE_GAP + r"(\d(?: \d){2,3})(?! ?\d)(?![.,/-]\d)")
# A code split anywhere (CVV: 123 4, CVV 12 3, CVV 1  2  3, tabs or no-break spaces between, CVV: 1-2-3 with single
# digits only, a dash being a dashed number's or a date's mark otherwise), after its label as in _CARD_CODE or glued
# to it (CVV1 2 3): groups of 1 to 3 digits with 1 to 3 blanks between, 3 or 4 digits in all (_card_codes checks the
# total), with no digit after the last group past blanks, and no letter after it, not the start of a decimal, a date
# or a dashed number. Groups as in _CARD_CODE.
_CODE_SPLIT = (r"(\d{1,3}(?:[ \t\u00a0\u2009\u202f]{1,3}\d{1,3}){1,3}|\d(?:-\d){2,3})"
               r"(?![ \t\u00a0\u2009\u202f]*\d)(?!\w)(?![.,/-]\d)")
_CARD_CODE_SPLIT = re.compile(_CODE_LABEL + _CODE_GAP + _CODE_SPLIT)
_CARD_CODE_SPLIT_GLUED = re.compile(r"(?i:\b(?:(cvv|cvc|cav2)|(cid|csc)))()" + _CODE_SPLIT)
# A card cue: a card word, a card network, an expiry label (not "expires in", a sign-in code's lifetime) or PAN.
_CARD_CUE = re.compile(r"(?i:\b(?:card(?:holder)?|visa|mastercard|amex|american\s+express|discover\s+card"
                       r"|exp(?:iry)?|expires(?!\s+in\b)|valid\s+thru)\b)|\bDiscover\s+(?:card|network)\b|\bPAN\b")
# A card-only label in a table header (CID and CSC with a card cue near): its code is the 3 or 4 digit token below it.
_CODE_HEAD = re.compile(r"(?i:\b(?:(cvv2?|cvc2?|cav2)|(cid|csc))\b)")
_CODE_CELL = re.compile(r"(?<!\S)\d{3,4}(?!\S)")
_TABLE_CELL = re.compile(r"\S+(?: \S+)*")  # a table cell: text with no tab and no two spaces in a row
_TABLE_RULE = re.compile(r"[\s|+:=-]+")  # with a - or =: a rule line between a header and its rows: ---, |---|, +--+
_SECRET = re.compile(r"(?i:\b(?:secret(?:\s+key)?|client\s+secret|api[\s_-]?key|access[\s_-]?key"
                     r"|auth(?:entication)?\s+token|token|recovery\s+key|seed\s+phrase)\b)\s*[:=]\s*\S{8,}")

# ---------------------------------------------------------------- identifiers
_SSN_DASHED = re.compile(r"(?<![\d-])(\d{3})-(\d{2})-(\d{4})(?![\d-])")
_SSN_CTX = re.compile(r"(?i:\b(?:ssn|social\s+security(?:\s+(?:number|no\.?))?|soc\.?\s*sec\.?|itin"
                      r"|taxpayer\s+identification\s+number|tin)\b)\D{0,80}?(?<!\d)(\d{3})[ -]?(\d{2})[ -]?(\d{4})(?!\d)")
# Card candidates: 13+ digits with single space, dash or dot separators, mixed or not. A separator counts as the
# edge of a value only when no digit sits on its other side: a hyphenated label (ID-4111 ...) or a trailing dash
# still ends the run, while a decimal or a version string isn't cut into a card.
_CARD = re.compile(r"(?<!\d)(?<!\d-)(?<!\d\.)\d(?:[ .-]?\d){12,}(?!\d)(?!-\d)(?!\.\d)")
# Card groupings: 4-4-4-1..4, 4-4-4-4-1..3 (19 digits), Amex 4-6-5 and Diners 4-6-4. A stretch with a dot, or one
# cut out of a longer run, must be grouped like this, which keeps thousands (1.234.567), versions, IP addresses,
# dates and decimals out.
_CARD_GROUPS = re.compile(r"^(?:\d{13,19}|\d{4}[ .-]\d{4}[ .-]\d{4}[ .-]\d{1,4}(?:[ .-]\d{1,3})?"
                          r"|\d{4}[ .-]\d{6}[ .-]\d{4,5})$")
# Card-shaped digits that fail Luhn, one separator throughout: hidden as long-number (maybe an OCR misread).
_CARD_GROUPED = re.compile(r"^\d{4}([ .-]?)(?:\d{4}\1\d{4}\1(?:\d{1,7}|\d{4}\1\d{1,3})|\d{6}\1\d{4,5})$")
_CARD_PIECE = re.compile(r"\d+")


def _longest_stretch(raw, groups, starts, hi, ok):
    """(i, j, digits) of the longest stretch of whole groups i..j (i in starts, j < hi) with 13-19 digits that
    ok(piece, i, j) accepts. A stretch spans at most 19 groups, so this is linear in the run."""
    best = None
    for i in starts:
        n = 0
        for j in range(i, hi):
            n += groups[j][1] - groups[j][0]
            if n > 19:
                break
            if n >= 13 and (best is None or n > best[2]) and ok(raw[groups[i][0]:groups[j][1]], i, j):
                best = (i, j, n)
    return best


def _card_spans(text, quiet=None):
    """[(start, end, kind)] for card candidates. A run of digit groups (a CSV row with an expiry, a list number
    before the card, two cards in a row) yields every card in it: the longest stretch of whole groups from each start
    that passes length, prefix and Luhn, overlapping stretches merged into one span. When the merged stretches end at
    different groups, which one is the card is unknown and the last four could be a neighbour's, so (start, end) goes
    into quiet and the tag shows no digits. Between and beside the cards, a card-grouped stretch that fails Luhn
    is hidden as long-number: when it fills its gap, or when every other group there is shorter than four digits.
    A run that yields any span also yields the SSN-shaped dash groups glued into it (_glued_ssns)."""
    out = []
    for m in _CARD.finditer(text):
        raw, base = m.group(0), m.start()
        groups = [(g.start(), g.end()) for g in _CARD_PIECE.finditer(raw)]
        if "." not in raw and is_card(re.sub(r"\D", "", raw)):
            out.append((m.start(), m.end(), "card"))
            out.extend((base + a, base + z, k) for a, z, k in _glued_ssns(raw, groups))
            continue
        found = len(out)

        def card_ok(piece, i, j):
            return bool(_CARD_GROUPS.match(piece)) and is_card(re.sub(r"\D", "", piece))

        long_before = [0]  # long_before[k]: groups of 4+ digits among groups[:k]
        for s, e in groups:
            long_before.append(long_before[-1] + (e - s >= 4))
        # The longest card stretch from every start, overlapping ones merged: a stretch that passes Luhn by chance
        # can overlap the real card, and keeping only one of them would leave the other's digits in the text.
        cards = []
        for i in range(len(groups)):
            b = _longest_stretch(raw, groups, (i,), len(groups), card_ok)
            if not b:
                continue
            if cards and b[0] <= cards[-1][1]:
                cards[-1] = (cards[-1][0], max(cards[-1][1], b[1]), cards[-1][2] or b[1] != cards[-1][1])
            else:
                cards.append((b[0], b[1], False))

        def misread_piece(a, z):  # a Luhn-failing card-grouped stretch with an issuer prefix
            piece = raw[groups[a][0]:groups[z][1]]
            n = len(re.sub(r"\D", "", piece))
            return (13 <= n <= 19 and bool(_CARD_GROUPED.match(piece)) and ("." not in piece or n >= 15)
                    and card_prefix_ok(re.sub(r"\D", "", piece)))

        gaps, prev = [], 0
        for ci, cj, ambiguous in cards:
            out.append((base + groups[ci][0], base + groups[cj][1], "card"))
            if ambiguous and quiet is not None:
                quiet.add(out[-1][:2])
            # A misread stretch overlapping the card's start or end: hide the part outside the card as well.
            head = min((a for a in range(max(prev, ci - 6), ci) for z in range(ci, min(cj, a + 6))
                        if misread_piece(a, z)), default=ci)
            tail = max((z for a in range(ci + 1, cj + 1) for z in range(cj + 1, min(len(groups), a + 6))
                        if misread_piece(a, z)), default=cj)
            if head < ci:
                out.append((base + groups[head][0], base + groups[ci - 1][1], "long-number"))
            if tail > cj:
                out.append((base + groups[cj + 1][0], base + groups[tail][1], "long-number"))
            gaps.append((prev, head))
            prev = tail + 1
        gaps.append((prev, len(groups)))
        for lo, hi in gaps:
            def misread_ok(piece, a, z, lo=lo, hi=hi):
                n = len(re.sub(r"\D", "", piece))
                if not _CARD_GROUPED.match(piece) or ("." in piece and n < 15):
                    return False
                outside = long_before[hi] - long_before[lo] - (long_before[z + 1] - long_before[a])
                return outside == 0
            b = _longest_stretch(raw, groups, range(lo, hi), hi, misread_ok)
            if b:
                out.append((base + groups[b[0]][0], base + groups[b[1]][1], "long-number"))
            else:
                out.extend((base + groups[a][0], base + groups[z][1], "long-number")
                           for a, z in _misread_tiling(raw, groups, lo, hi))
        if len(out) > found:
            out.extend((base + a, base + z, k) for a, z, k in _glued_ssns(raw, groups))
    return out


def _glued_ssns(raw, groups):
    """[(start, end, kind)] of 3-2-4 dash groups in a run that pass ssn_kind but sit glued to the run by a dash
    (a card, a dash, then ddd-dd-dddd), where _SSN_DASHED's edges don't let it match. Only asked for a run that holds
    a card or a hidden number: the SSN outranks the card, so find_spans clips the card around it, and without this
    the SSN's digits stayed in the text beside the card (or under its tag)."""
    out = []
    for i in range(len(groups) - 2):
        (a0, a1), (b0, b1), (c0, c1) = groups[i:i + 3]
        if (a1 - a0, b1 - b0, c1 - c0) != (3, 2, 4) or raw[a1] != "-" or raw[b1] != "-":
            continue
        if raw[a0 - 1:a0] != "-" and raw[c1:c1 + 1] != "-":
            continue  # not glued: _SSN_DASHED finds it on its own
        k = ssn_kind(raw[a0:a1], raw[b0:b1], raw[c0:c1])
        if k:
            out.append((a0, c1, k))
    return out


_EXPIRY_GROUP = re.compile(r"^(?:(?:0[1-9]|1[0-2])\d\d|20\d\d)$")  # MMYY, or a year 20xx


def _misread_tiling(raw, groups, lo, hi):
    """[(i, j)] group ranges to hide as long-number when Luhn-failing card-grouped stretches sit beside 4-digit
    groups. The gap must split into such stretches (each with a card issuer prefix, which keeps IDs like
    2030-0042-0017-0003-0001 clean) and other groups of at most four digits; an expiry-shaped one (MMYY, 20xx) is
    hidden with the stretch before it (or after it, at the start), any other is left in the text."""
    best = {lo: (0, None)}  # k -> (digits in stretches, (previous k, tile))
    for k in range(lo, hi):
        if k not in best:
            continue
        score = best[k][0]
        glen = groups[k][1] - groups[k][0]
        text_k = raw[groups[k][0]:groups[k][1]]
        moves = []
        if glen < 4:
            moves.append((k + 1, score, ("free", k, k)))
        elif glen == 4:  # an expiry is hidden with its stretch; any other 4-digit group is left as it is
            moves.append((k + 1, score, ("expiry" if _EXPIRY_GROUP.match(text_k) else "free", k, k)))
        n = 0
        for j in range(k, hi):
            n += groups[j][1] - groups[j][0]
            if n > 19:
                break
            piece = raw[groups[k][0]:groups[j][1]]
            digits = re.sub(r"\D", "", piece)
            if (n >= 13 and _CARD_GROUPED.match(piece) and ("." not in piece or n >= 15)
                    and card_prefix_ok(digits)):
                moves.append((j + 1, score + n, ("stretch", k, j)))
        for nk, sc, tile in moves:
            if nk not in best or sc > best[nk][0]:
                best[nk] = (sc, (k, tile))
    if hi not in best or best[hi][0] == 0:
        return []
    tiles, k = [], hi
    while k != lo:
        k, tile = best[k][1]
        tiles.append(tile)
    tiles.reverse()
    spans, pending = [], None
    for kind, a, z in tiles:
        if kind == "stretch":
            spans.append([pending if pending is not None else a, z])
            pending = None
        elif kind == "expiry":
            if spans and spans[-1][1] == a - 1:
                spans[-1][1] = a
            elif pending is None:
                pending = a
    return [tuple(sp) for sp in spans]


_NINE = re.compile(r"(?<![\d-])\d{9}(?![\d-])")
_EIN = re.compile(r"(?<![\d-])\d{2}-\d{7}(?![\d-])")
_MBI = re.compile(r"\b[1-9][AC-HJKMNP-RT-Y][0-9AC-HJKMNP-RT-Y]\d-?[AC-HJKMNP-RT-Y][0-9AC-HJKMNP-RT-Y]\d-?"
                  r"[AC-HJKMNP-RT-Y]{2}\d{2}\b")
_MRZ = re.compile(r"^(?=[A-Z0-9<]*<<)[A-Z0-9<]{30,44}$", re.M)
_ACCOUNT = re.compile(r"(?i:\b(?:account|acct|a/c)\b)\D{0,60}?(?<![\d.,/$])(\d(?:[ -]?\d){5,16})(?![\d,/]|\.\d)")
_DOB = re.compile(r"(?i:\b(?:dob|d\.o\.b\.?|date\s+of\s+birth|birth\s?date|birthday|born(?:\s+on)?)\b)"
                  r"[^\n\d]{0,40}?\n?[^\n\d]{0,40}?(" + DATE_PAT + ")")
_PASSPORT = re.compile(r"(?i:\bpassport\b)\D{0,60}?\b((?=[A-Z0-9]*\d)[A-Z0-9]{6,9})\b")
_DL = re.compile(r"(?i:\b(?:driver'?s?\s+licen[cs]e|driving\s+licen[cs]e|DLN|DL|lic(?:ense)?\.?\s*(?:no|number|#))"
                 r"(?![A-Za-z]))\D{0,60}?\b((?=(?:[A-Z-]*\d){5})[A-Z]{0,2}\d[A-Z0-9-]{4,16})\b")
_ID_TOKEN = r"\b((?=(?:[A-Za-z-]*\d){3})[A-Za-z0-9][A-Za-z0-9-]{3,24})\b"
_MEMBER = re.compile(r"(?i:\b(?:member|subscriber|group|policy|insured|enrollee|beneficiary|certificate)'?s?\s*"
                     r"(?:id|identification|#|number|no\.?|num)(?![A-Za-z]))\W{0,40}?" + _ID_TOKEN)
_EMPLOYEE = re.compile(r"(?i:\b(?:employee|emp\.?|associate|personnel|badge|worker|staff)'?s?\s*"
                       r"(?:id|identification|#|number|no\.?|num)(?![A-Za-z]))\W{0,40}?" + _ID_TOKEN)
_CONTRACT = re.compile(r"(?i:\b(?:contract|deal|stock|loan|lease|r\.?o\.?s\.?|buyer'?s?\s+order)\s*"
                       r"(?:id|#|number|no\.?|num)(?![A-Za-z]))\W{0,40}?" + _ID_TOKEN)
_VIN = re.compile(r"(?<![A-Za-z0-9])(?=[A-HJ-NPR-Z0-9]*\d)(?=[A-HJ-NPR-Z0-9]*[A-HJ-NPR-Z])[A-HJ-NPR-Z0-9]{17}"
                  r"(?![A-Za-z0-9])")
_VIN_LABELED = re.compile(r"(?i:\b(?:vin|vehicle\s+identification\s+(?:number|no\.?|#))(?![A-Za-z]))\W{0,40}?"
                          r"(?<![A-Za-z0-9])((?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-HJ-NPR-Z0-9]{17})(?![A-Za-z0-9])")
_EMAIL_LOCAL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-")
_EMAIL_DOMAIN = re.compile(r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _is_word(ch):
    return ch.isalnum() or ch == "_"  # what \b treats as a word character in a str pattern


def _email_spans(text):
    r"""[(start, end)] of what the regex \b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b matches, in linear
    time (tests/test_detect_speed.py checks the two agree). That regex retries its local part from every
    start in a long run with no @ (quadratic: about a minute on 100k dash-joined digit groups); here each @ is found
    once, its local part is the run of local characters before it (back to the previous match), and the match starts
    at the leftmost word boundary in that run, as the regex's leftmost match would."""
    out, pos = [], 0
    at = text.find("@")
    while at != -1:
        m = _EMAIL_DOMAIN.match(text, at)
        if m:
            s = at
            while s > pos and text[s - 1] in _EMAIL_LOCAL:
                s -= 1
            k = next((k for k in range(s, at) if (k > 0 and _is_word(text[k - 1])) != _is_word(text[k])), None)
            if k is not None:
                out.append((k, m.end()))
                pos = m.end()
        at = text.find("@", max(at + 1, pos))
    return out
_LONG = re.compile(r"(?<!\d)\d{10,}(?!\d)")
# US phone numbers: separators or parentheses required, NANP area code and exchange start 2-9
_PHONE = re.compile(r"(?<![\w+-])(?:\+?1[\s.-]?)?(?:\([2-9]\d{2}\)\s?|[2-9]\d{2}[\s.-])[2-9]\d{2}[\s.-]\d{4}(?![\d-])")
_PHONE_LABELED = re.compile(r"(?i:\b(?:phone|tel|telephone|mobile|cell)\b)\W{0,20}?((?:\+?1)?[2-9]\d{2}[2-9]\d{6})(?!\d)")
_SUFFIX = (r"(?:Dr|St|Ave|Rd|Ln|Ct|Blvd|Way|Pl|Cir|Ter|Pkwy|Drive|Street|Avenue|Road|Lane|Court|Boulevard|Place"
           r"|Circle|Terrace|Parkway)")
_STREET = re.compile(r"(?<![\w-])\d{1,6}[A-Z]?[ \t]+(?:[NSEW]\.?[ \t]+)?(?:[A-Z0-9][A-Za-z0-9.'-]*[ \t]+){1,4}" + _SUFFIX
                     + r"\b\.?(?:[ \t]+(?:[NSEW]|North|South|East|West|NE|NW|SE|SW))?(?:,?[ \t]+(?:Apt|Unit|Ste|Suite|#)\.?[ \t]*"
                     r"[A-Za-z0-9-]+)?,?[ \t]*\n?[ \t]*[A-Z][A-Za-z .'-]{1,40},\s*[A-Z]{2}\b(?:\s+\d{5}(?:-\d{4})?)?")
_ADDRESS_LABEL = re.compile(r"(?i:(?<![A-Za-z-])(?<!e-mail )(?<!email )(?<!ip )(?<!web )(?:address|street)\s*:)"
                            r"[ \t]*([^\n]*)")
_CITY_STATE = re.compile(r"^[ \t]*[A-Z][A-Za-z .'-]{1,40},\s*[A-Z]{2}\b(?:\s+\d{5}(?:-\d{4})?)?[ \t]*$")

# Email transport headers carry relay IDs, timestamps and hashes, never a bank routing number.
_HEADER_LINE = re.compile(r"^([A-Za-z][A-Za-z0-9-]{1,60}):", re.M)
_TRANSPORT = re.compile(r"(?i)^(?:received|received-spf|x-[a-z0-9-]+|arc-[a-z-]+|dkim-[a-z-]+|authentication-results"
                        r"|message-id|references|in-reply-to|return-path|delivered-to|feedback-id|list-[a-z-]+)$")


def transport_header_spans(text):
    """[(start, end)] of an email's transport headers, when text starts with an RFC 5322 header block."""
    if not _HEADER_LINE.match(text):
        return []
    m = re.search(r"\r?\n\r?\n", text)
    end = m.start() if m else len(text)
    out, cur = [], None
    for h in _HEADER_LINE.finditer(text, 0, end):
        if cur:
            out.append((cur, h.start()))
            cur = None
        if _TRANSPORT.match(h.group(1)):
            cur = h.start()
    if cur is not None:
        out.append((cur, end))
    return out


ITIN_GROUPS = set(range(50, 66)) | set(range(70, 89)) | {90, 91, 92} | set(range(94, 100))
ABA_PREFIXES = set(range(0, 13)) | set(range(21, 33)) | set(range(61, 73)) | {80}


def ssn_kind(area, group, serial):
    """'ssn', 'itin' or None for a 3-2-4 number."""
    if area in ("000", "666") or group == "00" or serial == "0000":
        return None
    if area[0] == "9":
        return "itin" if int(group) in ITIN_GROUPS else None
    return "ssn"


def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def card_prefix_ok(d):
    n = len(d)
    if d[0] == "4":
        return n in (13, 16, 19)
    if 51 <= int(d[:2]) <= 55 or 2221 <= int(d[:4]) <= 2720:
        return n == 16
    if d[:2] in ("34", "37"):
        return n == 15
    if d.startswith("6011") or d.startswith("65") or 644 <= int(d[:3]) <= 649 or d[:2] == "62":
        return 16 <= n <= 19
    if 3528 <= int(d[:4]) <= 3589:
        return 16 <= n <= 19
    if d[:2] in ("36", "38", "39") or 300 <= int(d[:3]) <= 305:
        return 14 <= n <= 19
    return False


def _issuer_prefix(d):
    """Whether d starts with a card issuer's prefix (card_prefix_ok's, at any length): 4, 51-55, 2221-2720, 34, 37,
    6011, 62, 644-649, 65, 3528-3589, 300-305, 36, 38, 39."""
    return any(card_prefix_ok(d[:4] + "0" * n) for n in range(9, 16))


def is_card(digits):
    return 13 <= len(digits) <= 19 and card_prefix_ok(digits) and luhn_ok(digits)


_VIN_VALUE = {**{str(n): n for n in range(10)},
              **dict(zip("ABCDEFGH", range(1, 9))), **dict(zip("JKLMN", range(1, 6))), "P": 7, "R": 9,
              **dict(zip("STUVWXYZ", range(2, 10)))}
_VIN_WEIGHTS = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)


def vin_ok(v):
    """A 17-character VIN whose check digit (position 9) matches: the weighted sum of the transliterated
    characters mod 11, 10 written X (49 CFR 565.15)."""
    v = (v or "").upper()
    if len(v) != 17 or any(c not in _VIN_VALUE for c in v):
        return False
    r = sum(_VIN_VALUE[c] * w for c, w in zip(v, _VIN_WEIGHTS)) % 11
    return v[8] == ("X" if r == 10 else str(r))


def aba_ok(d):
    if len(d) != 9 or not d.isdigit() or int(d[:2]) not in ABA_PREFIXES:
        return False
    w = (3, 7, 1) * 3
    return sum(int(c) * k for c, k in zip(d, w)) % 10 == 0


# Priority: when two spans overlap, the earlier kind in this list wins.
PRIORITY = ["private-key", "api-key", "2fa", "password", "pin", "card-code", "secret", "ssn", "itin", "card",
            "iban", "medicare", "passport", "vin", "ein", "routing", "account", "contract-id", "dob",
            "drivers-license", "member-id", "employee-id", "email", "phone", "address", "long-number"]

TAGS = {"ssn": "[SSN]", "itin": "[ITIN]", "routing": "[ROUTING]", "dob": "[DOB]", "medicare": "[MEDICARE-ID]",
        "passport": "[PASSPORT]", "drivers-license": "[DRIVERS-LICENSE]", "member-id": "[MEMBER-ID]",
        "employee-id": "[EMPLOYEE-ID]", "vin": "[VIN]", "contract-id": "[CONTRACT-ID]", "ein": "[EIN]",
        "email": "[EMAIL]", "phone": "[PHONE]", "address": "[ADDRESS]", "iban": "[IBAN]",
        "long-number": "[NUMBER]"}


def _tag(kind, value=""):
    if kind in HOLD_KINDS:
        return "[SECRET]"
    if kind in ("card", "account"):
        digits = re.sub(r"\D", "", value)
        return f"[{kind.upper()}-last4:{digits[-4:]}]"
    return TAGS[kind]


def raw_spans(text, quiet=None, overlong=None, cards=None):
    """Every candidate (start, end, kind) before overlap resolution. A set passed as quiet collects the card
    spans whose tag must show no digits (see _card_spans), one passed as overlong the card spans with a shorter card
    inside them (_overlong_cards), and a list passed as cards what _card_spans yielded."""
    out = []

    def add(m, kind, group=0):
        out.append((m.start(group), m.end(group), kind))

    for rx, kind in ((_PRIVATE_KEY, "private-key"), (_API_KEY, "api-key"), (_OTP, "2fa"),
                     (_PASSWORD, "password"), (_PIN, "pin"), (_SECRET, "secret"), (_MBI, "medicare"),
                     (_MRZ, "passport"), (_EIN, "ein")):
        for m in rx.finditer(text):
            add(m, kind)
    out.extend((s, e, "email") for s, e in _email_spans(text))
    for m in _SSN_DASHED.finditer(text):
        k = ssn_kind(*m.groups())
        if k:
            add(m, k)
    for m in _SSN_CTX.finditer(text):
        k = ssn_kind(*m.groups())
        if k:
            out.append((m.start(1), m.end(3), k))
    found = _card_spans(text, quiet)
    out.extend(found)
    if cards is not None:
        cards.extend(found)
    if overlong is not None:
        overlong.update(_overlong_cards(text, found))
    transport = transport_header_spans(text)
    for m in _NINE.finditer(text):
        if aba_ok(m.group(0)) and not any(s <= m.start() < e for s, e in transport):
            add(m, "routing")
    for rx, kind in ((_ACCOUNT, "account"), (_DOB, "dob"), (_PASSPORT, "passport"), (_DL, "drivers-license"),
                     (_MEMBER, "member-id"), (_EMPLOYEE, "employee-id")):
        for m in rx.finditer(text):
            add(m, kind, 1)
    for m in _VIN.finditer(text):
        if vin_ok(m.group(0)):
            add(m, "vin")
    for m in _VIN_LABELED.finditer(text):
        add(m, "vin", 1)
    for m in _CONTRACT.finditer(text):
        add(m, "contract-id", 1)
    for m in _LONG.finditer(text):
        add(m, "long-number")
    for m in _PHONE.finditer(text):
        add(m, "phone")
    for m in _PHONE_LABELED.finditer(text):
        add(m, "phone", 1)
    for m in _STREET.finditer(text):
        add(m, "address")
    for m in _ADDRESS_LABEL.finditer(text):
        col = m.start() - (text.rfind("\n", 0, m.start()) + 1)
        rest = m.group(1)
        gap = re.search(r"\s{2,}|\t", rest)  # a column gap ends the value: the next column is another field
        s, e = m.start(1), m.start(1) + (gap.start() if gap else len(rest))
        if re.search(r"[ \t]{2,}$|\t$", text[m.start():m.start(1)]):
            e = s  # "Address:" then a column gap: what follows is another column's field
        if not text[s:e].strip():  # "Address:" alone: the value is below it, in the same column
            nl = text.find("\n", m.end(1))
            if nl == -1:
                continue
            nl2 = text.find("\n", nl + 1)
            nl2 = len(text) if nl2 == -1 else nl2
            line = text[nl + 1:nl2]
            lo = max(0, col - 4)
            seg = line[lo:]
            cut = re.search(r"\S(\s{2,}|\t)", seg)
            seg = seg[:cut.start() + 1] if cut else seg
            if not seg.strip() or (lo > 0 and line[lo - 1:lo].strip()):
                continue  # nothing below the label, or the text below starts in another column
            s = nl + 1 + lo + (len(seg) - len(seg.lstrip()))
            e = nl + 1 + lo + len(seg.rstrip())
        if re.fullmatch(r"\s*(?:\[[A-Z0-9:-]+\]\s*)+", text[s:e]):
            continue  # already redacted
        nl = text.find("\n", e)
        if nl != -1 and not text[e:nl].strip():  # a town, state line right after the street line belongs to it
            end2 = text.find("\n", nl + 1)
            end2 = len(text) if end2 == -1 else end2
            if _CITY_STATE.match(text[nl + 1:end2]):
                e = end2
        out.append((s, e, "address"))
    return out


class _Disjoint:
    """Non-overlapping (start, end) spans, with the ones overlapping a query found by bisection.

    Since no two overlap, sorted by start their ends are sorted too, and the spans overlapping [s, e) are one
    contiguous run. Spans settled earlier sit in one pair of lists; new ones go into a second pair (insort, which
    mostly appends when they come in start order) until settle() merges the two. find_spans settles once per kind,
    so the work stays near-linear; checking every taken span per candidate was quadratic in the number of hits."""

    def __init__(self):
        self.old_s, self.old_e, self.new_s, self.new_e = [], [], [], []

    def add(self, s, e):
        i = bisect.bisect_left(self.new_s, s)
        while i < len(self.new_s) and self.new_s[i] == s and self.new_e[i] < e:
            i += 1  # an empty span sorts before a span with the same start
        self.new_s.insert(i, s)
        self.new_e.insert(i, e)

    def settle(self):
        if self.new_s:
            both = sorted(zip(self.old_s + self.new_s, self.old_e + self.new_e))
            self.old_s, self.old_e = [a for a, _ in both], [b for _, b in both]
            self.new_s, self.new_e = [], []

    def overlapping(self, s, e):
        """Sorted [(start, end)] of the spans with start < e and s < end."""
        return sorted((starts[i], ends[i]) for starts, ends in ((self.old_s, self.old_e), (self.new_s, self.new_e))
                      for i in range(bisect.bisect_right(ends, s), bisect.bisect_left(starts, e)))


def _base_find_spans(text, info=None):
    """The round-5 resolution, kept as it was: non-overlapping spans [(start, end, kind, tag)], sorted by start. A dict
    passed as info gets the quiet card spans and what _card_spans yielded, for the additions in find_spans."""
    rank = {k: i for i, k in enumerate(PRIORITY)}
    quiet, cards = set(), []
    cands = sorted(raw_spans(text, quiet, None, cards), key=lambda s: (rank[s[2]], s[0], -(s[1] - s[0])))
    if info is not None:
        info["quiet"], info["cards"] = quiet, cards
    taken, spans = [], _Disjoint()
    cur = None

    def take(ts, te, tk, tag):
        taken.append((ts, te, tk, tag))
        spans.add(ts, te)

    for s, e, k in cands:
        if rank[k] != cur:
            spans.settle()  # a new rank: this rank's spans join the settled ones
            cur = rank[k]
        hits = spans.overlapping(s, e)
        if not hits:
            take(s, e, k, "[CARD]" if k == "card" and (s, e) in quiet else _tag(k, text[s:e]))
            continue
        if k not in ("card", "long-number"):
            continue
        # A card or number partly inside a higher-priority span (618-91-5555.5555-5555.4444 read as an SSN first):
        # hide the digits left outside it too, or the rest of the card would stay in the text. A card is counted
        # once: its last piece is the card, earlier pieces are numbers. The tag shows the card's last four only when
        # that piece is a whole card itself (the card beside a glued SSN), or holds all four and ends where the card
        # ends (and the card's tag wasn't quiet); otherwise it is [CARD], so no digit hidden under the other span leaks
        # through the tag.
        pieces, pos = [], s
        for ts, te in hits + [(e, e)]:
            lo, hi = max(pos, s), min(ts, e)
            m = re.search(r"\d(?:.*\d)?", text[lo:hi]) if lo < hi else None
            if m:
                pieces.append((lo + m.start(), lo + m.end()))
            pos = max(pos, te)
        for i, (ps, pe) in enumerate(pieces):
            if k == "card" and i == len(pieces) - 1:
                digits = re.sub(r"\D", "", text[ps:pe])
                show = is_card(digits) or (len(digits) >= 4 and not text[pe:e].strip(" .-") and (s, e) not in quiet)
                take(ps, pe, "card", _tag("card", text[ps:pe]) if show else "[CARD]")
            else:
                take(ps, pe, "long-number", TAGS["long-number"])
    return sorted(taken)


# ---------------------------------------------------------------- additions on top of the round-5 resolution
# find_spans and redact keep every span the round-5 resolution made (_base_find_spans, and redact's re-scans of
# its output), so they hide at least what it hid, and only add to it: SSNs glued into a run with a card or a long
# number (by a dash, or fused with no separator: _fused_ssns) are hidden where the round-5 spans left their digits,
# and a card or account tag shows no digits where they could be an SSN's or a neighbouring group's.
# Nothing it made is clipped or dropped, so no digit it hid can show.


def _card_stretch_ok(piece):
    """A stretch of whole groups that is a card: card-grouped, and length, prefix and Luhn pass."""
    return bool(_CARD_GROUPS.match(piece)) and is_card(re.sub(r"\D", "", piece))


def _overlong_cards(text, found):
    """(start, end) of the card spans in found whose stretch to the span's end has a shorter card inside it from the
    same start (4111 1111 1111 1111 912 passes as a 19-digit card, and so do its first sixteen): the groups past the
    shorter card may be a neighbour's, so the last four are a guess."""
    out = set()
    for s, e, k in found:
        if k != "card":
            continue
        piece = text[s:e]
        groups = [(g.start(), g.end()) for g in _CARD_PIECE.finditer(piece)]
        for i in range(len(groups) - 1):
            if _card_stretch_ok(piece[groups[i][0]:]) and any(
                    _card_stretch_ok(piece[groups[i][0]:groups[j][1]]) for j in range(i, len(groups) - 1)):
                out.add((s, e))
                break
    return out


def _glued_extra(text, found):
    """Sorted [(start, end, kind)] of the SSN-shaped dash groups glued into a digit run (_glued_ssns) that holds a
    card or number span from _card_spans (found) or a plain long number (a group of 10+ digits)."""
    starts = sorted(s for s, _, k in found if k in ("card", "long-number"))
    out = []
    for m in _CARD.finditer(text):
        groups = [(g.start(), g.end()) for g in _CARD_PIECE.finditer(m.group(0))]
        i = bisect.bisect_left(starts, m.start())
        if (i < len(starts) and starts[i] < m.end()) or any(z - a >= 10 for a, z in groups):
            out.extend((m.start() + a, m.start() + z, k) for a, z, k in _glued_ssns(m.group(0), groups))
    return sorted(out)


class _Spans:
    """Sorted, non-overlapping (start, end) spans; which of them overlap a range, by bisection."""

    def __init__(self, spans):
        self.spans = sorted(spans)
        self.starts = [s for s, _ in self.spans]
        self.ends = [e for _, e in self.spans]

    def overlapping(self, s, e):
        return [self.spans[i] for i in range(bisect.bisect_right(self.ends, s), bisect.bisect_left(self.starts, e))]


_SSN_INSIDE = re.compile(r"(?<!\d)(\d{3})-(\d{2})-(\d{4})(?!\d)")
# every ddd-dd-dddd shape, overlapping ones too (2030-01-05531-72-4086 holds 030-01-0553 and 531-72-4086)
_SSN_ANY = re.compile(r"(?=(\d{3})-(\d{2})-(\d{4}))")
_FUSED_RUN = 19  # digits of the neighbour run hidden with a fused SSN, at most (the longest card)
# an SSN or taxpayer-ID label a few characters before a fused shape (or before the run it is fused onto)
_FUSED_LABEL = re.compile(r"(?i:\b(?:ssn|social\s+security(?:\s+(?:number|no\.?|#))?|soc\.?\s*sec\.?|itin|tin"
                          r"|tax(?:payer)?[\s-]*id(?:entification)?(?:\s+(?:number|no\.?|#))?))\W{0,6}$")
# a year-month stub: 19xx or 20xx, then a month; 2030-01-1234567890 is a dated reference, not 030-01-1234
_YEAR_MONTH = re.compile(r"(?:19|20)\d\d-(?:0[1-9]|1[0-2])")


def _year_month_stub(text, s):
    """Whether the ddd-dd-dddd shape at s, fused onto one digit before it, reads as a year-month stub (2030-01-, the
    digit before it not part of a longer number): a dated reference, not an SSN."""
    return bool(s > 0 and text[s - 1].isdigit() and _YEAR_MONTH.fullmatch(text, s - 1, s + 6)
                and not (s > 1 and (text[s - 2].isdigit() or text[s - 2] in ".")))


def _union(spans):
    """Sorted [(start, end, kind)] with overlapping spans merged into one, of the higher-priority kind."""
    rank = {k: i for i, k in enumerate(PRIORITY)}
    out = []
    for s, e, k in sorted(spans):
        if out and s < out[-1][1]:
            ps, pe, pk = out[-1]
            out[-1] = (ps, max(pe, e), pk if rank[pk] <= rank[k] else k)
        else:
            out.append((s, e, k))
    return out


def _run_reach(text, k, step):
    """(digits, last index) of the run of digits and single space, dash or dot separators from the digit text[k]
    onwards (step -1: leftwards), stopping after _FUSED_RUN digits."""
    n, last = 0, k
    while 0 <= k < len(text) and n < _FUSED_RUN:
        if text[k].isdigit():
            n, last = n + 1, k
        elif not (text[k] in " .-" and 0 <= k + step < len(text) and text[k + step].isdigit()):
            break
        k += step
    return n, last


def _fused_ssns(text):
    """Sorted [(start, end, kind)] for valid ddd-dd-dddd shapes fused with no separator onto other digits, however
    few (a card or an account number, then the SSN: 1234567890273-81-6495, or 273-81-64951111111111, or a stray
    digit or a short part number: 1273-81-6495, 273-81-649512): the shape as its kind, and the digits of the run it
    is fused onto as long-number. Neither _SSN_DASHED nor _glued_ssns sees these, and the round-5 spans cut through
    them, leaving SSN digits in the text or under a neighbour's last-four tag. Unless an SSN or taxpayer-ID label sits
    a few characters before it or its run, a shape whose first digit and area read as a year-month stub
    (2030-01-1234567890: a dated reference, _year_month_stub) is not one. Shapes can overlap (2030-01-05531-72-4086);
    overlapping ones, and an unfused valid shape a fused one overlaps, become one span. The neighbour run is hidden
    too (up to _FUSED_RUN digits), since where it ends and the SSN starts is read off the dashes alone; find_spans
    adds only the digits the round-5 spans left showing."""
    ssns, runs, plain = [], [], []
    for m in _SSN_ANY.finditer(text):
        s, e = m.start(), m.end(3)
        k = ssn_kind(*m.groups())
        left = s > 0 and text[s - 1].isdigit()
        right = e < len(text) and text[e].isdigit()
        if k and not (left or right):
            plain.append((s, e, k))  # not fused; kept in case a fused shape overlaps it (123-45-6789-01-2345)
        if not k or not (left or right):
            continue
        lr = _run_reach(text, s - 1, -1) if left else (0, s)
        rr = _run_reach(text, e, 1) if right else (0, e - 1)
        head = lr[1] if left else s
        if _year_month_stub(text, s) and not _FUSED_LABEL.search(text, max(0, head - 40), head):
            continue
        ssns.append((s, e, k))
        if left:
            runs.append((lr[1], s))
        if right:
            runs.append((e, rr[1] + 1))
    # the neighbour runs, merged, without any SSN shape (glued or fused) in them, trimmed to their digits
    if ssns and plain:  # a valid shape overlapping a fused one goes with it, or part of it would stay showing
        fused = _Spans((a, z) for a, z, _ in _union(ssns))
        ssns += [p for p in plain if fused.overlapping(p[0], p[1])]
    ssns = _union(ssns)
    cut = _Spans((s, e) for s, e, _ in _union(ssns + [(m.start(), m.end(), "ssn") for m in _SSN_INSIDE.finditer(text)
                                                      if ssn_kind(*m.groups())]))
    merged = []
    for a, z in sorted(runs):
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], z)
        else:
            merged.append([a, z])
    out = list(ssns)
    for a, z in merged:
        pos = a
        for ts, te in cut.overlapping(a, z) + [(z, z)]:
            m = re.search(r"\d(?:.*\d)?", text[pos:min(ts, z)]) if pos < ts else None
            if m:
                out.append((pos + m.start(), pos + m.end(), "long-number"))
            pos = max(pos, te)
    return sorted(out)


def _digitless(kind, s, e, text, quiet, overlong, in_ssn):
    """Whether a card or account tag for text[s:e] must show no digits: its value holds or runs into a valid
    ddd-dd-dddd shape (the last four could be the SSN's), or the card is ambiguous (quiet) or overlong, unless the
    span is a whole card cut out of the overlong one and the groups past it are an SSN's (in_ssn(position))."""
    lo, hi = max(0, s - 10), min(len(text), e + 10)
    for m in _SSN_INSIDE.finditer(text, lo, hi):  # a valid ddd-dd-dddd shape the span holds or runs into
        if m.start() < e and s < m.end() and not text[m.end():m.end() + 1].isdigit() and ssn_kind(*m.groups()):
            return True
    if any(a < e and s < z for a, z, _ in _split_links(text, max(0, s - 60), hi, window=True)):
        return True  # a split SSN, a labelled EIN or a dash-touched routing number the span holds or runs into
    if kind != "card":
        return False
    if quiet.overlapping(s, e):
        return True
    for os_, oe in overlong.overlapping(s, e):
        whole = is_card(re.sub(r"\D", "", text[s:e]))
        rest = [k for k in range(os_, oe) if not s <= k < e and text[k].isdigit()]
        if not (whole and rest and all(in_ssn(k) for k in rest)):
            return True
    return False


def _lone_ssns(text):
    """Sorted [(start, end, kind)] for each valid ddd-dd-dddd shape with no digit directly before or after it, whatever
    dash, word or punctuation touches it (Smith--<ssn>, <ssn>-, ORD-<ssn>, 12345-<ssn>): _SSN_DASHED leaves a shape
    a dash touches alone. A year-month stub (2030-01-1234) has a digit before its area, so it is never one. Hidden
    as chain links are (_shape_links), after redact's passes and find_spans' re-scans, so both count alike."""
    out = []
    for m in _SSN_INSIDE.finditer(text):
        k = ssn_kind(*m.groups())
        if k:
            out.append((m.start(), m.end(), k))
    return out


# A run of digit groups joined by any of the separators a card is written with: whitespace of any kind (a no-break
# space, a tab, line breaks, blank lines, a zero-width space or joiner, a column gap of up to 40), with or without one
# or two separators (a dash, ASCII or U+2010-U+2015, slash, underscore, comma, dot, bar, star, colon, semicolon,
# apostrophe or middle dot: 4111--1111, 4111 - - 1111). Each gap is bounded and must hold a non-digit, so the scan
# is linear.
_ODD_SEPS = "\\-\u2010-\u2015/_,.|*:;'\u00b7"
_ODD_WS = r"[\s\u200b-\u200d\u2060]"
_ODD_GAP = r"(?:" + _ODD_WS + r"{0,6}(?:[" + _ODD_SEPS + r"]" + _ODD_WS + r"{0,6}){1,2}|" + _ODD_WS + r"{1,40})"
_ODD_RUN = re.compile(r"(?<!\d)\d+(?:" + _ODD_GAP + r"\d+)+")
_ODD_PLAIN = frozenset((" ", "-", "."))  # the gaps _CARD takes: a run of only these is the round-5 scan's
_ODD_SHAPE = re.compile(r"^\d{4} \d{4} \d{5}$")  # 4-4-5 (a 13-digit Visa), on top of _CARD_GROUPS, here only
# A list's gaps (line breaks, commas, slashes, bars, underscores), and a gap of spaces or tabs only
_ODD_LIST_GAP = re.compile(r"[\s\u200b-\u200d\u2060,/|_]+")
_ODD_FLAT_GAP = re.compile(r"[^\S\r\n]+")
_ODD_LIST_RUN = 6  # four-digit groups in a run that reads as a list (store numbers, CSV IDs) without a card label
_CARD_LABEL = re.compile(r"(?i)\b(?:card|cc|visa|master\s?card|amex|american\s+express|discover|diners|jcb|acct"
                         r"|account|credit|debit)\b")


def _odd_shape_ok(piece):
    """piece (single-space groups) is grouped as a card: _CARD_GROUPS, or 4-4-5."""
    return bool(_CARD_GROUPS.match(piece) or _ODD_SHAPE.match(piece))


def _odd_card_ok(piece):
    return _odd_shape_ok(piece) and is_card(re.sub(r"\D", "", piece))


def _odd_label_near(text, s):
    """Whether a card label sits on the line where s is, before it, or on the line before (at most 200 characters
    back)."""
    line = text.rfind("\n", 0, s)
    lo = text.rfind("\n", 0, line) + 1 if line != -1 else 0
    return bool(_CARD_LABEL.search(text, max(lo, s - 200), s))


def _odd_cards(text):
    """[(start, end, kind, quiet)] in runs of digit groups (_ODD_RUN) with at least one gap _CARD doesn't take.

    Cards, read as the round-5 scan reads a run of space-joined groups (_card_spans): from each group, the longest
    stretch of whole groups that is card-grouped (_CARD_GROUPS: 4-4-4-4, 4-4-4-4-1..3, 4-4-4-1..4, 4-6-5, 4-6-4, or
    one ungrouped run; and 4-4-5) and passes length, prefix and Luhn, overlapping stretches merged; the groups
    around a card (a short tail, a fifth group, an expiry) stay as they are. Unlike that scan, a run is never taken
    whole without its grouping, so dash-joined SSN shapes on the line above can't be read into a card. quiet is True
    where the last four are a guess: merged stretches ending at different groups, or a shorter card inside
    (_overlong_cards).

    A run with no card that is card-grouped as a whole, with an issuer prefix (card_prefix_ok), or is that with one
    short tail group of 1-3 digits after it, is a misread card: hidden whole (the tail left) as long-number, as the
    round-5 scan hides 4111 1111 1111 1112.

    A run of _ODD_LIST_RUN or more groups of exactly four digits (a date, an expiry or a tail doesn't count), its
    gaps line breaks, commas, slashes, bars, underscores or spaces and not spaces or tabs only, reads as a list of
    numbers (store numbers one per line, a CSV row of IDs, a table): with no card label (_CARD_LABEL) on its line
    before it or on the line above, a card in it must be a whole line of it or a column at the list's edge
    (_odd_column_card), so another stretch across lines or out of a row of IDs isn't taken, and nothing in it is a
    misread card.
    A run whose first group is longer than four digits may hold a card whose first group is fused onto the digits
    before it (Acct 123456784012|8888|8888|1881): the first group's last four and the groups after them, when card-
    grouped and a card, are one too.
    Each start tries at most 19 groups, so this is linear in the run."""
    out = []
    for m in _ODD_RUN.finditer(text):
        raw = m.group(0)
        groups = [(g.start(), g.end()) for g in _CARD_PIECE.finditer(raw)]
        gaps = [raw[z:a] for (_, z), (a, _) in zip(groups, groups[1:])]
        if all(g in _ODD_PLAIN for g in gaps):
            continue  # every gap is one _CARD takes: the round-5 scan's run
        listed = (sum(z - a == 4 for a, z in groups) >= _ODD_LIST_RUN
                  and all(_ODD_LIST_GAP.fullmatch(g) for g in gaps) and not all(_ODD_FLAT_GAP.fullmatch(g) for g in gaps)
                  and not _odd_label_near(text, m.start()))

        def ok(piece, i, j, gaps=gaps, listed=listed, groups=groups):
            if listed and ("\n" in "".join(gaps[i:j]) or (i and "\n" not in gaps[i - 1])
                           or (j < len(gaps) and "\n" not in gaps[j])) and not _odd_column_card(groups, gaps, i, j):
                return False  # in a list with no card label, a card is a whole line of it, or an edge column
            return _odd_card_ok(piece)
        norm, ng = "", []  # the run with single-space gaps, and its groups
        for a, z in groups:
            norm += " " if norm else ""
            ng.append((len(norm), len(norm) + z - a))
            norm += raw[a:z]
        cards = []
        for i in range(len(ng)):
            b = _longest_stretch(norm, ng, (i,), len(ng), ok)
            if not b:
                continue
            if cards and b[0] <= cards[-1][1]:
                cards[-1] = (cards[-1][0], max(cards[-1][1], b[1]), cards[-1][2] or b[1] != cards[-1][1])
            else:
                cards.append((b[0], b[1], False))
        lead = ng[0][1] - ng[0][0]
        if lead > 4 and not (cards and cards[0][0] == 0) and not listed:
            # a card whose first group is fused onto the digits before it (an account value: Acct 123456784012|...):
            # the last four of the first group and the groups after it, when they are a card
            best = None
            for j in range(1, min(len(ng), 5)):
                if _odd_card_ok(norm[ng[0][1] - 4:ng[j][1]]):
                    best = j
            if best is not None and not (cards and cards[0][0] <= best):
                out.append((m.start() + groups[0][1] - 4, m.start() + groups[best][1], "card", False))
        if not cards and not listed:
            ends = [len(ng)] + ([len(ng) - 1] if len(ng) > 1 and ng[-1][1] - ng[-1][0] <= 3 else [])
            for j in ends:
                piece = norm[:ng[j - 1][1]]
                d = re.sub(r"\D", "", piece)
                if 13 <= len(d) <= 19 and _odd_shape_ok(piece) and card_prefix_ok(d):
                    out.append((m.start(), m.start() + groups[j - 1][1], "long-number", True))
                    break
            continue
        found = [(ng[i][0], ng[j][1], "card") for i, j, _ in cards]
        overlong = _overlong_cards(norm, found)
        for (i, j, ambiguous), (ns, ne, _) in zip(cards, found):
            out.append((m.start() + groups[i][0], m.start() + groups[j][1], "card", ambiguous or (ns, ne) in overlong))
    return out + _dotted_short(text, out)  # and a dotted misread card under 15 digits, which the runs above skip


_LINE_GAP = re.compile(r"[^\S\r\n]*\r?\n[^\S\r\n]*")  # one line break, with or without spaces around it


def _odd_column_card(groups, gaps, i, j):
    """Whether groups i..j of a list run (_odd_cards) may be a card written one group per line beside other
    four-digit groups (fuzz case 48750: ... (3589 / 3060 / 9407 / 3966 then 4229 9548 3179 5658 on that line): four
    groups of four digits, one line break between each, that begin or end the run, the groups before or after them
    on the same line as the first or last (no line break in that gap). A list one number per line is one column of
    six or more, so no four of it are such a stretch."""
    if j - i != 3 or any(z - a != 4 for a, z in groups[i:j + 1]):
        return False
    if not all(_LINE_GAP.fullmatch(g) for g in gaps[i:j]):
        return False
    if i and j < len(gaps):
        return False  # not at the list's edge: a ragged table's column more likely than a card
    return not ((i and "\n" in gaps[i - 1]) or (j < len(gaps) and "\n" in gaps[j]))


# A dotted card-grouped run of 13 or 14 digits (4.4.4.1, 4.4.4.2, 4.6.4), one dot throughout, nothing word-like or
# a dot-, comma- or dash-joined digit on either side: the round-5 scan hides a Luhn-failing dotted run only from 15
# digits.
_DOTTED_SHORT = re.compile(r"(?:(?<![\w.])|(?<=[A-Za-z]\.))(?<!\d[-,])"
                           r"(?:\d{4}\.\d{4}\.\d{4}\.\d{1,2}|\d{4}\.\d{6}\.\d{4})"
                           r"(?!\w)(?![.,-]\d)")


def _dotted_short(text, taken):
    """[(start, end, "long-number", True)] for each dotted card-grouped run of 13 or 14 digits (_DOTTED_SHORT) that
    fails Luhn and starts with a card issuer's prefix at any length (_issuer_prefix, as the spaced form 4111 1111
    1111 12 is hidden; with no prefix at all a dotted date or build number stays), not overlapping taken: a misread
    card, as the round-5 scan hides 4111.1111.1111.1112. A dot before it only after a word of up to 8 letters with
    nothing word-like or a dot before that (No.4111...). Thousands, versions, IP addresses, dates and decimals have
    groups shorter than four or other lengths, so they stay."""
    out, at = [], None
    for m in _DOTTED_SHORT.finditer(text):
        d = m.group(0).replace(".", "")
        if text[m.start() - 1:m.start()] == ".":  # No.4111...: only a word of letters before the dot, nothing before it
            k = m.start() - 1
            while k and text[k - 1].isascii() and text[k - 1].isalpha():
                k -= 1
            if m.start() - 1 - k > 8 or (k and (text[k - 1].isalnum() or text[k - 1] in "._")):
                continue
        if not _issuer_prefix(d) or luhn_ok(d):
            continue
        if at is None:
            at = _Spans((a, z) for a, z, _ in _union([(s, e, "long-number") for s, e, _, _ in taken]))
        if not at.overlapping(m.start(), m.end()):
            out.append((m.start(), m.end(), "long-number", True))
    return out


def _odd_tag(text, s, e, kind, quiet, glued):
    """The tag for an odd-separator card or number (_odd_cards): a card's last four when they are no guess (not
    quiet) and no glued SSN shape or chain link reaches into it (glued: whether one does); [CARD] or [NUMBER]
    otherwise."""
    if kind == "card" and not quiet and not glued:
        return _tag("card", text[s:e])
    return "[CARD]" if kind == "card" else TAGS[kind]


def _odd_bare(spans_at, odd):
    """The (start, end) in spans_at, sorted [(start, end, kind)] of spans whose tags show digits, that overlap an
    odd-separator value (odd: [(start, end)]): such a tag must lose its digits, since its last four could be the
    card's (Acct 12345678 4012|8888|8888|1881 reaches the card's first group; Acct 4111 1111 then the card's other
    two groups on the next line holds its middle). A card span lying inside the value keeps its tag: it is that card,
    or a card inside it, as the round-5 scan tagged it."""
    starts = [s for s, _, _ in spans_at]
    ends = [e for _, e, _ in spans_at]
    out = set()
    for os_, oe in odd:
        for i in range(bisect.bisect_right(ends, os_), bisect.bisect_left(starts, oe)):
            s, e, k = spans_at[i]
            if not (k == "card" and os_ <= s and e <= oe):
                out.add((s, e))
    return out


def _context(text):
    """(round-5 spans, glued SSNs, quiet, overlong) for text."""
    info = {}
    base = _base_find_spans(text, info)
    glued = _union(_glued_extra(text, info["cards"]) + _fused_ssns(text))  # overlapping shapes: one span
    return base, glued, _Spans(info["quiet"]), _Spans(_overlong_cards(text, info["cards"]))


def find_spans(text):
    """Non-overlapping spans [(start, end, kind, tag)], sorted by start: the round-5 spans, a glued SSN's digits they
    left hidden as that SSN, and a card or account tag without digits where its last four could be an SSN's (the
    value holds or touches one) or a guess (an ambiguous or overlong card). A glued SSN another kind's span hid whole
    is cut out of that span as its own (_split_absorbed), so counts() shows it. Then what redact's re-scans of its own
    output hide that these left showing (_rescanned): a span can end inside a dash-joined run, and the rest of the run
    only matches once the span is a tag (12345 then 273-81-6495-531-72-4086 after a DL label: the license value takes
    the first shape and its dash, and the second shape, after a dash, is no SSN until that dash is gone). Last, each
    shape of a dash-joined chain that holds a valid one, hidden whole (_chained), as redact hides it: each of its
    passes reaches one link further, so past its pass cap the rest of a longer chain would show. Then each card written
    with a separator the round-5 scan doesn't take (_odd_cards), hidden as redact hides it (_with_odd_cards). Then
    the rest of an e-mail address a higher-priority span cut into (_email_rest). Then each labelled card security
    code still showing (_code_rest), as a held card-code. Last, each IBAN (_with_ibans), as one [IBAN] span over
    the spans inside it."""
    return _with_ibans(text, _spans_before_ibans(text))


def _spans_before_ibans(text):
    """find_spans without its last step, the IBANs (_with_ibans): redact takes them from here too."""
    ctx = _context(text)
    later = _rescans(text, ctx[0])
    spans = _rescanned(text, _first_spans(text, ctx), later)
    spans = _with_odd_cards(text, _chained(text, spans, ctx[1], later), ctx[1] + _shape_links(text))
    covered = _Spans((s, e) for s, e, _, _ in spans)
    emailed = _Spans((s, e) for s, e, k, _ in spans if k == "email")
    rest = _email_rest(text, lambda k: not covered.overlapping(k, k + 1), lambda k: bool(emailed.overlapping(k, k + 1)))
    if rest:
        first = next((a, z) for a, z, c in rest)
        spans = sorted(spans + [(a, z, "email", TAGS["email"] if c else _Piece(TAGS["email"], first, False))
                                for a, z, c in rest])
        covered = _Spans((s, e) for s, e, _, _ in spans)
    codes = _code_rest(text, lambda k: not covered.overlapping(k, k + 1))
    if codes:
        out, first = [], None
        for a, z, c in codes:
            first = (a, z) if c else first
            out.append((a, z, "card-code", _tag("card-code") if c else _Piece(_tag("card-code"), first, False)))
        spans = sorted(spans + out)
    return _with_carried(spans, _carried(text, spans))


# the kinds of span that keep a value found after redact's passes from being counted again (_carried): its own, and
# for a card code, a value its digits belong to (a card or number run a table token sits in, an e-mail address's
# local part: cvv 123@example.com is the address)
_CARRY_SAME = {"card-code": ("card-code", "card", "long-number", "email"), "card": ("card", "long-number"),
               "long-number": ("card", "long-number")}


def _carried(text, spans):
    """[(index in spans, kind)]: each value found after redact's passes (a card security code, _card_codes; an
    odd-separator card or misread number, _odd_cards) whose letters and digits spans hide whole with no span of its
    own kind on it (_CARRY_SAME) (an address label's value reaching over CVV: 123, a re-scan's span over a dotted misread card):
    its count rides on the span hiding its first digit, so a held code still holds its file and no count is lost.
    spans: sorted, non-overlapping."""
    found = [(s, e, "card-code") for s, e in _card_codes(text)]
    found += [(s, e, k) for s, e, k, _ in _odd_cards(text)]
    if not found:
        return []
    starts, ends = [s for s, _, _, _ in spans], [e for _, e, _, _ in spans]
    out = []
    for vs, ve, kind in sorted(found):
        inside = range(bisect.bisect_right(ends, vs), bisect.bisect_left(starts, ve))
        if not inside or any(spans[i][2] in _CARRY_SAME[kind] for i in inside):
            continue
        cover = _Spans(spans[i][:2] for i in inside)
        chars = [k for k in range(vs, ve) if text[k].isalnum()]
        if chars and all(cover.overlapping(k, k + 1) for k in chars):
            first = chars[0]
            out.append((next(i for i in inside if spans[i][0] <= first < spans[i][1]), kind))
    return out


def _with_carried(spans, carried):
    """spans with each carried kind (_carried: [(index, kind)]) added to its span's tag as a tuple extra, as an IBAN
    another span hid whole rides on it (_with_ibans): counts() counts it once."""
    if not carried:
        return spans
    spans = list(spans)
    for i, kind in carried:
        cs, ce, ck, ct = spans[i]
        if isinstance(ct, _Piece):
            had = ct.extra if isinstance(ct.extra, tuple) else ((ct.extra,) if ct.extra else ())
            ct = _Piece(str(ct), ct.whole, ct.counted, had + (kind,))
        else:
            ct = _Piece(ct, (cs, ce), True, (kind,))
        spans[i] = (cs, ce, ck, ct)
    return spans


def _with_odd_cards(text, spans, glued):
    """spans (sorted, non-overlapping) plus each odd-separator card or misread number (_odd_cards), as redact hides it
    after its passes: each stretch of it spans left showing, from its first digit to its last, as its kind, counted
    once (the first stretch). A card's tag shows its last four only when they are no guess and no glued SSN shape or
    chain link (glued) reaches into it (_odd_tag); a span with last four that runs into one without lying inside it
    loses its digits (_odd_bare)."""
    cards = _odd_cards(text)
    if not cards:
        return spans
    glued_at = _Spans((s, e) for s, e, _ in glued)
    bare = _odd_bare([(s, e, k) for s, e, k, t in spans if "-last4:" in t], [(s, e) for s, e, _, _ in cards])
    if bare:
        out = []
        for s, e, k, t in spans:
            if (s, e) in bare:
                b = f"[{k.upper()}]"
                t = _Piece(b, t.whole, t.counted, t.extra) if isinstance(t, _Piece) else b
            out.append((s, e, k, t))
        spans = out
    covered = _Spans((s, e) for s, e, _, _ in spans)
    added = []
    for cs, ce, kind, q in cards:
        tag, first, pos = _odd_tag(text, cs, ce, kind, q, bool(glued_at.overlapping(cs, ce))), None, cs
        for ts, te in covered.overlapping(cs, ce) + [(ce, ce)]:
            digits = [k for k in range(pos, min(ts, ce)) if text[k].isdigit()]
            if digits:
                a, z = digits[0], digits[-1] + 1
                if first is None:
                    first = (a, z)
                    added.append((a, z, kind, tag))
                else:
                    added.append((a, z, kind, _Piece(tag, first, False)))
            pos = max(pos, te)
    return sorted(spans + added) if added else spans


_LINK = re.compile(r"(\d{3})-(\d{2})-(\d{4})(?!\d)")  # a ddd-dd-dddd shape, fused onto digits before it or not
_LINK_END = re.compile(r"(\d{3})-(\d{2})-(\d{4})(?=\d)")  # a chain's last shape, fused onto digits after it
_FUSED_DIGITS = 19  # digits fused onto a chain's end shape hidden with it, at most (the longest card)


def _chain_links(text):
    """Sorted [(start, end, kind)]: the links of each chain of two or more ddd-dd-dddd shapes joined by single dashes
    (273-81-6495-531-72-4086; the first may be fused onto digits before it, the last onto digits after it) that holds
    a valid one, whatever reaches into it: each valid shape as its kind, each invalid one (000-12-3456) as long-number,
    so an invalid link neither ends the chain nor shows its digits (hidden as a number, not counted). A chain of
    invalid shapes only is no SSN and gets nothing. Digits an invalid end shape is fused onto (12345 then
    000-12-3456-...) are part of that long-number link, as _fused_ssns hides a valid shape's run; a valid one's are
    _fused_ssns' own. A first shape that reads as a year-month stub (2030-01-1234-..., _year_month_stub) is no link,
    unless an SSN or taxpayer-ID label sits before it, as in _fused_ssns.
    Past a double dash or a space the shapes are a separate value, which follows the same rule on its own. One sweep:
    each search starts past the last chain, and each link is matched once."""
    out, pos = [], 0
    while True:
        m = _LINK.search(text, pos)
        if not m:
            return out
        run = []
        while m:
            run.append([m.start(), m.end(), ssn_kind(*m.groups()) or "long-number"])
            pos = m.end()
            m = _LINK.match(text, pos + 1) if text[pos:pos + 1] == "-" else None
        if run and text[pos:pos + 1] == "-":  # a last shape fused onto digits after it
            m = _LINK_END.match(text, pos + 1)
            if m:
                run.append([m.start(), m.end(), ssn_kind(*m.groups()) or "long-number"])
                pos = m.end()
        s0 = run[0][0]
        if _year_month_stub(text, s0) and not _FUSED_LABEL.search(text, max(0, s0 - 41), s0 - 1):
            run.pop(0)  # as _fused_ssns reads it: a dated reference, unless an SSN or taxpayer-ID label is before it
        if len(run) < 2 or all(k == "long-number" for _, _, k in run):
            continue
        first, last = run[0], run[-1]
        if first[2] == "long-number":  # the digits the first shape is fused onto, unless they are a longer number
            head = first[0]
            while head > 0 and first[0] - head < _FUSED_DIGITS and text[head - 1].isdigit():
                head -= 1
            if not (head > 0 and text[head - 1].isdigit()):
                first[0] = head
        if last[2] == "long-number":  # and the digits the last is fused onto, the same way
            tail = last[1]
            while tail < len(text) and tail - last[1] < _FUSED_DIGITS and text[tail].isdigit():
                tail += 1
            if not (tail < len(text) and text[tail].isdigit()):
                last[1] = tail
            pos = max(pos, tail)
        out.extend(tuple(r) for r in run)


def _shape_links(text):
    """Sorted [(start, end, kind)]: the links of every chain (_chain_links), every lone valid shape (_lone_ssns) and
    every split SSN, labelled EIN and dash-touched routing number (_split_links), each once (a valid chain link is a
    lone shape too)."""
    return sorted(set(_chain_links(text)) | set(_lone_ssns(text)) | set(_split_links(text)))


# A 3-2-4 shape split by a single space, dot or slash, or a spaced dash, the same in both gaps (531 72 4086,
# 531.72.4086, 531/72/4086, 531 - 72 - 4086); an EIN's 2-7 split by a space or a dot after an EIN label; a 9-digit run.
_SPLIT_SSN = re.compile(r"(?<!\d)(\d{3})( - |[ ./])(\d{2})\2(\d{4})(?!\d)")
_SPLIT_EIN = re.compile(r"(?i:\b(?:f?ein|employer\s+identification(?:\s+(?:number|no\.?|#))?"
                        r"|employer\s+id(?:\s+(?:number|no\.?|#))?"
                        r"|fed(?:eral|\.)?\s*(?:tax|employer)\s*id(?:entification)?(?:\s+(?:number|no\.?|#))?))"
                        r"\W{0,6}?(?<!\d)(\d{2})[ .](\d{7})(?!\d)")
_SPLIT_NINE = re.compile(r"(?<!\d)\d{9}(?!\d)")
# a digit group touching a value: right beside it, or across one of the gaps a split shape is written with
_SPLIT_TOUCH = ("", " ", ".", "/", "-", " - ")


def _bare_token(text, k, step):
    """Whether the token holding the digit text[k], read from k away from the value (step -1: leftwards) up to
    whitespace or the text's edge, is digits only: a bare number (12, 4086), not a date, time or dashed ID."""
    while 0 <= k < len(text) and not text[k].isspace():
        if not text[k].isdigit():
            return False
        k += step
    return True


def _split_touched(text, s, e, hidden):
    """Whether text[s:e] would be cut out of a longer run (1 531 72 4086 2, a table row): a digit glued to it, or a
    bare digit token (_bare_token) across a single space, dot, slash or dash (spaced or not) whose touching digit
    no other value hides (hidden(position) False). A neighbour hidden as a license, card, account or another split
    SSN, or a token holding other characters (2030-01-05, 12:34:56, 531-72-4087), doesn't block it."""
    for gap in _SPLIT_TOUCH:
        k = s - len(gap) - 1
        if k >= 0 and text[k].isdigit() and text[k + 1:s] == gap and (
                not gap or (_bare_token(text, k, -1) and not hidden(k))):
            return True
        k = e + len(gap)
        if k < len(text) and text[k].isdigit() and text[e:k] == gap and (
                not gap or (_bare_token(text, k, 1) and not hidden(k))):
            return True
    return False


_SPLIT_HIDDEN = [None, None]  # (text, _Spans): the last text's hidden spans, kept for the repeated _shape_links calls


def _split_hidden(text, cands):
    """hidden(position) for _split_touched: whether the round-5 spans, an odd-separator card (_odd_cards) or another
    split candidate (cands: [(start, end, kind)], sorted, not overlapping) hides it. The scans run once per text, and
    only when asked."""
    spans, others = None, _Spans((a, z) for a, z, _ in cands)

    def hidden(k):
        nonlocal spans
        if spans is None:
            if _SPLIT_HIDDEN[0] is text:
                spans = _SPLIT_HIDDEN[1]
            else:
                taken = [(a, z) for a, z, _, _ in _base_find_spans(text)]
                taken += [(a, z) for a, z, _, _ in _odd_cards(text)]
                spans = _Spans((a, z) for a, z, _ in _union([(a, z, "long-number") for a, z in taken]))
                _SPLIT_HIDDEN[:] = [text, spans]
        return bool(spans.overlapping(k, k + 1) or others.overlapping(k, k + 1))
    return hidden


def _split_links(text, lo=0, hi=None, window=False):
    """Sorted [(start, end, kind)] of values written in gaps the round-5 scan doesn't take, as ssn, itin, ein or
    routing, found in text[lo:hi] (the gaps and labels read from the whole text): a valid 3-2-4 SSN or ITIN split by a
    single space, dot or slash or by a spaced dash, the same in both gaps, that no bare digit group showing touches
    (_split_touched; a window's quick check, for a tag's digits, lets no bare neighbour block it); a 2-7 EIN split by
    a space or a dot after an EIN, employer ID or federal tax ID label, the same way; and a 9-digit run passing the ABA checksum that a dash touches with no digit glued to it (ABA-111111118, 111111118-22),
    outside the mail transport headers, as _NINE's (in a window's quick check inside them too: each call would
    otherwise read the whole text's headers). Hidden as lone shapes are (_shape_links)."""
    hi = len(text) if hi is None else hi
    ssns = [(m.start(), m.end(), k) for m in _SPLIT_SSN.finditer(text, lo, hi)
            for k in (ssn_kind(m.group(1), m.group(3), m.group(4)),) if k]
    eins = [(m.start(1), m.end(2), "ein") for m in _SPLIT_EIN.finditer(text, lo, hi)]
    hidden = (lambda k: True) if window else _split_hidden(text, ssns + eins)
    out = [(s, e, k) for s, e, k in ssns + eins if not _split_touched(text, s, e, hidden)]
    transport = None
    for m in _SPLIT_NINE.finditer(text, lo, hi):
        s, e = m.span()
        dashed = (s and text[s - 1] == "-") or text[e:e + 1] == "-"
        if not dashed or (s and text[s - 1].isdigit()) or text[e:e + 1].isdigit() or not aba_ok(m.group(0)):
            continue
        if transport is None:
            transport = [] if window else transport_header_spans(text)
        if not any(a <= s < z for a, z in transport):
            out.append((s, e, "routing"))
    return sorted(out)


def _chained(text, spans, glued, later=()):
    """spans (sorted, non-overlapping) plus each shape of a dash-joined chain and each lone valid shape (_shape_links)
    that no glued shape holds, hidden whole as its kind, as redact hides it: a shape another kind's span hides is cut
    out of it (_split_absorbed), so it counts once, and each stretch of it spans left showing is added, counted once (the first,
    unless a span of its kind already holds part of it). An EIN or routing link a glued run reaches into keeps the
    stretches it left (_unglued_links); one whose digits redact's re-scans (later, from _rescans) all hid is no new
    value, as redact counts it (_split_rescanned). One sweep, with bisection:
    near-linear."""
    glued_at = _Spans((s, e) for s, e, _ in glued)
    links = _split_rescanned(text, _unglued_links(text, _shape_links(text), glued_at), later)
    if not links:
        return spans
    spans = _split_absorbed(spans, links)
    covered = _Spans((s, e) for s, e, _, _ in spans)
    ssns = _Spans((s, e) for s, e, k, _ in spans if k in ("ssn", "itin"))
    added = []
    for gs, ge, gk in links:
        # an invalid link is hidden as part of the chain, not counted as a value of its own
        first = (gs, ge) if gk == "long-number" else (ssns.overlapping(gs, ge) or [None])[0]
        pos = gs
        for ts, te in covered.overlapping(gs, ge) + [(ge, ge)]:
            if pos < ts and re.search(r"\d", text[pos:ts]):
                if first is None:
                    first = (pos, ts)
                    added.append((pos, ts, gk, TAGS[gk]))
                else:
                    added.append((pos, ts, gk, _Piece(TAGS[gk], first, False)))
            pos = max(pos, te)
    return sorted(spans + added) if added else spans


def _unglued_links(text, links, glued_at):
    """links (_shape_links) that no glued shape or run (glued_at, a _Spans) holds, as they were; and of each EIN or
    routing link one reaches into (a fused shape's neighbour run stops at _FUSED_RUN digits, inside it), the stretches
    it left, from digit to digit: the first as its kind, the rest as long-number, hidden and not counted, so the value
    counts once."""
    out = []
    for s, e, k in links:
        hits = glued_at.overlapping(s, e)
        if not hits:
            out.append((s, e, k))
            continue
        if k not in ("ein", "routing"):
            continue
        pos = s
        for ts, te in hits + [(e, e)]:
            m = re.search(r"\d(?:.*\d)?", text[pos:min(ts, e)]) if pos < ts else None
            if m:
                out.append((pos + m.start(), pos + m.end(), k))
                k = "long-number"
            pos = max(pos, te)
    return sorted(out)


def _split_rescanned(text, links, later):
    """links without each EIN or routing link (_split_links) whose digits redact's re-scans (later: (kind, positions)
    from _rescans) all hid: redact never sees its digits, so it counts nothing for it."""
    if not later or not any(k in ("ein", "routing") for _, _, k in links):
        return links
    hidden = {o for _, pos in later for o in pos}
    return [(s, e, k) for s, e, k in links if k not in ("ein", "routing")
            or not all(o in hidden for o in range(s, e) if text[o].isdigit())]


def _rescans(text, base, max_passes=3):
    """redact's re-scans, as _redact_map makes them (each pass's round-5 spans, replaced by their tags, and the result
    scanned again), without the rest of its work: [(kind, positions in text of the characters it hid)] for each span
    a pass after the first found. base is the first pass's spans, _base_find_spans(text)."""
    later, chars, orig = [], list(text), list(range(len(text)))
    for p in range(max_passes):
        if p:
            base = _base_find_spans("".join(chars))
            later.extend((k, [o for o in orig[s:e] if o is not None]) for s, e, k, _ in base)
        if not base:
            break
        nc, no, pos = [], [], 0
        for s, e, _, tag in base:
            nc += chars[pos:s] + list(tag)
            no += orig[pos:s] + [None] * len(tag)
            pos = e
        chars, orig = nc + chars[pos:], no + orig[pos:]
    return later


def _first_spans(text, ctx):
    """find_spans' spans from one scan of text (ctx: _context(text))."""
    base, glued, quiet, overlong = ctx
    taken = _Spans((s, e) for s, e, _, _ in base)
    added = []
    for gs, ge, gk in glued:
        pos, first = gs, None
        for ts, te in taken.overlapping(gs, ge) + [(ge, ge)]:
            m = re.search(r"\d(?:.*\d)?", text[pos:ts]) if pos < ts else None
            if m:  # a glued value a round-5 span splits counts once, on its first stretch, as redact counts it
                a, z = pos + m.start(), pos + m.end()
                added.append((a, z, gk, TAGS[gk] if first is None else _Piece(TAGS[gk], first, False)))
                first = first or (a, z)
            pos = max(pos, te)
    ssns = _Spans([(s, e) for s, e, k, _ in base if k in ("ssn", "itin")])
    glued_at = _Spans((s, e) for s, e, _ in glued)

    def in_ssn(k):
        return bool(ssns.overlapping(k, k + 1) or glued_at.overlapping(k, k + 1))

    out = []
    for s, e, k, tag in base:
        if "-last4:" in tag and (glued_at.overlapping(s, e) or _digitless(k, s, e, text, quiet, overlong, in_ssn)):
            tag = f"[{k.upper()}]"
        out.append((s, e, k, tag))
    return _split_absorbed(sorted(out + added), glued)


class _Piece(str):
    """The tag of a piece cut out of a span (_split_absorbed): whole is the span it was cut from. counts() skips a
    piece whose counted is False and adds extra once: a kind (the cut span's kind rides on its first SSN piece, so the
    span counts once even when the SSN took all of it), or a tuple of kinds (an IBAN another span hid whole rides on
    that span, whose tag becomes a _Piece of itself: _with_ibans), each counted once."""

    def __new__(cls, tag, whole, counted=True, extra=None):
        out = super().__new__(cls, tag)
        out.whole, out.counted, out.extra = whole, counted, extra
        return out

    def __reduce__(self):  # copy.deepcopy and pickle keep the marker, so a copied span list still counts once
        return (_Piece, (str(self), self.whole, self.counted, self.extra))


def _split_absorbed(spans, glued):
    """spans (sorted, non-overlapping) with each glued SSN or ITIN that no span of its kind touches (a span of another
    kind, an account or a card's run, hid all its digits) cut out of the first span hiding it, as its kind, so the
    counts show it once. The pieces cover what the span covered: nothing shows that was hidden. The pieces around the
    cut keep the span's kind and tag, and the span is counted once, on its first SSN piece (_Piece), as redact counts
    it. One sweep, with bisection: near-linear."""
    starts, ends = [s for s, _, _, _ in spans], [e for _, e, _, _ in spans]
    ssns = _Spans((s, e) for s, e, k, _ in spans if k in ("ssn", "itin"))
    cuts = {}
    for gs, ge, gk in glued:
        if gk not in ("ssn", "itin") or ssns.overlapping(gs, ge):
            continue
        i = bisect.bisect_right(ends, gs)  # the first span ending past gs: the first one hiding the shape, if any
        if i < len(spans) and starts[i] < ge:
            cuts.setdefault(i, []).append((max(starts[i], gs), min(ends[i], ge), gk))
    if not cuts:
        return spans
    out = []
    for i, (s, e, k, tag) in enumerate(spans):
        if i not in cuts:
            out.append((s, e, k, tag))
            continue
        # a piece a cut already made (_chained cuts after _first_spans did) keeps its span: its count rides elsewhere
        whole, extra = (tag.whole, None) if getattr(tag, "counted", True) is False else ((s, e), k)
        pos = s
        for a, z, gk in cuts[i]:
            if pos < a:
                out.append((pos, a, k, _Piece(tag, whole, False)))
            out.append((a, z, gk, _Piece(TAGS[gk], whole, True, extra)))
            pos, extra = z, None
        if pos < e:
            out.append((pos, e, k, _Piece(tag, whole, False)))
    return out


def _rescan_tag(kind):
    """The tag for a span a re-scan found: no digits, since its value may run on under an earlier tag."""
    if kind in HOLD_KINDS:
        return "[SECRET]"
    return f"[{kind.upper()}]" if kind in ("card", "account") else TAGS[kind]


def _rescanned(text, spans, later):
    """spans (sorted, non-overlapping) plus, for each span redact's re-scans found (later: (kind, positions in text of
    the characters it hid, ascending)), each stretch it hid that spans left showing and that holds a letter or digit,
    whole (an ID's letters as well as its digits), as its kind: the first counted, the rest _Piece with counted False,
    so it counts once as redact counts it. Nothing is clipped, so every letter and digit redact hides is covered. One
    sweep, with bisection: near-linear."""
    covered = _Spans((s, e) for s, e, _, _ in spans)
    added = []
    for kind, pos in later:
        runs = []
        for o in pos:  # the hidden characters, as runs of neighbouring positions (a tag sat between two runs)
            if runs and o == runs[-1][1]:
                runs[-1][1] = o + 1
            else:
                runs.append([o, o + 1])
        tag, first = _rescan_tag(kind), None
        for a, z in runs:
            p = a
            for ts, te in covered.overlapping(a, z) + [(z, z)]:
                q = min(ts, z)
                if p < q and _ALNUM.search(text, p, q):  # the whole stretch it hid, letters too, if it holds one
                    if first is None:
                        first = (p, q)
                        added.append((p, q, kind, tag))
                    else:
                        added.append((p, q, kind, _Piece(tag, first, False)))
                p = max(p, te)
    return sorted(spans + added) if added else spans


_ALNUM = re.compile(r"[^\W_]")  # a letter or digit


def counts(spans):
    """Spans per kind; a span cut into pieces around a glued SSN (_Piece) counts once."""
    c = Counter(k for _, _, k, tag in spans if getattr(tag, "counted", True))
    for _, _, _, tag in spans:
        extra = getattr(tag, "extra", None)
        if extra:  # a kind, or a tuple of them (an IBAN's count riding on a span that hid it whole: _with_ibans)
            c.update(extra if isinstance(extra, tuple) else (extra,))
    return dict(c)


def has_credentials(c):
    return any(k in HOLD_KINDS for k in c)


def redact(text, max_passes=3):
    """(redacted text, counts per kind). Runs the round-5 redaction as it was (find its spans, replace them, re-scan
    the result so an overlap can't leave a value behind), tracking where each character came from; then a tag whose
    last four could be an SSN's or a guess loses its digits, and a glued SSN's digits still showing are hidden. A
    re-scan's span counts only where it hides what the first pass left showing, as find_spans counts it."""
    red, total, _ = _redact_map(text, max_passes)
    return red, total


def _redact_map(text, max_passes=3):
    """redact's work: (redacted text, counts, positions in text of the characters left as they were)."""
    total = Counter()
    chars, orig, tid = list(text), list(range(len(text))), [None] * len(text)
    bare = {}  # tag id -> the digitless tag, for tags that must lose their digits
    glued = None
    as_ssn = set()
    later, ctx0 = [], None  # a re-scan's spans, counted after the passes as find_spans counts them (_rescanned)
    cur, n = text, 0
    for p in range(max_passes):
        base, g, quiet, overlong = _context(cur)
        if p == 0:
            glued, ctx0 = g, (base, g, quiet, overlong)
        if not base:
            break
        if p == 0:
            total.update(k for _, _, k, _ in base)
            as_ssn.update(o for s, e, k, _ in base if k in ("ssn", "itin") for o in range(s, e))  # where one counted
        else:
            later.extend((k, [o for o in orig[s:e] if o is not None]) for s, e, k, _ in base)
        glued_at = _Spans((s, e) for s, e, _ in glued)
        ssns = _Spans([(s, e) for s, e, k, _ in base if k in ("ssn", "itin")])

        def in_ssn(k):
            o = orig[k]
            return bool(ssns.overlapping(k, k + 1) or (o is not None and glued_at.overlapping(o, o + 1)))

        nc, no, nt, pos = [], [], [], 0
        for s, e, k, tag in base:
            nc += chars[pos:s]
            no += orig[pos:s]
            nt += tid[pos:s]
            if "-last4:" in tag:
                touches = any(o is not None and glued_at.overlapping(o, o + 1) for o in orig[s:e])
                if touches or _digitless(k, s, e, cur, quiet, overlong, in_ssn):
                    bare[n] = f"[{k.upper()}]"
            nc += list(tag)
            no += [None] * len(tag)
            nt += [n] * len(tag)
            n += 1
            pos = e
        chars, orig, tid = nc + chars[pos:], no + orig[pos:], nt + tid[pos:]
        cur = "".join(chars)
    # a re-scan's span counts only where it hides a letter or digit the first pass's spans and the glued SSNs left
    # showing, as find_spans counts it (_rescanned): a tag read as a label ([SSN] then 128412032-10-1101) must not
    # count the digits of a value already counted once
    added = set()
    if later:
        first = _first_spans(text, ctx0)
        added = set(_rescanned(text, first, later)) - set(first)
        total.update(counts(list(added)))
        as_ssn.update(o for s, e, k, _ in added if k in ("ssn", "itin") for o in range(s, e))
    # each shape of a dash-joined chain, and each lone valid shape a dash or word touches, is hidden too, as a glued
    # shape, whatever reaches into it (_shape_links): for a chain, the
    # passes reach one link further each, so past the pass cap the rest of a longer chain would show, and a chain
    # nothing reaches into would show whole
    glued_at = _Spans((s, e) for s, e, _ in glued)
    links = _unglued_links(text, _shape_links(text), glued_at)
    if links:
        glued = sorted(glued + links)
    quiet_links = {(s, e) for s, e, k in links if k == "long-number"}  # hidden as part of a chain, not counted
    # and each odd-separator card or misread number (_odd_cards), hidden the same way, counted once as its kind: its
    # stretches outside the glued shapes and links (they keep their own kind), a card's tag without digits when one
    # reaches into it (_odd_tag); and a tag with last four that runs into one without lying inside it loses them
    glued_at = _Spans((s, e) for s, e, _ in glued)
    odd_tags, odd_card, odd = {}, {}, []
    cards = _odd_cards(text)
    if cards:
        nxt, after = [len(text)] * (len(chars) + 1), len(text)  # nxt[i]: the first kept position at or after i
        for k in range(len(chars) - 1, -1, -1):
            if orig[k] is not None:
                after = orig[k]
            nxt[k] = after
        nxt[len(chars)] = len(text)
        ranges, k, prev = {}, 0, -1  # each digit-showing tag's hidden range in text: between the kept neighbours
        while k < len(chars):
            if tid[k] is None:
                prev = orig[k] if orig[k] is not None else prev
                k += 1
                continue
            j = k
            while j < len(chars) and tid[j] == tid[k]:
                j += 1
            m = re.match(r"\[([A-Z-]+?)-last4:", "".join(chars[k:j]))
            if m:
                ranges[(prev + 1, nxt[j])] = (tid[k], m.group(1))
            k = j
        at = sorted((a, z, kind.lower()) for (a, z), (_, kind) in ranges.items())
        for r in _odd_bare(at, [(s, e) for s, e, _, _ in cards]):
            t, kind = ranges[r]
            bare.setdefault(t, f"[{kind}]")
        for cs, ce, kind, q in cards:
            hits = glued_at.overlapping(cs, ce)
            tag = _odd_tag(text, cs, ce, kind, q, bool(hits))
            pos = cs
            for ts, te in hits + [(ce, ce)]:
                if pos < ts and any(text[k].isdigit() for k in range(pos, min(ts, ce))):
                    odd.append((pos, min(ts, ce), kind))
                    odd_tags[odd[-1][:2]], odd_card[odd[-1][:2]] = tag, (cs, ce)
                pos = max(pos, te)
        glued = sorted(glued + odd)
    # then the tags that lose their digits, and each stretch of a glued SSN's digits still showing, hidden as it
    glued_at = _Spans((s, e) for s, e, _ in glued)
    kinds = {(s, e): k for s, e, k in glued}
    out, i, seen, kept, kept_at = [], 0, set(), [], {}
    while i < len(chars):
        t, o = tid[i], orig[i]
        if t is not None and t in bare:
            j = i
            while j < len(chars) and tid[j] == t:
                j += 1
            run = "".join(chars[i:j])  # the whole tag, or what a later pass left of it
            out.append(bare[t] if run.startswith("[") and run.endswith("]") else re.sub(r"\d", "", run))
            i = j
            continue
        hit = glued_at.overlapping(o, o + 1) if o is not None and chars[i].isdigit() else []
        if hit:
            gs, ge = hit[0]
            j = last = i
            while j < len(chars) and orig[j] is not None and gs <= orig[j] < ge:
                if chars[j].isdigit():
                    last = j
                j += 1
            out.append(odd_tags[(gs, ge)] if (gs, ge) in odd_tags else TAGS[kinds[(gs, ge)]])
            key = odd_card.get((gs, ge), (gs, ge))  # an odd card's stretches count once, as the card
            if key not in seen:
                seen.add(key)
                if (gs, ge) not in quiet_links:
                    total[kinds[(gs, ge)]] += 1
            i = last + 1
            continue
        out.append(chars[i])
        if o is not None:
            kept.append(o)
            kept_at[o] = len(out) - 1
        i += 1
    # a glued SSN or ITIN whose digits another span hid whole (an account or card run reaching over it) is counted
    # too, once: unless its digits showed above or a span of its kind already took part of it
    for gs, ge, gk in glued or ():
        if gk in ("ssn", "itin") and (gs, ge) not in seen and not any(o in as_ssn for o in range(gs, ge)):
            total[gk] += 1
    # and a glued shape's neighbour run a re-scan hid whole, where the first pass left a digit of it showing: counted
    # as find_spans counts it (_first_spans), not dropped because a re-scan's span (one it doesn't count) took it
    if later:
        taken = _Spans((s, e) for s, e, _, _ in ctx0[0])
        for gs, ge, gk in ctx0[1]:
            if gk not in ("ssn", "itin") and (gs, ge) not in seen:
                pos = gs
                for ts, te in taken.overlapping(gs, ge) + [(ge, ge)]:
                    if pos < ts and re.search(r"\d", text[pos:ts]):
                        total[gk] += 1
                        break
                    pos = max(pos, te)
    # last, the rest of an e-mail address a higher-priority span cut into (_email_rest), as find_spans hides it
    emailed = {o for s, e, k, _ in list(ctx0[0] if ctx0 else ()) + list(added) if k == "email" for o in range(s, e)}
    rest = _email_rest(text, kept_at.__contains__, emailed.__contains__)
    # and each labelled card security code still showing (_code_rest), as find_spans hides it
    in_rest = {o for a, z, _ in rest for o in range(a, z)}
    codes = _code_rest(text, lambda o: o in kept_at and o not in in_rest)
    if rest or codes:
        drop, tag_at = set(), {}
        for kind, tag, found in (("email", TAGS["email"], rest), ("card-code", _tag("card-code"), codes)):
            for a, z, counted in found:
                total[kind] += counted
                drop.update(kept_at[o] for o in range(a, z))
                tag_at[kept_at[a]] = tag
        new, at = [], {}
        for o in kept:  # kept_at, inverted: each kept character's position in text, by its index in out
            at[kept_at[o]] = o
        kept_at = {}
        for j, c in enumerate(out):
            if j in tag_at:
                new.append(tag_at[j])
            elif j not in drop:
                if j in at:
                    kept_at[at[j]] = len(new)
                new.append(c)
        out = new
        kept = [o for o in kept if o in kept_at]
    # a card code or odd-separator value other spans hid whole: counted once, as find_spans carries it (_carried)
    pre = None
    if any((cs, ce) not in seen for cs, ce, _, _ in cards) or \
            sum(c for _, _, c in codes) < len(_card_codes(text)):
        pre = _spans_before_ibans(text)
        total.update(k for _, _, _, t in pre if isinstance(getattr(t, "extra", None), tuple) for k in t.extra)
    # last, each IBAN, as find_spans hides it (_iban_plan, on the spans find_spans has before it): one [IBAN] in place
    # of everything between the characters left showing around it, or each stretch of it still showing
    if _IBAN.search(text) and _iban_spans(text):
        pre = pre if pre is not None else _spans_before_ibans(text)
        plan = _iban_plan(text, pre)
        if plan:
            out, kept = _redact_ibans(plan, out, kept, kept_at)
            for _, _, absorbed, pieces, carrier in plan:
                if absorbed is not None:
                    total.subtract(counts([pre[i] for i in absorbed]))
                total["iban"] += 1  # once, however it is hidden (_iban_plan)
            total = Counter({k: n for k, n in total.items() if n})
    return "".join(out), dict(total), kept


def _redact_ibans(plan, out, kept, kept_at):
    """(out, kept) with the IBANs of plan (_iban_plan) hidden in out, redact's output as a list of strings: kept, the
    positions in text left showing, ascending, and kept_at, each one's index in out. An IBAN whose spans go takes
    everything between the characters left showing around it; one whose spans stay, each stretch still showing."""
    ops, gone = {}, set()  # ops: index in out -> (end index, tag)
    for s, e, absorbed, pieces, _ in plan:
        a, b = bisect.bisect_left(kept, s), bisect.bisect_left(kept, e)
        if absorbed is not None:
            i = kept_at[kept[a - 1]] + 1 if a > 0 else 0
            j = kept_at[kept[b]] if b < len(kept) else len(out)
            ops[i] = (max(j, ops.get(i, (0,))[0]), TAGS["iban"])
            gone.update(kept[a:b])
            continue
        for ps, pe, _ in pieces:
            ks = kept[bisect.bisect_left(kept, ps):bisect.bisect_left(kept, pe)]
            if ks:
                i = kept_at[ks[0]]
                ops[i] = (max(kept_at[ks[-1]] + 1, ops.get(i, (0,))[0]), TAGS["iban"])
                gone.update(ks)
    res, j = [], 0
    while j < len(out):
        if j in ops:  # one tag for the op and any op starting inside it
            end, tag = ops[j]
            res.append(tag)
            k = j + 1
            while k < end:
                end = max(end, ops[k][0]) if k in ops else end
                k += 1
            j = max(end, j + 1)
        else:
            res.append(out[j])
            j += 1
    return res, [o for o in kept if o not in gone]


def _email_rest(text, shows, emailed):
    """[(start, end, counted)]: each stretch of an e-mail address (_email_spans of text) that a higher-priority
    span cut into and left showing (shows(position)), holding a letter or digit, hidden whole as an e-mail address
    (a chain of SSN shapes the address's local part runs on from: 4275-666-92-5980Refn8x@example.com, its links taken
    pass by pass until the pass cap, the address never matched on its own). The first stretch is counted unless part
    of the address was already hidden as one (emailed(position))."""
    out = []
    for es, ee in _email_spans(text):
        counted, k = any(emailed(j) for j in range(es, ee)), es
        while k < ee:
            if not shows(k):
                k += 1
                continue
            j = k
            while j < ee and shows(j):
                j += 1
            if _ALNUM.search(text, k, j):
                out.append((k, j, not counted))
                counted = True
            k = j
    return out


def _card_codes(text):
    """[(start, end)], sorted and disjoint: each card security code's 3 or 4 digits. A label in _CARD_CODE's group 1
    holds always; one in group 2 only with a card cue (_CARD_CUE, or a card number) within 60 characters, on the
    same line and in the same sentence for "verification code"; a bracketed note naming digits or the back of the
    card is a cue; a code on the line after its label counts as after it (CVV over 123). A code glued to its label or
    split (_CARD_CODE_GLUED, _CARD_CODE_SPACED, _CARD_CODE_SPLIT, _CARD_CODE_SPLIT_GLUED) is found by the same label
    and cue rules and only added: its label still heads a table column as before. Overlapping codes join.

    Then the table layout: a header label (_CODE_HEAD: CVV, CVV2, CVC, CVC2, CAV2, and a cued CID or CSC) with no
    code after it on its own line, and its row: the next line below that is neither blank nor a rule (---, |---|,
    +---+). Both lines are read with each | as a space, so a pipe table's columns stay where they are. A token is a 3
    or 4 digit run with only spaces or line edges beside it (_CODE_CELL); the label's window is its columns on the
    row, give or take 3. Each token in the window is hidden when the header (_header_row) has no digit outside its
    labels (Visa CVV over Auth 1234), or 3 or more cells with a letter whatever digits it has (Name   CVV   Exp
    Page 2); a header like Total CVV 5 items, one cell and a digit, hides nothing below it. When the card detectors
    find a card on the row, every token on the row outside the card is hidden, whatever its column (Card CVV over a
    card and its code), unless the label's line holds a labelled code of its own (CVV2/CVC2 0514). Last, the union
    with round 15's table rule (_card_codes_r15_table), so no narrowing of these rules hides less than it did. Near-linear: one pass per pattern, a look at each header and row line once, bisection."""
    found = []
    cues = None

    def cued(s, e, sentence):
        nonlocal cues
        if cues is None:
            cues = sorted([m.start() for m in _CARD_CUE.finditer(text)]
                          + [c[0] for c in _card_spans(text) if c[2] == "card"]
                          + [c[0] for c in _odd_cards(text) if c[2] == "card"])
        lo, hi = max(0, s - 60), min(len(text), e + 60)
        if sentence:  # the same line, and no sentence end between the cue and the label or code
            lo = max(lo, text.rfind("\n", 0, s) + 1)
            nl = text.find("\n", e, hi)
            hi = hi if nl == -1 else nl
            stop = [m.end() for m in re.finditer(r"[.!?](?=\s)", text[lo:s])]
            lo = lo + stop[-1] if stop else lo
            m = re.search(r"[.!?](?=\s)", text[e:hi])
            hi = e + m.start() if m else hi
        i = bisect.bisect_left(cues, lo)
        return i < len(cues) and cues[i] < hi

    inline = []  # the labels with a code after them on their own line: no column headers
    every = []  # the labels with a code after them, the next line's too: round 15's table rule skips these
    coded = []  # the lines holding a labelled code (their starts): no header for the card rule below
    for m in _CARD_CODE.finditer(text):
        note = m.group(3)
        if m.group(2) and not (note and re.search(r"(?i:digit|back)", note)) and \
                not cued(m.start(), m.end(), m.group(2).lower().startswith("verification")):
            continue
        found.append((m.start(4), m.end(4)))
        every.append(m.start())
        if "\n" not in text[m.start():m.start(4)]:  # a code on the next line: the table rules still look below
            inline.append(m.start())
            coded.append(text.rfind("\n", 0, m.start()) + 1)
    for m in [*_CARD_CODE_GLUED.finditer(text), *_CARD_CODE_SPACED.finditer(text),
              *_CARD_CODE_SPLIT.finditer(text), *_CARD_CODE_SPLIT_GLUED.finditer(text)]:
        # glued, spaced or split: only the code is added, the label stays a table header as before (no rule narrows)
        if m.re is _CARD_CODE_GLUED and len(m.group(4)) == 5 and \
                not (m.group(1) and m.group(1).lower() != "cav2" and m.group(4)[0] == "2"):
            continue  # 5 digits: only the 2 of a glued CVV2 or CVC2 and its 4-digit code
        if m.re in (_CARD_CODE_SPLIT, _CARD_CODE_SPLIT_GLUED) and sum(c.isdigit() for c in m.group(4)) not in (3, 4):
            continue
        if m.re is _CARD_CODE_SPLIT_GLUED and m.group(1) and m.group(1).lower() != "cav2" and \
                re.match(r"2\D", m.group(4)):
            continue  # CVV2 1 2 3: the 2 is the label's, read by _CARD_CODE_SPLIT
        note = m.group(3)
        if m.group(2) and not (note and re.search(r"(?i:digit|back)", note)) and \
                not cued(m.start(), m.end(), m.group(2).lower().startswith("verification")):
            continue
        found.append((m.start(4), m.end(4)))
    # the table layout: one look at each header line and at the row below it, their cells found once
    cards = None

    def row_cards(s, e):  # [(start, end)] of the card numbers the card detectors find starting in text[s:e]
        nonlocal cards
        if cards is None:
            cards = sorted([(c[0], c[1]) for c in _card_spans(text) if c[2] == "card"]
                           + [(c[0], c[1]) for c in _odd_cards(text) if c[2] == "card"])
        i, got = bisect.bisect_left(cards, (s, -1)), []
        while i < len(cards) and cards[i][0] < e:
            got.append(cards[i])
            i += 1
        return got

    below, heads = {}, {}
    for m in _CODE_HEAD.finditer(text):
        i = bisect.bisect_left(inline, m.start())
        if (i < len(inline) and inline[i] == m.start()) or (m.group(2) and not cued(m.start(), m.end(), False)):
            continue
        ls = text.rfind("\n", 0, m.start()) + 1
        if ls not in heads:
            le = text.find("\n", ls)
            heads[ls] = _header_row(text[ls:len(text) if le == -1 else le])
        letters, digit = heads[ls]
        if ls not in below:
            k, nxt = text.find("\n", m.end()), None
            while k != -1:
                e2 = text.find("\n", k + 1)
                e2 = len(text) if e2 == -1 else e2
                ln = text[k + 1:e2]
                if ln.strip() and not (_TABLE_RULE.fullmatch(ln) and ("-" in ln or "=" in ln)):
                    nxt = (k + 1, e2)
                    break
                k = -1 if e2 == len(text) else e2
            row = None
            if nxt is not None:
                line = text[nxt[0]:nxt[1]].replace("|", " ")
                tokens = [(nxt[0] + c.start(), nxt[0] + c.end()) for c in _CODE_CELL.finditer(line)]
                on = row_cards(*nxt)
                if on:  # a card on the row: its own digit groups are no code
                    tokens = [t for t in tokens if not any(cs < t[1] and t[0] < ce for cs, ce in on)]
                row = (nxt[0], tokens, bool(on))
            below[ls] = row
        row = below[ls]
        if row is None:
            continue
        rs, tokens, card = row
        a, z = rs + m.start() - ls - 3, rs + m.end() - ls + 3  # the label's columns, on the row
        i = bisect.bisect_right(tokens, (a, len(text)))  # tokens are disjoint: the first one that may end past a
        i = max(0, i - 1)
        window = []
        while i < len(tokens) and tokens[i][0] < z:
            if a < tokens[i][1]:
                window.append(tokens[i])
            i += 1
        j = bisect.bisect_left(coded, ls)
        card = card and not (j < len(coded) and coded[j] == ls)  # no card rule under a line with a code of its own
        if not digit or letters >= 3 or card:
            found += window
        if card:  # a card on the row: every token on it outside the card, whatever its column
            found += tokens
    found += _card_codes_r15_table(text, every, cued)  # the union: never less than round 15 hid
    out = []
    for s, e in sorted(set(found)):  # overlapping codes join (CVV: 123 4 is _CARD_CODE's 123 and the split 123 4)
        if not out or s >= out[-1][1]:
            out.append((s, e))
        elif e > out[-1][1]:
            out[-1] = (out[-1][0], e)
    return out


def _card_codes_r15_table(text, inline, cued):
    """[(start, end)]: round 15's table rule (887ad68), kept whole so the card-code spans are never fewer than it
    found; _card_codes takes the union with its own rules. A header label (_CODE_HEAD) whose _CARD_CODE match
    (starts in inline, sorted) found no code, cued (_card_codes' cue check) for CID and CSC, on any line: each 3 or 4
    digit token on the next non-empty line whose columns overlap the label's, give or take 3. Don't narrow it."""
    found = []
    # the table layout: one look at the next non-empty line per header line, its cells found once
    below = {}
    for m in _CODE_HEAD.finditer(text):
        i = bisect.bisect_left(inline, m.start())
        if (i < len(inline) and inline[i] == m.start()) or (m.group(2) and not cued(m.start(), m.end(), False)):
            continue
        ls = text.rfind("\n", 0, m.start()) + 1
        if ls not in below:
            k, nxt = text.find("\n", m.end()), None
            while k != -1:
                e2 = text.find("\n", k + 1)
                e2 = len(text) if e2 == -1 else e2
                if text[k + 1:e2].strip():
                    nxt = k + 1
                    break
                k = -1 if e2 == len(text) else e2
            cells = []
            if nxt is not None:
                end = text.find("\n", nxt)
                end = len(text) if end == -1 else end
                cells = [(c.start(), c.end()) for c in _CODE_CELL.finditer(text, nxt, end)]
            below[ls] = (nxt, cells)
        nxt, cells = below[ls]
        if nxt is None:
            continue
        a, z = nxt + m.start() - ls - 3, nxt + m.end() - ls + 3  # the label's columns, on the line below
        i = bisect.bisect_right(cells, (a, len(text)))  # cells are disjoint: the first one that may end past a
        i = max(0, i - 1)
        while i < len(cells) and cells[i][0] < z:
            if a < cells[i][1]:
                found.append(cells[i])
            i += 1
    return found


def _header_row(line):
    """(letters, digit) for a line holding a card-code label (_CODE_HEAD), each | read as a space: how many of its
    cells have a letter in them (a cell is a run of text with no tab and no two spaces in a row), and whether a digit
    sits on it outside those labels (the 2 of CVV2 is no digit). Name   CVV   Exp     Page 2: four cells and a digit;
    Total CVV 5 items: one cell and a digit."""
    line = line.replace("|", " ")
    letters = sum(1 for c in _TABLE_CELL.finditer(line) if re.search(r"[^\W\d_]", c.group()))
    return letters, bool(re.search(r"\d", _CODE_HEAD.sub("", line)))


def _code_rest(text, shows):
    """[(start, end, counted)]: the digits of each card security code (_card_codes) left showing (shows(position)),
    hidden as a card-code, which is held; each code counts once, on its first stretch. A code other spans hid whole
    (an address label's value, an e-mail address's local part) adds nothing here: its count rides on the span that
    hid it (_carried)."""
    out = []
    for cs, ce in _card_codes(text):
        counted, k = False, cs
        while k < ce:
            if not shows(k):
                k += 1
                continue
            j = k
            while j < ce and shows(j):
                j += 1
            out.append((k, j, not counted))
            counted, k = True, j
    return out


# IBAN lengths by country code (ISO 13616, the SWIFT IBAN registry): a detector rule, like a checksum, not a host's
# locale. A code missing here is no IBAN, so a product code that passes mod-97 by chance mostly stays.
_IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BI": 27, "BR": 29,
    "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DJ": 27, "DK": 18, "DO": 28, "EE": 20, "EG": 29,
    "ES": 24, "FI": 18, "FK": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28,
    "HN": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
    "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19,
    "MN": 20, "MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18, "NO": 15, "OM": 23, "PK": 24, "PL": 28, "PS": 29,
    "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33, "SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24,
    "SM": 27, "SO": 23, "ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
    "YE": 30}
# a country code, 2 check digits, then 11 to 30 letters and digits: compact, or in groups of 4 split by one space,
# tab, dash, dot, slash, no-break, thin or narrow no-break space, the same throughout, the last group 1 to 4 long,
# and once a line break between two groups (_iban_at reads it, a character at a time, at most 34 of them: linear)
# where one may start: a country code and the check digits, after a label with a gap between them too (GB 82),
# bounded as _IBAN_GAP is: up to 40 blanks either side of at most one line break
_IBAN = re.compile(r"(?=[A-Za-z]{2}(?:[^\S\n]{0,40}\r?\n)?[^\S\n]{0,40}\d{2})")
_IBAN_SEPS = frozenset(" \t-./   ")
_IBAN_WRAP = re.compile(r"[ \t]{0,40}\r?\n[ \t]{0,40}(?=[A-Za-z0-9])")
_IBAN_LABEL = re.compile(r"(?i:(?<![A-Za-z])iban)[^\n]{0,12}\Z")
_IBAN_REACH = 16  # characters before a value an IBAN label may start in: the label, then up to 12
_IBAN_GAP = re.compile(r"[^\S\n]{0,40}(?:\r?\n[^\S\n]{0,40})?")  # after a label: blanks, at most one line end each
_IBAN_LOOSE_CHUNKS = 34  # gaps read after a label, at most: one per character of the longest IBAN
# with no label, mixed separators or column gaps between groups of 4, or one line break anywhere (_iban_mixed): an
# upper-case country code and its check digits, compact, with no letter or digit before them
_IBAN_MIXED_START = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}")
_IBAN_COLS = re.compile("[" + re.escape("".join(sorted(_IBAN_SEPS))) + "]{1,16}")


def iban_ok(v):
    """Whether v (compact, any case) is an IBAN: its country's length, check digits 02 to 98, and ISO 13616 mod-97
    == 1."""
    v = v.upper()
    if len(v) != _IBAN_LENGTHS.get(v[:2]) or not v.isascii() or not v.isalnum() or not v[2:4].isdigit():
        return False
    if not 2 <= int(v[2:4]) <= 98:
        return False
    return int("".join(str(int(c, 36)) for c in v[4:] + v[:4])) % 97 == 1


def _iban_at(text, s):
    """(end, value) of the IBAN-shaped run starting at s, read to its country's length, or None: compact, or grouped
    by 4 with one separator (_IBAN_SEPS) throughout and at most one line break (_IBAN_WRAP) at a group's end."""
    want = _IBAN_LENGTHS.get(text[s:s + 2].upper())
    if want is None:
        return None
    pos, value, sep, wrapped = s + 4, [text[s:s + 4]], None, False
    grouped = pos < len(text) and (text[pos] in _IBAN_SEPS or text[pos] in "\r\n")
    n = 4
    while n < want:
        if grouped and n % 4 == 0:  # a group's end: the separator, or the one line break
            c = text[pos] if pos < len(text) else ""
            m = None if wrapped else _IBAN_WRAP.match(text, pos)
            if m:
                pos, wrapped = m.end(), True
            elif c and c in _IBAN_SEPS and (sep is None or c == sep):
                pos, sep = pos + 1, c
            else:
                return None
        if pos >= len(text) or not text[pos].isascii() or not text[pos].isalnum():
            return None
        value.append(text[pos])
        pos, n = pos + 1, n + 1
    return pos, "".join(value)


def _iban_loose(text, s):
    """(end, value) of an IBAN read loosely from s, after an IBAN label, or None: letters and digits in groups of any
    length split by any whitespace run (column gaps, line breaks, any number of them), but no blank line, read to its
    country's length; the next character may not be a digit. At most 34 groups and 40 blanks either side of each
    line break: bounded, so linear over the starts."""
    want = _IBAN_LENGTHS.get(text[s:s + 2].upper())
    if want is None:
        return None
    pos, value = s, []
    while len(value) < want:
        if pos >= len(text):
            return None
        c = text[pos]
        if c.isascii() and c.isalnum():
            value.append(c)
            pos += 1
            continue
        if not value or not c.isspace() or len(value) >= _IBAN_LOOSE_CHUNKS:
            return None
        m = _IBAN_GAP.match(text, pos)
        if m.end() == pos or m.end() >= len(text) or not (text[m.end()].isascii() and text[m.end()].isalnum()):
            return None  # a blank line, a long gap, or something else after the gap: the value ends short
        pos = m.end()
    if pos < len(text) and text[pos].isdigit():
        return None
    return pos, "".join(value)


def _iban_spans(text):
    """[(start, end)], sorted and disjoint: each IBAN of _iban_spans_strict, then each one only _iban_mixed reads (mixed
    separators, column gaps, one line break anywhere) that overlaps none of them, so it only ever hides more."""
    out = _iban_spans_strict(text)
    if not _IBAN_MIXED_START.search(text):
        return out
    starts, ends, added, after = [s for s, _ in out], [e for _, e in out], [], 0
    for m in _IBAN_MIXED_START.finditer(text):
        s = m.start()
        if text[s - 1:s].isalnum():
            continue
        got = _iban_mixed(text, s, False) or _iban_mixed(text, s, True)
        if got is None or not iban_ok(got[1]):
            continue
        end = got[0]
        if bisect.bisect_left(starts, end) != bisect.bisect_right(ends, s):  # it overlaps a strict IBAN: that one stays
            continue
        if s < after:  # one starting inside the last: joined to it, so neither one's characters show
            if end > after:
                added[-1] = (added[-1][0], end)
                after = end
            continue
        added.append((s, end))
        after = end
    return sorted(out + added) if added else out


def _iban_mixed(text, s, grouped):
    """(end, value) of an upper-case IBAN read from s with no label, or None. grouped: groups of 4 with a gap at every
    group's end, each gap a run of up to 16 separators (_IBAN_SEPS, any mix: GB82 WEST-1234 5698.7654 32, column gaps
    of spaces or tabs), or the one line break (_IBAN_WRAP), which may also fall inside a group. Not grouped: compact
    but for exactly one line break, anywhere after its first four. It ends at its country's length with no letter or
    digit glued after it; what follows past a gap (an amount, a table row's next column) is not read, the exact
    length and mod-97 (_iban_spans) being its guard. At most 34 characters, 16 per gap and 80 for the line
    break: bounded, so linear over the starts."""
    want = _IBAN_LENGTHS.get(text[s:s + 2])
    if want is None:
        return None
    pos, n, value, wrapped, gap_seen = s + 4, 4, [text[s:s + 4]], False, False
    while n < want:
        if pos >= len(text):
            return None
        c = text[pos]
        if c.isascii() and (c.isdigit() or c.isupper()):
            if grouped and n % 4 == 0 and not gap_seen:
                return None
            value.append(c)
            pos, n, gap_seen = pos + 1, n + 1, False
            continue
        m = None if wrapped else _IBAN_WRAP.match(text, pos)
        if m:
            pos, wrapped, gap_seen = m.end(), True, True
            continue
        if not grouped or n % 4 != 0:
            return None
        m = _IBAN_COLS.match(text, pos)
        nxt = text[m.end():m.end() + 1] if m else ""
        if not (nxt.isascii() and (nxt.isdigit() or nxt.isupper())):
            return None  # a gap longer than 16, a line break after separators, or no group after it
        pos, gap_seen = m.end(), True
    if not grouped and not wrapped:
        return None
    if text[pos:pos + 1].isalnum():
        return None
    return pos, "".join(value)


def _iban_spans_strict(text):
    """[(start, end)], sorted and disjoint: each IBAN in text (_iban_at) that has its country's length and passes
    mod-97 (iban_ok), with no letter or digit glued to it, in upper case. After an IBAN label (_IBAN_LABEL: up to 12
    characters before it on its line) any case, a letter may be glued to either end (IBAN: RefDE12...), and its
    groups may be any length with any whitespace between them, line breaks too but no blank line (_iban_loose),
    the country code and check digits too (IBAN: GB 82WEST...; IBAN: GB  82 over WEST... on the next line). A
    grouped run longer than its country's length is cut to it at a group's end (more groups may follow)."""
    out, after = [], 0
    for m in _IBAN.finditer(text):
        s = m.start()
        if s < after:
            continue
        got = _iban_at(text, s)
        if got is None or not iban_ok(got[1]):  # after a label, read it again with any gaps (_iban_loose)
            got = _iban_loose(text, s) if _IBAN_LABEL.search(text, max(0, s - _IBAN_REACH), s) else None
            if got is None or not iban_ok(got[1]):
                continue
        end, value = got
        before, nxt = text[s - 1:s], text[end:end + 1]
        glued = (before.isalnum(), nxt.isalnum())
        if before.isdigit() or nxt.isdigit():
            continue
        if not value.isupper() or any(glued):
            if not _IBAN_LABEL.search(text, max(0, s - _IBAN_REACH), s):
                continue
        out.append((s, end))
        after = end
    return out


def _iban_plan(text, spans):
    """[(start, end, absorbed, pieces, carrier)] for each IBAN (_iban_spans) in text, given spans (sorted,
    non-overlapping): when every span overlapping it lies inside it and can go without changing another span's
    count (no held kind, no piece that carries a count or whose counted piece lies elsewhere), absorbed is [their
    indices in spans] and the IBAN is one [IBAN] span over them, so it covers every character they hid; else
    absorbed is None and pieces is [(start, end, counted)], each stretch of the IBAN those spans left showing, from
    its first letter or digit to its last, the first counted; with no stretch showing, carrier is the index of the first span overlapping it, the
    one its count rides on (an IBAN found is counted once whatever hides it, so a re-scan's span that reaches over it
    never takes its count away), else None."""
    ibans = _iban_spans(text)
    if not ibans:
        return []
    starts, ends = [s for s, _, _, _ in spans], [e for _, e, _, _ in spans]
    wholes = {}
    for i, (s, e, k, t) in enumerate(spans):
        if isinstance(t, _Piece):
            wholes.setdefault(t.whole, []).append(i)
    out = []
    for s, e in ibans:
        inside = range(bisect.bisect_right(ends, s), bisect.bisect_left(starts, e))

        def goes(i):
            ts, te, k, t = spans[i]
            if not (s <= ts and te <= e) or k in HOLD_KINDS:
                return False
            if isinstance(t, _Piece):
                return t.counted is False and not t.extra
            return all(j in inside for j in wholes.get((ts, te), ()))

        if all(goes(i) for i in inside):
            out.append((s, e, list(inside), [], None))
            continue
        pieces, pos = [], s
        for ts, te in [spans[i][:2] for i in inside] + [(e, e)]:
            q = min(ts, e)
            m = re.search(r"[^\W_](?:.*[^\W_])?", text[pos:q], re.S) if pos < q else None
            if m:
                pieces.append((pos + m.start(), pos + m.end(), not pieces))
            pos = max(pos, te)
        out.append((s, e, None, pieces, None if pieces else inside[0]))
    return out


def _with_ibans(text, spans):
    """spans (sorted, non-overlapping) with each IBAN hidden as _iban_plan says: one [IBAN] span in place of the spans
    inside it, counted once as iban, or each stretch of it left showing, counted once."""
    plan = _iban_plan(text, spans)
    if not plan:
        return spans
    drop, added, spans = set(), [], list(spans)
    for s, e, absorbed, pieces, carrier in plan:
        if carrier is not None:  # nothing of it shows: its count rides on the span hiding its start
            cs, ce, ck, ct = spans[carrier]
            if isinstance(ct, _Piece):
                had = ct.extra if isinstance(ct.extra, tuple) else ((ct.extra,) if ct.extra else ())
                ct = _Piece(str(ct), ct.whole, ct.counted, had + ("iban",))
            else:
                ct = _Piece(ct, (cs, ce), True, ("iban",))
            spans[carrier] = (cs, ce, ck, ct)
            continue
        if absorbed is not None:
            drop.update(absorbed)
            added.append((s, e, "iban", TAGS["iban"]))
            continue
        first = next(((a, z) for a, z, c in pieces if c), None)
        added.extend((a, z, "iban", TAGS["iban"] if c else _Piece(TAGS["iban"], first, False)) for a, z, c in pieces)
    return sorted([sp for i, sp in enumerate(spans) if i not in drop] + added)


def fmt_counts(c):
    return ", ".join(f"{k} {n}" for k, n in sorted(c.items(), key=lambda kv: PRIORITY.index(kv[0])
                                                    if kv[0] in PRIORITY else 99)) or "none"
