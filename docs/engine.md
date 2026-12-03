# doc-intake engine

Screen, fingerprint and read personal documents so an AI assistant can work with them without seeing them.

Documents land in an inbox folder. The engine reads each one locally, counts what its detectors find (card,
account and routing numbers, IBANs, SSNs, keys, passwords, PINs, 2FA codes, card security codes, ...) without
ever printing a value, holds files
that carry secret material, spots exact and near duplicates of what the records folder already holds, and asks the
host program where each document should go. Values reach the assistant only as an allowlisted set of fields that
the user has previewed and approved, and every read is logged.

The engine holds no folder layout, no vendor list and no bookkeeping. A host program (a small CLI of its own)
configures it with a records root, an inbox, its field profiles and a routing hook, and keeps any filing or
accounting logic to itself.

## Status

Stage 2 is done: the engine runs on its own through `python3 -m doc_intake` over a TOML config ([cli.md](cli.md)),
or inside a host that calls `configure()`. It installs with pip (`pyproject.toml`), which adds a `doc-intake`
command. Hosts pin a tag; the interfaces below can change between tags, so read the commits since your
pin before moving it.

## What it does

| Module | What |
| --- | --- |
| `cli.py`, `__main__.py` | The standalone CLI: reads a TOML config (`--config`, `$DOC_INTAKE_CONFIG`, `./doc-intake.toml`), calls `configure()` and runs the commands, and `doctor`, which checks the setup without reading a document; installed as the `doc-intake` command (`doc_intake.cli:main`) |
| `config.py` | `configure()`: the records root, inbox, state folder, profiles, known-senders map, routing hook, model, private terms, `today` (the date document dates are judged against), and the few messages that name the host's setup |
| `places.py` | The root, inbox and state folder; private writes (folders `0700`, files `0600`, atomic); the index of what was filed or held; the access log; sha256; moves that never overwrite |
| `detect.py` | Sensitive-value detectors and redaction: counts per kind, never values. Checksums (Luhn, ABA, VIN, IBAN mod-97) cut false positives |
| `reader.py` | Type sniffing, `pdftotext`, OCR one page at a time, `.eml` bodies, barcodes; each file read in a forked child under a memory cap and a timeout |
| `fingerprints.py` | sha256 and a text fingerprint (simhash and MinHash) of every file already in the records, cached by path, size and mtime |
| `similar.py` | The near-duplicate fingerprints and the rule that compares them |
| `scan.py` | Screening the inbox: hold secret material, mark duplicates and near duplicates, route, print a table of counts |
| `fields.py` | Profile-driven field extraction: only a profile's allowlisted fields, each value checked against the detectors |
| `llm.py` | An optional pass through a local model (Ollama on `127.0.0.1` only): titles, flags, missing fields; best-effort |
| `dates.py` | The date a document is about (payment, statement or issue date before any other), for its file name |
| `locate.py`, `snapshots.py` | Where each value sits on its page (text-layer or OCR word boxes) and a crop of that spot with every detector region blacked out |
| `tasks.py` | Task files: `fields`, `approve`, `wrong`, `status`, `read`, `keep`, `cleanup` and redacted `extract`s of named pages |
| `taskfiles.py` | Finding, loading and counting a task file in the state folder; shared by `tasks.py` and `preview.py` |
| `approval.py` | The approval: a sha256 seal over the approved content, and the user's confirmation in a desktop dialog (or a typed-back phrase on `/dev/tty`) |
| `preview.py` | The user's preview of a task file: in a terminal, or a self-contained review page (inline CSS and images, no scripts, nothing fetched) with a redacted crop of each value's spot on its page |
| `pairs.py` | Invoice and receipt pairs for one charge, matched by a shared number or the same vendor within 3 days, and whether their totals agree |

## The flow

1. **scan**: every inbox file is screened. Secret material (a key, a password, a PIN, a 2FA secret, a card
   security code: the held kinds in Limits) moves to the inbox's `.held/` folder; exact copies of a
   file already in the records are marked, near copies flagged; the host's route hook names a destination.
2. **fields --task PROFILE FILE...**: only the profile's allowlisted fields go into a task file, each value checked
   against the detectors, with where it sits on its page. Nothing outside the profile is ever written.
3. **preview**: the user looks at the task file in their own terminal (the engine refuses when stdout is not a
   terminal).
4. **approve**: the user confirms in a desktop dialog; the approval stores a sha256 over the task's content and
   its sources' sha256s. With no display, `--terminal-confirm` asks for a random phrase typed back on `/dev/tty`.
   If a value is wrong, the user runs `wrong` instead (below) and approves the new task.
5. **read --reason**: the assistant reads an approved task file. `read` refuses one changed since approval, one
   whose source document changed, and a superseded one, and logs every read with its reason.

`status` lists task files with counts and no values. `extract --pages` writes a redacted extract of named pages,
only when the user asks for one; it is approved and read the same way.

**wrong TASK_JSON --doc N --field GROUP.FIELD** (instead of approving, when a value is wrong): the user marks one
value wrong. The review page prints this command beside every value (`--plan` and `--row` added where a field repeats;
field names may be written with dashes). Like `approve` it runs only in the user's own terminal (stdin and stdout both terminals, so `> /dev/tty` with a
piped stdin is refused): marking values
wrong steers what `fields` takes, so the assistant never runs it; it can point at a value and hand the user the
command. `wrong` adds a rejection to the task file's `rejected` list: the source's sha256, the field (group,
plan, row, name), its page, its matched label and its character span on the page. It never stores the value or
any text (the task file already holds the value; the span is the one `where` holds). Then it re-reads that one
document only and extracts again with the rejections handed to the extractor, which turns a rejected candidate away
before ranking it, so the field takes its next-best candidate by its usual rules (which can be another wrong value:
the user previews it like any other) and is missing only when no other candidate exists. A candidate is rejected
when it is the same field (group, plan, row, name) and either the same candidate (the same page and label at an
overlapping spot; a known sender whose name is not printed has no spot, so it matches on page and label) or the
same value, read back from the page at the rejected spot, whatever label or spot reached it. The text is never
changed, so a rejection never moves another field's value, and a record on a detector's region is still dropped and
counted as fields does: one hidden value (a detector span, or the span a fused SSN was cut from) counts once per
document, however many fields, records or local-model candidates reach it, as an `ssn` or `itin` when it holds
one (after `wrong` the count can be off for a value only the local model reached: `wrong` runs no model, so
`fields --replaces --llm` recounts; see docs/followups.md). The other documents' values are carried over
unchanged, and
values the local model filled for that document are kept unless marked (`wrong` runs no model). The result is a
new, unapproved task: it overwrites an unapproved task in place, and an approved one is kept, marked superseded
and replaced by a `-vN` file, exactly as `fields --replaces` does. Approval never carries over: the user previews
and approves again. Rejections accumulate across `wrong` runs, and `fields --replaces` keeps applying them to a
document of the same sha256. `wrong` refuses a superseded task, a document that changed or left the records
folder since, and a task whose profile changed since (run `fields --replaces` on the whole task instead); the
access log gets a `wrong` line with the document number, field, page and label, and `--reason` when given.

## The inbox contract

The inbox is one folder that producers write complete document files into and the engine owns from then on:

- only document files: no sidecar, manifest or notes. Dotfiles, dot folders, symlinks and subfolders are ignored;
- a producer writes outside the inbox and renames the finished file in, so a half-written file is never read;
- the engine moves files out of the inbox (to the host's destination, or to `.held/` for secret material) and never
  overwrites a file; it never deletes an original.

The state folder (`.doc-intake/` under the root by default) holds the index, the fingerprint cache, task files,
extracts, review pages and the access log, all `0600`. The fingerprint walk skips the inbox, the state folder and
every dot folder, so a staging folder such as `.inbox.staging/` beside the inbox is never indexed.

## Configuring a host

Example profiles and a fake known-senders map are in `profiles/` (`receipt.json`, `invoice.json`,
`utility_bill.json`, `senders.json`); [profiles.md](profiles.md) describes the profile format.

```python
import datetime
import engine
from engine import scan

engine.configure(
    root=lambda: "/path/to/records",          # read on every call
    inbox=lambda: "inbox",
    profiles_dir="/path/to/profiles",
    senders_file="/path/to/senders.json",     # optional known-senders map
    route=my_route,                            # where a screened document goes (see config.py)
    model=lambda: "",                          # a local model's name, or "" for none
    privacy_terms=lambda: [],                  # words a model-made title must never contain
    today=datetime.date.today,                 # the date document dates are judged against (the default)
)
scan.cmd_scan(args)
```

The known-senders map may sit in the profiles folder under any name: the file `senders_file` names is never listed
as a profile, and `fields --task <its name>` is refused. A file named `vendors.json` there is skipped too, for a
host that keeps the map under that name without configuring `senders_file`.

`today` is a function returning the `datetime.date` that document dates are judged against: a date more than 60
days after it is passed over for a document's date when there is another, and is flagged on the review page (a
loan's maturity or a payment's due date may be up to ten years ahead), and `fields --labels` calls it far. It
defaults to the real calendar; a test or a replay pins it (`today=lambda: datetime.date(2030, 2, 1)`) so the outcome
doesn't drift as the real date nears the documents' dates. It never fakes when something happened: task files'
`created` and `superseded_at`, the access log, the date in a task file's name, index dates and cleanup's ages stay
on the real clock. Like the other hooks it is not type-checked: a non-callable fails when a date is first judged.

`route(path, ftype, redacted_text, title_fn=None, **opts)` returns a dict with `category`, `profile`, `dest`,
`name`, `note`, `date_from_file` and `name_from_model`. It sees only redacted text. Hosts register their own value
types for their own profiles with `fields.register_type()`. A registered type gets the same whole-line check as the
built-in ones (a figure cut out of a longer number is no value; [profiles.md](profiles.md)), unless it is one of
the free-text types.

The review page takes hooks for receipts and invoices: `summary_extras(values)` adds keys to a document's summary,
`money_card(summary)` says where the document goes and what approving does, `money_sections(plan)` adds sections,
`preview_checks(task, name, source, values)` returns warnings and notes (a host's amount or pair checks), and
`preview_intro(n)` words the page's summary line. `vendor_key(name)` sets how pairs compares vendor names. Filing
and any accounting stay in the host.

## Limits

Read these before trusting it:

- **Detectors are pattern-based and US-centric.** SSNs, ABA routing numbers, US phone and address layouts; IBANs
  are the one non-US format. Card
  numbers are found as plain digits, grouped with spaces or dashes, or in dotted card groups (4-4-4-4, 4-6-5,
  4-6-4; narrow on purpose, so thousands, versions and IP addresses stay clean), all Luhn-checked. Grouped digits
  that fail Luhn are hidden as a number, so a dotted 4-4-4-4 order or build number is redacted too; beside other
  4-digit groups they are hidden when they start with a card issuer prefix (an expiry-shaped neighbour goes with
  them), so IDs like `5100 0042 0017 0003 0001` or `4111-1111-1111-1112-0001` lose their first sixteen digits,
  while `2030-0042-0017-0003-0001` stays clean. An SSN-shaped `ddd-dd-dddd` group glued by a dash to a run that
  holds a card, such a number or a plain number of 10+ digits is hidden as an SSN. A valid `ddd-dd-dddd` shape
  fused with no separator onto other digits, however few (`1234567890` then the SSN, the SSN then `1111111111`, or
  a stray digit or short part number: `1` or `Item 12345` then the SSN, the SSN then `12`), is hidden as an SSN,
  and the run it is fused onto (up to 19 digits) as a number. A valid shape with no digit directly before or after
  it is hidden and counted on its own, whatever dash, word or punctuation touches it (`Smith--`, `ORD-`, `12345-` or
  `2030-12-31-` then the SSN, the SSN then `-` or `-Smith`); only the 3-2-4 itself is hidden, the digits a dash
  joins to it stay. Realistic IDs this hides, with their field dropped: 4-2-4 policy and claim numbers (`Policy
  1234-56-7890`), 5-2-4 and 8-2-4 SKUs (`SKU 12345-67-8901`), `ORD-123-45-67890` and other 3-2-5 or longer shapes,
  a dashed tracking number with a 3-2-4 tail (`Tracking 9400111899-12-3456`), and part numbers made of 3-2-4
  groups, whenever the 3-2-4 part is a valid SSN or ITIN. A year-month stub (`2030-01-1234567890`) is a dated
  reference, not an SSN, unless an SSN, social security, TIN or tax ID label sits a few characters before it. These
  additions sit on top of the round-5 detector, kept whole: every span it made, and every re-scan of redact, stays,
  so the detector hides at least what it hid (`tests/test_detect_differential.py` checks this against a frozen
  copy). Digits joined to an SSN by a dash stay unless another span or a re-scan (below) takes them. An account or
  card tag whose value holds or runs into a valid `ddd-dd-dddd` shape (fused or not) shows no digits. A glued, fused
  or lone SSN or ITIN is counted once (`ssn`, `itin`)
  even when another span hides it whole (`Acct 12345` then the SSN gives `[ACCOUNT]` and counts `account 1, ssn
  1`); in `find_spans` it is cut out of that span as its own `[SSN]` span, covering the same characters; the pieces
  around it keep the span's kind and tag, and `counts` counts the span once. `find_spans` also re-scans as `redact`
  does (its spans replaced by their tags, up to three passes) and adds what those passes hide that it left showing,
  as their kind, so it covers every letter and digit `redact` hides: a span can stop inside a dash-joined run (`DL
  12345` then two SSNs joined by a dash: the license value takes the first and its dash), and the rest only matches
  once that span is a tag.
  A chain of two or more `ddd-dd-dddd` shapes joined by single dashes is hidden whenever one of its shapes is a
  valid SSN or ITIN, whatever comes before it (a label, a span reaching in, `Ref`, `Part no.`, or nothing): each
  valid shape as `[SSN]` or `[ITIN]`, counted once, at any length and in one sweep. An invalid shape in it
  (`000-12-3456`) does not end it: its digits are hidden as a number and not counted, along with any digits (up to
  19) an invalid first or last shape is fused onto. A chain of invalid shapes only (`000-12-3456-000-11-2222`) is no
  SSN and stays. So a part number made of 3-2-4 groups is hidden and its field dropped. A first shape that reads as a
  year-month stub (`2030-01-1234-`) is no link (the links after it are hidden, the stub stays), unless an SSN or
  taxpayer-ID label sits before it. A chain ends at anything but a single dash: past a space or a double
  dash the shapes are a separate value, and a dash-joined run of them there is a chain of its own, hidden the same
  way, and a lone shape there is hidden on its own. `find_spans` and `redact` count alike, kind by kind: a
  re-scan's span counts only where it hides a letter or digit the first pass left showing, so a value a re-scan
  finds again inside text already hidden (a license label reaching the value's tail past its own tag, or an `[SSN]`
  tag read as an SSN label by the next pass) counts once, and a glued value a round-5 span splits counts once.
  The rest of an e-mail address that a higher-priority span cut into is hidden whole as `[EMAIL]`, counted once
  (its local part running on from a chain of shapes). This makes `find_spans` cost about what `redact` costs.
  Digits neither scan hides stay showing in both (`SSN: 12345-` then two dash-joined SSNs: the
  `12345-` stays).
  A valid 3-2-4 split by a single space, dot or slash, or by a spaced dash, the same in both gaps (`Ref 531 72 4086`,
  `531.72.4086`, `531/72/4086`, `531 - 72 - 4086`), is hidden as an SSN or ITIN with no label, unless a digit is
  glued to it or a bare number that shows sits across one of those gaps (`1 531 72 4086 2`, `12 531 72 4086`,
  `531 72 4086 2`, `531.72.4086.5`): it would be cut out of a longer run or a table row. A bare number is a token of
  digits only up to whitespace; a neighbour that another value hides (a license, card or account value, another
  SSN) or a token holding other characters (a date `2030-01-05`, a time `12:34:56`, a dashed ID) doesn't block it.
  So `ID 12345 531 72 4086` shows: the bare `12345` beside it reads as a row. Mixed gaps (`531 72.4086`) and column
  gaps stay. The cost, accepted: a version string, an amount, a total or a row of quantities whose groups make a
  valid SSN or ITIN (`Version 123.45.6789`, `Amt 123.45.6789`, `Total 531.72.4086`, `Qty 123 45 6789 pcs`) is hidden
  as one and its field dropped. An EIN split by a space or a dot (`12 3456789`, `12.3456789`) is hidden only a few
  characters after an EIN, FEIN, employer ID or employer identification, or federal tax ID label, under the same
  neighbour rule. A 9-digit number passing the
  ABA checksum that a dash touches (`ABA-111111118`, `111111118-`, `111111118-22`) is hidden as a routing number when
  no digit is glued to it (10 or more digits are a long number already), outside mail transport headers; so a dashed
  ID whose 9-digit part passes the prefix and checksum by chance (about 1 in 10 of those with a valid prefix) is
  hidden as one. These are added as the lone shapes are, after redact's passes, and a card or account tag that holds
  or runs into one shows no digits; an account label that reaches one (`Acct ABA-111111118`) hides it as the account.
  A card tag shows the last four digits only
  when they are unambiguous: when overlapping Luhn-valid stretches in one run end at different groups, or a
  19-digit card's first sixteen are a card too, the tag is a plain `[CARD]`, since the last four could belong to a
  neighbouring group. A card written with other separators (`/`, `_`, `,`, `|`, `*`, `:`, `;`, `'`, `·`, any
  dash including U+2010 to U+2015, one or two of them, spaced or not; any whitespace including no-break and
  zero-width spaces, tabs, column gaps of up to 40 and line breaks, one group per line; mixed in one value) is
  found as the round-5 scan finds a space-grouped one: the same groupings (4-4-4-4, 4-4-4-4-3, 4-4-4-1, 4-6-5,
  4-6-4, and 4-4-5 here), prefix and Luhn, the card cut out of a longer run of groups with the groups around it
  left (`4111/1111/1111/1111/12` keeps the `/12`). A Luhn-failing run in those separators that is card-grouped
  with an issuer prefix, alone or with a short tail, is hidden as `[NUMBER]`; without a prefix it stays. A run of
  six or more four-digit groups split by line breaks, commas, slashes, bars or underscores reads as a list (store
  numbers, a row of IDs): with no card label (`Card`, `Visa`, `Acct`, ...) on its line or the line above, a card in
  it is found only as a whole line of it, or as four four-digit groups one per line (single line breaks) that
  begin or end the list, with the groups before or after them on the same line as their first or last
  (`(3589` / `3060` / `9407` / `3966  4229 9548 3179 5658`); a card one group per line inside the list, or whose
  column continues on the line above or below, shows. So does such a column whose lines end in a bare carriage return
  (`\r` with no `\n`, old Mac text): it is not read as a line break there. An account tag that runs into such a card shows no digits. A
  card-shaped Luhn-valid run of other numbers is hidden as a card (`Qty  4201  2033  5179  2931`, see
  [followups.md](followups.md)). A dotted Luhn-failing run of 13 or 14 digits grouped 4.4.4.1, 4.4.4.2 or 4.6.4,
  one dot throughout, starting with a card issuer's prefix at any length (`4`, `51`-`55`, `2221`-`2720`, `34`,
  `37`, `6011`, `62`, `644`-`649`, `65`, `3528`-`3589`, `300`-`305`, `36`, `38`, `39`), with no letter, digit, dot-,
  comma- or dash-joined digit beside it, or only a dot after a word of up to 8 letters (`No.4111.1111.1111.1`), is
  hidden as `[NUMBER]` (`4111.1111.1111.2`, `4111.1111.1111.12`, `5111.1111.1111.1`). Not found: a dotted 12-digit
  4.4.4 run (no card is that short; spaced, it stays too) and a dotted run without a prefix (`2024.1234.5678.9`),
  which the spaced and dashed forms hide: dotted digits are dates, versions and build numbers more often than not.
  A card or number in those separators, or such a dotted run, that another value hides whole (an address label's
  value reaching over it) keeps its count, riding on that value's span.
  An IBAN (a country code, 2 check digits and 11 to 30 letters and digits) is hidden whole as `[IBAN]`, kind
  `iban`, counted once, when its length is its country's (the IBAN registry's table) and it passes the ISO 13616
  mod-97 check (check digits 02 to 98): compact (`GB82WEST12345698765432`) or in groups of 4 split by one space,
  tab, dash, dot, slash, no-break, thin or narrow no-break space, the same throughout (`GB82 WEST 1234 5698 7654
  32`, `GB82.WEST.1234...`), with at most one line break at a group's end (`GB82 WEST 1234` then `5698 7654 32` on
  the next line), in upper case. With no label, an upper-case one whose first four are written whole is also
  taken in groups of 4 with mixed separators or column gaps between them, each gap up to 16 of those characters
  (`GB82 WEST-1234 5698.7654 32`, `GB82  WEST  1234` with tabs or several spaces, on one line), and one line break
  may fall inside a group (`GB82 WEST 12` over `34 5698 7654 32`); a compact one may be broken once anywhere after
  its first four (`GB82WEST1234` over `5698765432`). It ends at its country's length with no letter or digit glued
  to it; an amount or digit group after a gap on its line stays and does not stop it (`GB82 WEST-1234 5698.7654 32
  250.00` hides the IBAN, the `250.00` shows), the exact length and mod-97 being its guard, and it never takes the
  place of an IBAN the stricter rules found. Right after an `IBAN` label (up to 12 characters before it, on its
  line: `IBAN number: `, `IBAN (EUR): `) any case is taken, and a letter may be glued to either end
  (`IBAN: RefDE12...`, `IBAN DE12...x`), and its groups may be any size with any whitespace between them: column
  gaps, tabs and line breaks, any number of them, but not a blank line (`IBAN: DE89 3704 0044  0532 0130 00`, `IBAN DE8937 0400 4405 3201
  3000`, the groups on three lines), inside the country code and check digits too, up to 40 blanks either side of
  one line break there (`IBAN: GB 82WEST...`, `IBAN: GB  82` over `WEST...`); it ends at its country's length and must pass mod-97 there. The tag shows no
  characters. A grouped run longer than the country's length is cut to it (`DE89 3704 0044 0532 0130 00 1234` keeps
  the `1234`). It is found after everything else and takes the place of the spans inside it (the `[NUMBER]` the
  long digit run made, an account or member ID label's value), whose counts go with them, so it covers every
  character they hid; a span that runs past either end of it, or a held one, stays, and the rest of the IBAN still
  showing is hidden as `[IBAN]` (`GB82 WEST 1234 5698 7654 32@example.com` gives `[IBAN] [NUMBER] [EMAIL]`). Every
  IBAN found counts once, however it is hidden: one a held or other span hides whole (`password: GB82WEST...` gives
  `[SECRET]`, counts `password 1, iban 1`) has its count ride on that span, so a re-scan's span reaching over it
  never takes the count away. A value dropped by `fields` on such a span counts both kinds too, and `fields
  --labels` names both on its one line (`password+iban`). The cost, accepted: an all-digit ID that starts with a
  country code at that country's exact length passes mod-97 by chance about 1 time in 97 (`NO` and 13 digits) and
  is hidden as an IBAN, and so is an upper-case row of 4-character columns that starts with a country code and 2
  digits, has that country's exact length and passes mod-97 by chance (about 1 in 97 of those). Not found: a country
  missing from the table; with no label, more than one line break, separators beside the line break, a gap longer
  than 16, a separator inside its first four or a group; separators other than those listed (`|`, `,`, `_`:
  `GB82|WEST|1234|...`); a last group split off (`GB82 WEST 1234 5698 7654 3 2`); a compact head with grouped rest
  (`GB82WEST1234 5698 7654 32`); a blank line inside one;
  a letter glued to it or lower case with no label (`RefDE12...`, `xGB82 WEST 1234 5698 7654 32`: its digits are
  still a long number, the country code, check digits and bank code show), a digit glued to it, and a failing check
  digit. Names are not detected at all. Other layouts, other countries' formats (national account numbers, other
  than IBANs) and numbers broken up by OCR errors slip through.
- **Held kinds: secret material, never extracted.** A file with a private key, an API key, a 2FA secret or backup
  codes, a labelled password, PIN or secret, or a labelled card security code (`card-code`) is held (`scan` moves
  it to `.held/`, `extract` and `fields` refuse it); its spans show as `[SECRET]`. A card security code is 3 or 4
  digits after its label, past a few non-word characters, up to two filler words (`code`, `value`, `number`, `no.`,
  `is`: `CVV code: 123`, `CVV number is 123`) and a bracketed note of up to 30 characters (`Security code (3 digits
  on back): 123`), with no digit glued to it and not the start of a decimal, a date or a dashed number (`CVV
  123.45`, `CVV 12/30`, `CSC 123-4567` stay). Also found by the same label and cue rules: a code glued to its label
  (`CVV123`, `CVC1234`, a cued `CID1234`), the whole digit run hidden so none of it shows (`CVV2123`, CVV2 and `123`
  or CVV and `2123`, and `CVV21234`; a 5-digit run only after a CVV or CVC and starting with that `2`), with no
  letter, digit or underscore after it (`CVV1234567`, `CVV123A`, `CVV123.45` stay); and 3 or 4 single digits split
  by one space each (`CVV: 1 2 3`, `CVC 1 2 3 4`), or split any other way, 3 or 4 digits in all, after its label or
  glued to it: groups of 1 to 3 digits with 1 to 3 spaces, tabs or no-break spaces between them (`CVV: 123 4`, `CVV
  12 3`, `CVV 1  2  3`, `CVV1 2 3`) or single digits split by dashes (`CVV: 1-2-3`), with no digit after it past
  blanks, no letter after it, and not the start of a decimal, a date or a dashed number (`CVV 1 2 3 4 5`, `CVV 12
  34 5`, `CVV 12 3.50`, `CVV 12-30`, `CVV 12-3` stay; a dash between groups longer than one digit is a dashed
  number's or a date's). The cost, accepted: a model or part code of that exact shape (`CVV123`, `CVC1234` alone) is
  taken as a code and holds its file, and so is a pair of short figures after a card-only label (`CVV 12 30`, `CVV
  123 4 items`). Not found: a code whose label and digits share no gap rule (`Security code123`, glued to a
  label other than CVV, CVC, CAV2, CID or CSC). `CVV`,
  `CVV2`, `CVC`, `CVC2`, `CAV2`, `card security code` and `card verification value`, `code` or `number` hold always.
  A code another value hides whole (`Address: 12 Main St CVV: 123`, the address label's value reaching over it) is
  still counted and holds its file: its count rides on that value's span, as an IBAN's does, and `fields --labels`
  names both (`address+card-code`); not when its digits are part of a card, a number run or an e-mail address
  (`cvv 123@example.com` is the address).
  `CID`, `CSC` and a bare `security code` hold only with a card cue within 60 characters: `card`, `cardholder`,
  `Visa`, `Mastercard`, `Amex`, `American Express`, `Discover card`
  (or `Discover` beside `card` or `network`), `exp`, `expiry`, `expires` (not `expires in`), `valid thru`, `PAN`, or
  a card number; a bracketed note naming digits or the back counts as one. So `Caller CID 5551`, `Invoice CSC 2030`
  and `Gate security code 1234` stay. A bare `verification code` needs the cue in its own line and sentence, so a
  sign-in code stays (`Your verification code is 1234. Add card to wallet`, `Verification code: 123 expires in 10
  min`), as any 2FA code sent as plain digits does; bare `credit` and `debit` are no cue. In a table, a card-only
  label with no code after it (`CVV`, `CVV2`, `CVC`, `CVC2`, `CAV2`, and a cued `CID` or `CSC`) heads a column. Its
  row is the next line below that is neither blank nor a rule (`---`, `|---|`, `+---+`); both lines are read with
  each `|` as a space, so a pipe table's columns stay put. A cell is text with no tab and no two spaces in a row; a
  token is a 3 or 4 digit run with only spaces or a line edge beside it; the label's window is its columns on the
  row, give or take 3. Hidden, counted one code each:
  - each token in the window on the next non-empty line, whatever the label's line holds: round 15's rule, kept
    whole and joined to the rest, so no later rule hides less than it did (`Name   CVV   Exp` over `J Doe  123
    12/30`; `Name CVV Exp Page 2` over `  Bob 456 12/30`; `Visa    CVV` over `Visa    123`; `Receipt` then `Visa
    CVV` over `Auth 1234`; `J Doe  123 456  12/30` hides both);
  - with rule lines skipped and each `|` read as a space, each token in the window when the label's line has no
    digit outside its labels (the `2` of `CVV2` is none) or 3 or more cells with a letter (`| Name | CVV | Exp |`
    over a rule line and `| J Doe | 123 | 12/30 |`);
  - with a card number the card detectors find on the row, every token on the row outside the card, whatever its
    column (`Card CVV` over a card and `123`), unless the label's line holds a labelled code of its own
    (`CVV2/CVC2 0514`).

  A code on the line right after its label is found as any labelled code is, whatever else is on that line (`CVV`
  over `123`; `Name    CVV` over `John    123    456`; `Card ending 1111    CVV` over `123    $45.00`). Staying:
  `Item   CVV` over `widget   12   9`, `| CVV cable | 123 | 4.99 |` (the label in a row, nothing below), `Please
  verify CVV` over `Card 123 5 items` (off the label's columns). The cost of favouring the code, accepted: figures
  under a `CVV` mention are taken as codes and hold the file, prose or not (`Total CVV 5 items` over `Amount 123` or
  ` 100  200`; `Total    CVV` over ` 100    200`, both hidden; `Name CVV Exp` over `J Doe 123 456 789`), so is a
  figure after a card on the line below one (`Note CVV not stored` over `Visa` and a card, `auth 4821`), and a
  quantity in the next column can be taken when the columns sit that close.
  It is held like a PIN because a card number with its code is enough to spend on the card, and a bill or
  statement never prints the code; the cost, accepted, is that a 4-digit ID after `CID` or a gate code after
  `security code` holds its file when a card cue sits near. Found after redact's passes, the codes are hidden by
  `find_spans` and `redact` alike and counted once; a code another span already hid (the start of an e-mail
  address) adds nothing. Not found: a code split by two or more spaces or other separators (`CVV: 1  2 3`), more than
  a few characters or two filler words after it, under a header column it doesn't line up with (a row whose name
  is wider than its header, with no card found on it), or with no label.
- **`fields --labels` prints label words and header names from an allowlist only.** It names the words before
  a detector hit only when they are common label words (`?` otherwise), and the mail header a hit sits in only
  when it is a standard one (`From`, `Received`, ...); any other `Word:` line shows as `other`.
  A span cut in pieces (an SSN fused onto an account number) shows as one hit, at the whole span's column and
  length and as `ssn` or `itin`, so the line never shows where the SSN sits inside the number.
- **The local-model pass is best-effort and nondeterministic.** It only adds flags or fills fields that are then
  validated; the detectors stay the primary layer.
- **The approval gate is a speed bump, not a sandbox,** when the assistant runs as the same OS user as the
  engine: a determined local process can edit files or drive a terminal or GUI. Running the assistant as a
  separate user, with access only through a small allowlisted command, is the real boundary.
- **Untrusted input:** every file is read in a child process capped at 1.5 GB of address space and 300 s, with OCR
  at most 25 MP per page. A file past a cap is reported as unscreened, never passed as safe. macOS does not let a
  process lower its address-space limit, so there the child runs without the memory cap and keeps the timeout,
  the OCR pixel cap and ImageMagick's own limits; a runaway read is stopped by the timeout or the OS, not at
  1.5 GB. `scan`, `fields`, `extract` and `preview --html` each say so once, at the end of the run, with a
  count only ("N files read without a memory cap ...", one wording: `scan.Uncapped`), and `scan --profile-mem` shows
  `mem_cap=yes` or `no` for each file it read. Peak memory (`--profile-mem`) is reported in MB on both platforms.

## Requirements

Python 3 standard library. Optional system tools, each used only when present: `pdftotext`, `pdftoppm` and
`pdfinfo` (poppler), `tesseract`, ImageMagick 7 (`magick`) or 6 (`convert` and `identify`, as Ubuntu 24.04
ships it), and the `zxingcpp` Python module with Pillow for barcodes. Without one, a file it would have read is
reported as unscreened or partly read. ImageMagick only converts, scales and crops images; PDF pages are rendered
with `pdftoppm`, and only ImageMagick 7 is asked to render one when `pdftoppm` is missing, since distribution
builds of 6 refuse PDF input in their `policy.xml` (the engine never changes that policy).
