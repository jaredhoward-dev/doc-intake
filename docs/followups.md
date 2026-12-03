# Follow-ups

Known gaps, each with what was seen. Fake data only in any example.

- **Confirm two extraction fixes on real layouts.** Both were built and tested on synthetic text
  only, by design:
  - `box_row` (a row of Truth in Lending boxes under wrapped headers) gives nothing, never a
    neighbour's figure, when a box is blank, a figure sits on a column edge, or two figures share a
    column. Limits seen on paper: a blank line inside the header block cuts it short, and OCR
    leaving a single space between figures merges them into one cell.
  - A signature line's date beside an e-signature stamp: the stamp pushes the date onto the line
    above or below the label; the nearest date within two lines is taken, never past another
    signature line. This fits the symptom seen on a real contract (the seller's date taken), but
    that contract was never re-run.
- **Fused SSNs and chains: decided, favour hiding.** A real SSN missed can't be undone; a field wrongly dropped
  shows in the dropped count. Now hidden: a valid shape fused onto a run of any length (`1<ssn>`, `<ssn>12`,
  `Item 12345<ssn>`), and a dash-joined chain of shapes holding a valid one, whatever reaches into it (`Ref
  <ssn>-<ssn>`, or after `Order #` or `Tel`). The cost: an ID in 4-2-4 to 8-2-4 form, a long head with a valid
  3-2-4 tail (`Tracking 9400111899-12-3456`), or a part number made of 3-2-4 groups is hidden as an SSN and its
  field dropped, and so is a valid shape any dash or word touches (`Smith--<ssn>`, `ORD-<ssn>`, `<ssn>-`), so 4-2-4
  policy and claim numbers, 5-2-4 and 8-2-4 SKUs and `ORD-123-45-67890` lose their field too. Still showing: a
  year-month stub (`2030-01-1234567890`, unless an SSN or tax-ID label is before it), a chain of invalid shapes only,
  and the digits a dash joins to a hidden shape (docs/engine.md, Limits).
  Kept as they are, also decided: a dashed tracking number with a valid 3-2-4 tail is hidden as an SSN, and a
  sales-tax ID written as `ddd-dd-dddd` counts as `ssn` and its field is dropped (sole proprietors often use the
  SSN there). Don't reopen these without a new reason.
- **`wrong` can miscount a value the local model reached (decided: accepted as a documented limit).** `fields --llm` counts a hidden value once per
  document, so a model candidate on a value the extractor already counted adds nothing. `wrong` re-runs only the
  extractor and swaps its old count for its new one: if the re-run no longer reaches that value, the total loses
  it (pinned in `tests/test_wrong.py`), and if it newly reaches a value only the model counted, the total counts
  it twice. Fixing it needs each document's merged keys kept with the task, which the task file never holds;
  `fields --replaces --llm` recounts from scratch.
- **Card-shaped columns of other numbers are hidden as cards (decided: accepted).** Four groups of four digits
  that pass an issuer prefix and Luhn read as a card whatever separates them, so a double-spaced column such as
  `Qty  4201  2033  5179  2931` comes out as `Qty  [CARD-last4:2931]`. The round-5 scan already hides the same
  groups with single spaces, a missed card can't be undone, and a dropped field shows in the dropped count.
  Pinned in `test_double_space_column_of_card_shaped_groups_is_hidden`.
- **A card one group per line in an unlabelled list of numbers: hidden at the list's edge (decided: accepted).** A
  run of six or more four-digit groups split by line breaks, commas, slashes, bars or underscores reads as a list
  (store numbers, a row of IDs), and without a card label near it a card in it is found only as a whole line, or
  as four groups one per line that begin or end the list with the groups beside them on the same line (fuzz case
  48750 of a 50000-case run, accepted to show until round 18). Still showing: such a card inside the list, after a
  blank line, or whose column continues on the line above or below (`2542 6991` then the card's four lines): a
  list one number per line is that column, and without the rule a list of six store numbers read as a card about
  1 time in 10. The cost: a ragged table of four-digit numbers (one to two a row) whose first or last four
  stack one per line and pass an issuer prefix and Luhn is hidden as a card; on random such tables that rose from
  about 0.8% to 1.3% of tables (1-3 a row: 0.3% to 0.5%), while lists one number per line and rows of IDs stay at
  none. Pinned in `test_card_shaped_column_inside_an_unlabelled_list_stays`.
- **A routing number a dash touches: fixed (found by `tests/test_detect_fuzz.py`).** A 9-digit number passing the
  ABA checksum was hidden only with no digit or dash on either side, so `ABA-111111118` and `Routing 111111118-`
  showed. Now a dash may touch it on either side, with no digit glued to it (`ABA-111111118-22` hides the nine
  digits), and the fuzz loop plants routing numbers with dashes beside them. The cost: a dashed ID whose 9-digit part
  passes the prefix and checksum by chance is hidden as a routing number (docs/engine.md, Limits). One glued to
  other digits is part of a 10+ digit run, hidden as a long number and not counted as a routing number; one in a mail
  transport header still shows.
- **Split SSNs and EINs (decided: favour hiding).** A valid 3-2-4 split by one space, dot or slash, or a spaced dash,
  the same in both gaps, is hidden as an SSN or ITIN with no label unless a bare number that shows touches it (a
  neighbour another value hides, a date, a time or a dashed ID doesn't block it); an EIN split by a space or dot is
  hidden only after an EIN or federal tax ID label. The cost: a version string, an amount or a row of quantities
  whose groups make a valid 3-2-4 (`Version 123.45.6789`, `Amt 123.45.6789`, `Qty 123 45 6789 pcs`) is hidden as an
  SSN and its field dropped. Still showing: mixed gaps (`531 72.4086`), column gaps, a split shape beside a bare
  number (`1 531 72 4086 2`, `ID 12345 531 72 4086`), and an unlabelled split EIN.
- **IBANs (decided: hidden whole, no last four).** An IBAN that has its country's length and passes mod-97 is one
  `[IBAN]` span, in place of the `[NUMBER]` its digit run made, counted once as `iban` (also when a held or other
  span hides it whole: `password: GB82...` counts `password 1, iban 1`). The cost: an upper-case
  code that starts with a country code and 2 digits, has that country's exact length and passes mod-97 by chance
  (about 1 in 97 of those) is hidden as an IBAN; with tab, dot and slash separators, a dotted or slashed code of
  that shape is too, and an all-digit ID with a country prefix at that length (`NO` and 13 digits) about 1 time in
  97. With no label, mixed separators and column gaps between groups of 4 (up to 16 characters a gap) and one line
  break anywhere after the first four are read too: an upper-case table row of 4-character columns with a country
  prefix at that country's exact length is hidden as an IBAN when it passes mod-97 by chance (about 1 in 97 of
  those), whatever follows it on its line (an amount or the next column stays as it is). Still showing: lower case or a glued letter without an
  `IBAN` label (its digits still a long number), a separator inside its first four or a group, a gap over 16, more
  than one line break with no label, `|`, `,` or `_` separators, a last group split off, a compact head with grouped
  rest, a blank line inside it, and countries missing from the length table.
- **Card security codes (decided: held, like a PIN).** A labelled CVV, CVC, CAV2, card security or card
  verification code of 3 or 4 digits is a `card-code`, a held kind: a card number with its code is enough to spend
  on the card, and no bill or statement prints one. `CID`, `CSC` and a bare security or verification code hold only
  with a card cue near (a verification code: in its own sentence), since they also name caller IDs, invoice codes,
  gate and alarm codes and sign-in codes. The cost: a gate code or a 4-digit ID after one of those labels still holds
  its file when a card word, an expiry or a card number sits near; figures under any `CVV` mention, prose or not,
  are taken as codes (`Total CVV 5 items` over `Amount 123` or ` 100  200`, `Total    CVV` over ` 100    200`), and
  so is a figure after a card on the next line (`Note CVV not stored` over `Visa <card> auth 4821`): hidden and
  held. A code glued to its label or split any way, 3 or 4 digits in all, is found too (`CVV123`, `CVV: 1 2 3`,
  `CVV: 123 4`, `CVV 1  2  3`, `CVV1 2 3`, `CVV: 1-2-3`); the cost, a part or model code of exactly that shape
  (`CVV123`, `CVC1234`) holds its file, and so do two short figures after a card-only label (`CVV 12 30`). Round 15's table rule is kept whole and
  joined to the later ones (`_card_codes_r15_table`), so no narrowing hides less than it did. Still
  showing: a code split by a dash between longer groups (`CVV 12-3`, a dashed number's shape), a code glued to a
  longer label (`Security code123`), and a table cell whose column doesn't line up with its `CVV`
  header with no card on its row (docs/engine.md, Limits).
- **Counts that a covering span still loses (round 18, open).** Nothing in these shows and no held file is
  released; only a count is short. Two cards that `_odd_cards` merges into one value under another label's re-scan
  (`Client secret: <card>--4111/1111/1111/1111-end`) count one card. A dashed misread card under an address label
  that hides only part of it (`Address: 12 Main St No.4111-1111-1111-12 CVV 123`) loses its `long-number` count.
  A code glued to an e-mail (`cvv 123@example.com`) counts as the e-mail only, so it does not hold its file. Fix:
  count each card inside a merged value on its own, and let a held kind ride on an e-mail span too.
