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
- **Fused SSNs: two trade-offs left to the owner.** An SSN fused with no separator is hidden when it
  follows an SSN or tax-ID label, or when the fused run has 6+ digits. Both rules give something up:
  - An unlabelled shape with 1 to 5 digits glued on (`1<ssn>`, `<ssn>12`) stays visible, so that part
    numbers stay readable. A stray footnote digit or an OCR digit beside a real SSN leaks this way.
  - A long head with a valid 3-2-4 tail (`Tracking 9400111899-12-3456`) is hidden as an SSN, so its
    field is dropped.
  - A chain of SSN shapes joined by single dashes is hidden once a span or a glued shape reaches into it
    (`SSN: 12345<ssn>-<ssn>`, `Acct 12345<ssn>-<ssn>`, a license run of any length), or when it starts a few
    characters after an SSN or tax-ID label, even with an invalid first shape (`SSN: 000-12-3456-<ssn>`). A
    chain that nothing reaches into (`Ref <ssn>-<ssn>`, or after `Order #` or `Tel`) still stays as an ID. Hiding that too widens what counts as an SSN, like
    the shapes in the SSN-shape decision.
  Widening the first rule or narrowing the second is the owner's decision, made together with the SSN-shape widening.
- **`wrong` can miscount a value the local model reached.** `fields --llm` counts a hidden value once per
  document, so a model candidate on a value the extractor already counted adds nothing. `wrong` re-runs only the
  extractor and swaps its old count for its new one: if the re-run no longer reaches that value, the total loses
  it (pinned in `tests/test_wrong.py`), and if it newly reaches a value only the model counted, the total counts
  it twice. Fixing it needs each document's merged keys kept with the task, which the task file never holds;
  `fields --replaces --llm` recounts from scratch.
