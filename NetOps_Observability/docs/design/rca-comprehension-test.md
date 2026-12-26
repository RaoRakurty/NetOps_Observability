<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# RCA ten-second reading test

**Status: prepared, not run.** Until it is run with operations staff, nobody may say that
the report meets the target of 95 % correct understanding within ten seconds.

## What it measures

Whether a network operator who has never seen an incident can say, after ten seconds on the
first screen, what happened, what is known about users, the state, the first action, and what
is established. The six distinctions that must not be mixed up:

| Distinction | Question |
|---|---|
| Observed symptom, suspected fault, confirmed fault | "What does the report establish about a fault?" |
| Cause not named, possible cause, confirmed cause | "What does the report say about the cause?" |
| Verified and unverified failure location | "What does the report say about where the failure is?" |
| Measured and unmeasured effect on users | "What is known about the effect on users?" |

While preparing this, the first screen turned out to lack the first and third distinction. It now has a line for them,
for example "Fault suspected, not confirmed. Location not verified. Cause not confirmed."

## Before the test: an engineer confirms the answers

The events of each case are written in `src/correlation/reading_cases.py`, and the engine
correlates them: no verdict, cause or link is written by hand. The answer key is written by
hand from the events and **is not in the repository**. The person who runs the test keeps it. A person must
still agree that the key is right:

1. A network engineer who did not work on the report receives only the validation sheet. It shows
   the events of each case. They do not receive the report, the key, the review package or the source code.
   The cases have letters in random order there, so their place gives no hint.
2. They answer from the events alone.
3. Only then open the answer key (kept by the person who runs the test). Compare their answers with the key. Settle every difference before the test: correct the key, or
   correct the product. Record who validated it and when.

**The test may not start before this is done.**

## Participants

- At least 12 people who work in network operations: at least 4 with less than two years of
  experience and at least 4 with more than five.
- Nobody who worked on this report, reviewed it, validated the key, or saw the examples.
- Use participant numbers. Do not record names.

## Material

Fifteen reports made by the product from invented events. Between them they cover confirmed, suspected and not established
faults, possible and unnamed causes, verified and unverified locations, and all four states. The names, addresses and order that
participants see differ from the cases in the repository. The table that says which case is which is private.

`test_reading_cases.py` fails when a satisfied condition has no event, when a confirming
source recorded nothing, or when one device would count as two sources. Until 2026-12-25 the test wrote the verdict and the
links of each case itself; the engine does that now.

**The product never states a confirmed cause today**, because nothing it records proves one. Nothing in the product collects
a firewall's record of a denied check yet, so operators will not see a verified location in production today.

The order of the reports and the order of the answers are random for each person. The page shows the first
1000 x 900 pixels for ten seconds, hides it, and asks seven questions. "I do not know" is always
offered, last.

## Procedure

1. One person at a time, on a screen at least 1000 pixels wide at 100 % zoom.
2. Read out: "Answer what the report said, not what you think happened." Give no other help.
3. Do not explain Correlix, and do not discuss a report until the person has finished.
4. Copy the answers at the end. Ask one open question: "Which report was hardest to read, and why?"

## Scoring

"I do not know" counts as wrong.

| Measure | Pass |
|---|---|
| Correct answers, whole group | at least 95 % |
| Each of the seven questions, whole group | at least 90 % |
| Location, the three verified cases alone | at least 90 % |
| Each report, whole group | at least 85 % |
| Answers that claim more than the report did: errors on user traffic, recovered, or a confirmed fault, cause or location | at most 1 % |

Twelve people give 1,260 answers. One person's answers are not independent of each other, so also
report the lowest individual score and the range. If the group result is between 93 % and 97 %,
add 12 new people before deciding.

**On a failure:** change the text or layout of the question that failed, then test with new
people and new reports. Do not reuse a person, and do not change a question to raise its score.

## To rebuild the material

`RCA_READING_DIR=<folder> RCA_READING_KEY=<private key> RCA_READING_CASES=<private cases> RCA_READING_UNREAD=<ids>
go test ./internal/rca -run TestReadingTestCases` from `src/backend` writes every report with its key and its events, and
fails when a report and the key differ. CI has no key: there the test checks that every case makes a complete report.
