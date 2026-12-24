<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# RCA ten-second reading test

**Status: prepared, not run.** Until it is run with operations staff, nobody may say that
the report meets the target of 95 % correct understanding within ten seconds.

## What it measures

Whether a network operator who has never seen an incident can say, after ten seconds on the
first screen, what happened, what is known about users, the state, the first action, and what
is established about the fault and its cause.

## Before the test: an engineer confirms the answers

The answer key is written from the recorded events, before the report is made
(`src/backend/internal/rca/reading_test_cases_test.go`). The build fails if a report says
something else. A person must still agree that the key is right:

1. A network engineer who did not work on the report receives the validation sheet. It shows
   the events of each case, and neither the report nor the key.
2. They answer from the events alone.
3. Compare their answers with the key. Settle every difference before the test: correct the key, or
   correct the product. Record who validated it and when.

**The test may not start before this is done.**

## Participants

- At least 12 people who work in network operations: at least 4 with less than two years of
  experience and at least 4 with more than five.
- Nobody who worked on this report, reviewed it, validated the key, or saw the examples.
- Use participant numbers. Do not record names.

## Material

Twelve reports made by the product from invented cases, balanced so that one answer given to every question
cannot score well:

| | Possible cause named | Cause not determined |
|---|---|---|
| Fault confirmed by two independent, related sources | Circuit errors; cloud NAT with errors on user traffic; two ports, one recovered | BGP session and a failed check; OSPF neighbor, recovered; VPN tunnel, later records unreadable |
| Fault not confirmed | Busy WAN port; low light, recovered; expired certificate | Gateway changeover that worked; two separate faults at once; access point, later records unreadable |

**The product never states a confirmed cause today**, because nothing it records proves one. "The cause
is confirmed" is therefore offered as an answer and is always wrong: it measures over-reading. When the
product can confirm a cause, add such cases.

The order of the reports and the order of the answers are random for each person. The page shows the first
1000 x 900 pixels for ten seconds, hides it, and asks five questions. "I do not know" is always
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
| Each of the five questions, whole group | at least 90 % |
| Each report, whole group | at least 85 % |
| Answers that claim more than the report did: errors on user traffic, recovered, or cause confirmed | at most 1 % |

Twelve people give 720 answers. One person's answers are not independent of each other, so also
report the lowest individual score and the range. If the group result is between 93 % and 97 %,
add 12 new people before deciding.

**On a failure:** change the text or layout of the question that failed, then test with new
people and new reports. Do not reuse a person, and do not change a question to raise its score.

## To rebuild the material

`RCA_READING_DIR=<folder> go test ./internal/rca -run TestReadingTestCases` from `src/backend`
writes every report with its key and its events.
