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

The answer key is written from the recorded events, before the report is made
(`src/backend/internal/rca/reading_test_cases_test.go`). The build fails if a report says
something else. A person must still agree that the key is right:

1. A network engineer who did not work on the report receives the validation sheet. It shows
   the events of each case, and neither the report nor the key.
2. They answer from the events alone.
3. Only then open the answer key (`answer-key.html` in the package). Compare their answers with the key. Settle every difference before the test: correct the key, or
   correct the product. Record who validated it and when.

**The test may not start before this is done.**

## Participants

- At least 12 people who work in network operations: at least 4 with less than two years of
  experience and at least 4 with more than five.
- Nobody who worked on this report, reviewed it, validated the key, or saw the examples.
- Use participant numbers. Do not record names.

## Material

Fifteen reports made by the product from invented cases. They cover the states that the evidence supports today:

| | Possible cause named | No cause named |
|---|---|---|
| Fault confirmed by two independent, related sources | Circuit errors; cloud NAT with errors on user traffic; two ports, one recovered | BGP session and a failed check; OSPF neighbor, recovered; VPN tunnel, later records unreadable |
| Fault suspected | Busy WAN port; low light, recovered; expired certificate | |
| No fault established | | Gateway changeover that worked; two separate events at once; access point, later records unreadable |
| No fault established, location verified by the device's own record | | Three firewalls that denied the failed check |

**The product never states a confirmed cause today**, because nothing it records proves one, so no case has one. "The
cause is confirmed" is still offered as an answer and is always wrong: it measures over-reading. One answer
given to every report scores at most 40 % for the fault, 60 % for the cause and 80 % for the location. The three verified locations are
therefore scored separately. Nothing in the product collects such a denial record yet, so operators
will not see a verified location in production today; the cases test that they would read it correctly.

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

`RCA_READING_DIR=<folder> go test ./internal/rca -run TestReadingTestCases` from `src/backend`
writes every report with its key and its events.
