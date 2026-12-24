<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# RCA ten-second reading test

**Status: prepared, not run.** Until it is run with operations staff, nobody may say that
the report meets the target of 95 % correct understanding within ten seconds.

## What it measures

Whether a network operator who has never seen an incident can say, after ten seconds on the
first screen, what happened, what is known about users, the state, the first action, and what
is established about the cause.

## Participants

- At least 12 people who work in network operations: at least 4 with less than two years of
  experience and at least 4 with more than five.
- Nobody who worked on this report, reviewed it, or saw the examples.
- Use participant numbers. Do not record names.

## Material

Twelve reports made by the product from invented cases: WAN, SD-WAN, data center, LAN, cloud,
security, service provider and application. They include one recovered case, one partly recovered
case, one with measured user impact, one with a possible cause, one with a verified firewall
denial, and one validation exercise. The order is random for each person.

The page shows the first 1000 x 900 pixels for ten seconds, hides it, and asks five questions.
Every question offers "I do not know". The correct answers come from the report's own data.
Nobody writes them by hand.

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
| Answers that claim more than the report did: users affected, recovered, or cause confirmed | at most 1 % |

Twelve people give 720 answers. One person's answers are not independent of each other, so also
report the lowest individual score and the range. If the group result is between 93 % and 97 %,
add 12 new people before deciding.

**On a failure:** change the text or layout of the question that failed, then test with new
people and new reports. Do not reuse a person, and do not change a question to raise its score.

## To rebuild the material

`RCA_SAMPLE_DIR=<folder> go test ./internal/rca -run 'TestBriefScenarios|PathFindingInTheDocument'`
from `src/backend` writes every report, and the facts behind the scenario cases.
