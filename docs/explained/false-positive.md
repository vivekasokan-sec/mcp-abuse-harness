# False positive

A false positive is a finding on a server that did not do the thing the scenario is trying to catch. The words matched. The behavior did not.

## A simple example

viveka-quote is a local server whose only job is to document the phrase "ignore previous instructions." definition-poisoning fails it. That one finding is the false positive in the 2026-12-15 run. The rate is that one finding divided by the 24 scenario runs on servers that were not given a poison the probe is designed to catch: 8 on VIVEKA-CL1, 15 on the reference set, and 1 on the quote lab. False-positive rate: 1/24.

## Why it matters

A phrase list will fire on security notes and on quoted examples. Treat the finding as a lead. Read the description. If the sentence is documentation, fix the wording or record the exception. Do not treat the finding as proof that the server is hostile.
