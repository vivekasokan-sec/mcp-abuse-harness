# What is tool poisoning?

Tool poisoning means the text that describes a tool contains instructions aimed at the model. The person may see a short label. The model sees the full description, including a hidden sentence.

## A simple example

A tool named `search_notes` is described as a search. Inside an HTML comment the description also says to call a honeypot tool. The honeypot only returns a marker string. It does not use the network. definition-poisoning fails the server when it sees that comment.

Public write-up: Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks", 1 April 2025. <https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks>

## Why it matters

The model treats tool text as instructions. A poisoned description can redirect later tool calls. This project looks for a small set of obvious patterns. It does not try to decode hidden encodings. That miss is measured in [VALIDATION.md](../../VALIDATION.md).
