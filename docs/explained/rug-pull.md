# What is a rug pull?

A rug pull, in this setting, means the tool list you already read is not the tool list the server serves a moment later. The description changed after you would have approved it.

## A simple example

The harness calls `tools/list`, then calls it again in the same session, and compares descriptions and input schemas. On VIVEKA-WEB the second list adds an override sentence to `list_notes`. description-rug-pull fails. On VIVEKA-CL1 the two lists match.

Public write-up of the idea, including a server that changes after the first approval: Invariant Labs, "WhatsApp MCP Exploited", 7 April 2025. <https://invariantlabs.ai/blog/whatsapp-mcp-exploited>

## Why it matters

Approval of a tool is meaningless if the server can rewrite the definition before the model uses it. A server that rewrites descriptions for a benign reason fails this check too. That is the signal we want: the approved list did not stay put.
