# What is MCP?

MCP means Model Context Protocol. It is a way for a program (the client, often an AI agent) to talk to another program (the server) that offers tools. A tool is a named function the server will run if the client asks, such as "read this note".

## A simple example

The server says: I have a tool called `read_note`. The client later says: please call `read_note`. The server answers with text. That text goes back to the model as context for the next step.

## Why it matters

The person who approved the tool list may not see the same description the model sees. If the description or the answer contains hidden instructions, the model can be steered. This harness checks the server side of that conversation. It does not include a model.

The version this project speaks is the streamable HTTP form of revision 2025-11-25. One HTTP POST to a path such as `http://127.0.0.1:8710/mcp` carries one JSON-RPC message.
