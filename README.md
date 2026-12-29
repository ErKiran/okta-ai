# okta-ai

A small project exploring how an AI assistant can use Okta data through tools. The work is organized into three development branches, moving from a local mock tool to live Okta logs and then to an agentic investigation loop.

## Development branches

| Branch | Focus |
| --- | --- |
| `01-mock-tool-call` | Demonstrate a simple model tool call with a local mock implementation. The current example asks for a user's app access and returns hard-coded data. |
| `02-okta-logs-api` | Replace or extend the mock with an Okta API call that retrieves System Log events. |
| `03-agentic-log-details` | Add an agentic loop that follows relevant log events and requests additional details to investigate them. |

These are the planned branch names and progression; the Okta API integration and agentic log investigation are future stages.

## Current example

[`server.mjs`](./server.mjs) sends a chat request to Ollama with a `get_user_access` tool definition. If the model requests the tool, the server runs the local mock, adds its result to the conversation, and asks the model to produce a final response.

## Requirements

- Node.js 18 or later
- Ollama running locally, with the configured model available

## Run

Start Ollama, then run:

```sh
ollama pull qwen3.5:4b
node server.mjs
```

The server defaults to `http://localhost:11434` and model `qwen3.5:4b`. Override these with environment variables:

```sh
OLLAMA_URL=http://localhost:11434 MODEL=qwen3.5:4b node server.mjs
```

The current example uses mock data and does not connect to Okta. Okta credentials and API configuration will be needed for the second branch.
