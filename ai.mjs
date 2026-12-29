import { getAccessToken, getLogs, makeSignedJwt } from "./okta.mjs";

const OLLAMA_URL = process.env.OLLAMA_URL ?? "http://localhost:11434";
const MODEL = process.env.MODEL ?? "qwen3:8b";

const tools = [
  {
    type: "function",
    function: {
      name: "getLogs",
      description: "Get the Okta system logs for the last 24 hours",
      parameters: { type: "object", properties: {} },
    },
  },
];

async function askModel(messages) {
  const response = await fetch(`${OLLAMA_URL}/api/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: MODEL,
      stream: false,
      messages,
      tools,
    }),
  });
  const body = await response.json();

  if (!response.ok) {
    throw new Error(`Ollama failed (${response.status}) ${body.error}`);
  }

  return body.message;
}

export async function main() {
  const messages = [
    {
      role: "user",
      content: "Check why some access logs have failure?",
    },
  ];

  const reply = await askModel(messages);
  const call = reply.tool_calls?.[0]?.function;

  if (!call) {
    console.log("No tool requested:", reply.content);
    return;
  }

  if (call.name !== "getLogs") {
    throw new Error(`Unknown tool: ${call.name}`);
  }

  const accessToken = await getAccessToken(makeSignedJwt());
  const result = await getLogs(accessToken);

  messages.push(reply);
  messages.push({
    role: "tool",
    tool_name: call.name,
    content: JSON.stringify(result),
  });

  const answer = await askModel(messages);
  console.log("Answer:", answer.content);
}

main().catch((error) => {
  console.error("Error checking model:", error);
  process.exit(1);
});
