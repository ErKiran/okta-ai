const OLLAMA = process.env.OLLAMA_URL ?? "http://localhost:11434";
const MODEL = process.env.MODEL ?? "qwen3.5:4b";

const tools =  [{
                type: "function",
                function: {
                    name: "get_user_access",
                    description: "List the apps a user can access",
                    parameters: {
                        type: "object",
                        properties: { user: { type: "string", description: "Username" } },
                        required: ["user"],
                    },
                },
            }];

async function askModel(messages) {
    const res = await fetch(`${OLLAMA}/api/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            model: MODEL,
            stream: false,
            messages,
            tools
        }),
    });
    const body = await res.json();
    if (!res.ok) throw new Error(`Ollama failed (${res.status}) ${body.error}`);
    console.log("Ollama response:", JSON.stringify(body, null, 2));
    return body.message;
}

async function get_user_access(user){
    if (user?.toLowerCase() !== "priya") return { error: `User ${user} not found` };
    return {
        "user": "Priya",
        "apps": [
            {
                "name": "Slack",
                "access_level": "Admin"
            },
            {
                "name": "GuideWire",
                "access_level": "Read-Only"
            }
        ]
    };
}

async function main(){
    const messages = [{ role: "user", content: "What access does priya have? Use the tool." }];
    // First call: the model asks for a tool
    const reply = await askModel(messages);
    console.log("Model replied:", reply);
    const call = reply.tool_calls?.[0]?.function;
    if (!call) return console.log("No tool requested:", reply.content);
    console.log("Model asked for:", call.name, call.arguments);

    // Your code decides whether to run it, then runs it
    if (call.name !== "get_user_access") throw new Error(`Unknown tool: ${call.name}`);
    const result = await get_user_access(call.arguments.user);
    console.log("Tool returned:", JSON.stringify(result));

     // Add the request and the result to the history
    messages.push(reply);
    messages.push({ role: "tool", tool_name: call.name, content: JSON.stringify(result) });

    // Second call: the model answers using the result
    const answer = await askModel(messages);
    console.log("Answer:", answer.content);
}


main().catch(err => {
    console.error("Error checking model:", err);
    process.exit(1);
});