// Only the three benchmark tools are registered. pi discovers no local extensions.
import { createConnection } from "node:net";
import { Type } from "typebox";

function invoke(name: string, args: unknown): Promise<any> {
  return new Promise((resolve, reject) => {
    const socket = createConnection(process.env.AG_BENCH_SOCKET!);
    let data = "";
    socket.setTimeout(160000, () => socket.destroy(new Error("Tool timeout")));
    socket.on("error", reject);
    socket.on("connect", () => socket.write(JSON.stringify({ name, arguments: args }) + "\n"));
    socket.on("data", chunk => { data += chunk.toString(); });
    socket.on("end", () => {
      try {
        const result = JSON.parse(data);
        if (result.isError) reject(new Error(result.content[0].text));
        else resolve({ content: result.content, details: {} });
      } catch (e) { reject(e); }
    });
  });
}

export default function (pi: any) {
  for (const [name, description, parameters] of [
    ["bench_read", "Read a file from the synthetic project by exact basename.", Type.Object({ name: Type.String() })],
    ["bench_write", "Replace app.go with the complete Go source.", Type.Object({ source: Type.String() })],
    ["bench_test", "Run the public Go tests for the current project.", Type.Object({})],
  ] as const) {
    pi.registerTool({ name, label: name, description, parameters,
      execute: (_id: string, args: unknown) => invoke(name, args) });
  }
}
