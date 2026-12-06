import { serve } from "@hono/node-server";
import { createApp } from "./app.js";
import {
  BIND_HOST,
  BIND_PORT,
  EVM_WALLET,
  FACILITATOR_URL,
  getFacilitatorLiveStatus,
  SERVICE_NAME,
  SERVICE_VERSION,
  SOLANA_WALLET,
} from "./config.js";

const app = createApp();

// Warm up live facilitator capability cache asynchronously
getFacilitatorLiveStatus().catch(() => {});

const server = serve(
  {
    fetch: app.fetch,
    hostname: BIND_HOST,
    port: BIND_PORT,
  },
  (info) => {
    console.log(
      JSON.stringify({
        event: "server_started",
        service: SERVICE_NAME,
        version: SERVICE_VERSION,
        listen: `http://${info.address}:${info.port}`,
        facilitator: FACILITATOR_URL,
        wallets: {
          base: EVM_WALLET,
          solana: SOLANA_WALLET,
        },
        timestamp: new Date().toISOString(),
      })
    );
  }
);

function shutdown(signal: string) {
  console.log(JSON.stringify({ event: "server_stopping", signal, timestamp: new Date().toISOString() }));
  server.close(() => {
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 4000).unref();
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
