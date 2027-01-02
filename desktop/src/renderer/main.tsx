import React from "react";
import { createRoot } from "react-dom/client";
import { getStyleNonce } from "./cspNonce";
import { App } from "./App";
import "./styles.css";
import "./motion.css";
import "./import.css";
import "./team.css";
import "./git.css";

// Capture the per-response CSP style nonce once at boot and strip its <meta> carrier immediately.
getStyleNonce();

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
