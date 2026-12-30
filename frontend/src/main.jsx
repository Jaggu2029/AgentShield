import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { ClerkProvider } from "@clerk/react";

import App from "./App.jsx";
import "./index.css";

const PUBLISHABLE_KEY = import.meta.env.VITE_CLERK_PUBLISHABLE_KEY;
const isPlaceholder =
  !PUBLISHABLE_KEY || PUBLISHABLE_KEY.includes("your_clerk_publishable_key_here");

function MissingClerkKeyNotice() {
  return (
    <div className="container" style={{ maxWidth: "680px", marginTop: "4rem" }}>
      <div className="card">
        <h1 style={{ marginTop: 0 }}>AgentShield Frontend Setup Required</h1>
        <p>
          Add your Clerk <strong>Publishable Key</strong> before using login and signup.
        </p>
        <div className="response-box">
{`1. Copy frontend/.env.example to frontend/.env.local
2. Set VITE_CLERK_PUBLISHABLE_KEY=pk_test_...
3. Restart: npm run dev`}
        </div>
        <p className="muted small" style={{ marginBottom: 0 }}>
          Never place <code>CLERK_SECRET_KEY</code> in any frontend file. Only the
          backend should hold the secret key.
        </p>
      </div>
    </div>
  );
}

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    {isPlaceholder ? (
      <MissingClerkKeyNotice />
    ) : (
      <ClerkProvider publishableKey={PUBLISHABLE_KEY} afterSignOutUrl="/login">
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </ClerkProvider>
    )}
  </React.StrictMode>
);

