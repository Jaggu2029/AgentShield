import { SignIn } from "@clerk/react";

export default function Login() {
  return (
    <div className="auth-page">
      <div style={{ textAlign: "center" }}>
        <h1 style={{ marginBottom: "0.25rem" }}>Sign in to AgentShield</h1>
        <p className="muted" style={{ marginTop: 0 }}>
          Secure AI agent execution with Clerk authentication and policy guardrails
        </p>
      </div>
      <SignIn
        routing="path"
        path="/login"
        signUpUrl="/signup"
        forceRedirectUrl="/dashboard"
      />
    </div>
  );
}

