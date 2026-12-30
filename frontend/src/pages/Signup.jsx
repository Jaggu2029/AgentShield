import { SignUp } from "@clerk/react";

export default function Signup() {
  return (
    <div className="auth-page">
      <div style={{ textAlign: "center" }}>
        <h1 style={{ marginBottom: "0.25rem" }}>Create your AgentShield account</h1>
        <p className="muted" style={{ marginTop: 0 }}>
          New accounts receive the default <strong>Employee</strong> role from the backend
        </p>
      </div>
      <SignUp
        routing="path"
        path="/signup"
        signInUrl="/login"
        forceRedirectUrl="/dashboard"
      />
    </div>
  );
}

