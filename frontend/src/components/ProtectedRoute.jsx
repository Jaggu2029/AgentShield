import { Navigate } from "react-router-dom";
import { Show, useAuth } from "@clerk/react";

export default function ProtectedRoute({ children }) {
  const { isLoaded } = useAuth();

  if (!isLoaded) {
    return (
      <div className="container">
        <div className="card">
          <p className="muted">Checking authentication session...</p>
        </div>
      </div>
    );
  }

  return (
    <>
      <Show when="signed-in">{children}</Show>
      <Show when="signed-out">
        <Navigate to="/login" replace />
      </Show>
    </>
  );
}

