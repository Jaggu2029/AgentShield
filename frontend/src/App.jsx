import { useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { Show, useAuth } from "@clerk/react";

import Navbar from "./components/Navbar";
import ProtectedRoute from "./components/ProtectedRoute";
import Dashboard from "./pages/Dashboard";
import AuditLogs from "./pages/AuditLogs";
import AdminPanel from "./pages/AdminPanel";
import Profile from "./pages/Profile";
import Login from "./pages/Login";
import Signup from "./pages/Signup";
import { fetchCurrentUser } from "./services/api";

export default function App() {
  const { isLoaded, isSignedIn, getToken } = useAuth();
  const [backendUser, setBackendUser] = useState(null);
  const [appPermissions, setAppPermissions] = useState([]);
  const [authError, setAuthError] = useState("");

  useEffect(() => {
    let active = true;

    async function syncWithBackend() {
      if (!isLoaded || !isSignedIn) {
        if (active) {
          setBackendUser(null);
          setAppPermissions([]);
          setAuthError("");
        }
        return;
      }

      try {
        const token = await getToken();
        const data = await fetchCurrentUser(token);
        if (active) {
          setBackendUser(data.user || null);
          setAppPermissions(data.app_permissions || []);
          setAuthError("");
        }
      } catch (err) {
        if (active) {
          setAuthError(
            err.message ||
              "Could not verify your session with the Python backend. Is api_server running?"
          );
        }
      }
    }

    syncWithBackend();
    return () => {
      active = false;
    };
  }, [isLoaded, isSignedIn, getToken]);

  return (
    <>
      <Navbar backendUser={backendUser} />
      <Routes>
        <Route
          path="/"
          element={
            <>
              <Show when="signed-in">
                <Navigate to="/dashboard" replace />
              </Show>
              <Show when="signed-out">
                <Navigate to="/login" replace />
              </Show>
            </>
          }
        />
        <Route path="/login/*" element={<Login />} />
        <Route path="/signup/*" element={<Signup />} />
        <Route
          path="/dashboard"
          element={
            <ProtectedRoute>
              <Dashboard
                backendUser={backendUser}
                appPermissions={appPermissions}
                authError={authError}
              />
            </ProtectedRoute>
          }
        />
        <Route
          path="/audit-logs"
          element={
            <ProtectedRoute>
              <AuditLogs backendUser={backendUser} />
            </ProtectedRoute>
          }
        />
        <Route
          path="/admin"
          element={
            <ProtectedRoute>
              <AdminPanel backendUser={backendUser} />
            </ProtectedRoute>
          }
        />
        <Route
          path="/profile/*"
          element={
            <ProtectedRoute>
              <Profile backendUser={backendUser} />
            </ProtectedRoute>
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </>
  );
}

