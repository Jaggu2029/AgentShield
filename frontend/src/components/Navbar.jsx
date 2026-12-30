import { NavLink } from "react-router-dom";
import { Show, UserButton } from "@clerk/react";

export default function Navbar({ backendUser }) {
  return (
    <header className="navbar">
      <NavLink to="/" className="brand">
        <span className="brand-dot" />
        AgentShield
      </NavLink>

      <Show when="signed-in">
        <nav className="nav-links">
          <NavLink
            to="/dashboard"
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            Dashboard
          </NavLink>
          <NavLink
            to="/audit-logs"
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            Audit Logs
          </NavLink>
          {backendUser && backendUser.role === "Admin" && (
            <NavLink
              to="/admin"
              className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
            >
              Admin Panel
            </NavLink>
          )}
          <NavLink
            to="/profile"
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            Profile
          </NavLink>
        </nav>

        <div className="nav-right">
          {backendUser && (
            <span className="badge badge-role">{backendUser.role}</span>
          )}
          <UserButton />
        </div>
      </Show>

      <Show when="signed-out">
        <nav className="nav-links">
          <NavLink
            to="/login"
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            Log In
          </NavLink>
          <NavLink
            to="/signup"
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            Sign Up
          </NavLink>
        </nav>
      </Show>
    </header>
  );
}

