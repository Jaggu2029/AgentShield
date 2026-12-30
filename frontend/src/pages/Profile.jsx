import { useClerk, useUser, UserProfile } from "@clerk/react";

export default function Profile({ backendUser }) {
  const { user } = useUser();
  const { signOut } = useClerk();

  return (
    <div className="container">
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: "1rem",
        }}
      >
        <h1 style={{ margin: 0 }}>User Profile</h1>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => signOut({ redirectUrl: "/login" })}
        >
          Log Out
        </button>
      </div>

      <section className="card" style={{ marginTop: "1rem" }}>
        <h3>Verified Clerk Identity & Role</h3>
        <div className="info-row">
          <span className="info-label">Clerk User ID</span>
          <span className="small">
            {(backendUser && backendUser.clerk_user_id) || (user && user.id) || "—"}
          </span>
        </div>
        <div className="info-row">
          <span className="info-label">Application Role</span>
          <span className="badge badge-role">
            {(backendUser && backendUser.role) || "Employee"}
          </span>
        </div>
        <div className="info-row">
          <span className="info-label">Account Status</span>
          <span>{(backendUser && backendUser.account_status) || "active"}</span>
        </div>
        <p className="muted small" style={{ marginBottom: 0 }}>
          Clerk is the single source of truth for identity, profile data, passwords,
          sessions, and roles (<code>publicMetadata.role</code>). SQLite stores only
          security audit logs.
        </p>
      </section>

      <div className="profile-wrapper">
        <UserProfile />
      </div>
    </div>
  );
}

