import React, { useState } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { Icon } from "../components/UI";
import ThemeToggle from "../components/ThemeToggle";

const NAV_GROUPS = [
  {
    label: "WORKSPACE",
    items: [
      { to: "/dashboard", label: "Dashboard", icon: "grid" },
      { to: "/scans/new", label: "New Scan", icon: "plus" },
      { to: "/scans", label: "Scan History", icon: "history" },
    ],
  },
  {
    label: "RESOURCES",
    items: [
      { to: "/demo", label: "Demo", icon: "help" },
      { to: "/reports", label: "Reports", icon: "file" },
      { to: "/evaluation", label: "Evaluation", icon: "chart" },
    ],
  },
  {
    label: "ACCOUNT",
    items: [
      { to: "/settings", label: "Settings", icon: "settings" },
      { to: "/contact", label: "Contact us", icon: "help" },
    ],
  },
];

const WORKSPACE_ITEMS = NAV_GROUPS.flatMap((group) => group.items);

function DashboardLayout({ children }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const [open, setOpen] = useState(false);
  const profileName = user?.name?.trim() || "Workspace user";
  const profileInitials = profileName.split(/\s+/).slice(0, 2).map((part) => part[0]).join("").toUpperCase();
  const navItems = user?.role === "admin"
    ? [{ to: "/admin", label: "Administration", icon: "shield" }, ...WORKSPACE_ITEMS]
    : WORKSPACE_ITEMS;

  const renderNavLink = (item) => (
    <NavLink
      end
      key={item.to}
      to={item.to}
      onClick={() => setOpen(false)}
      className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
    >
      <Icon name={item.icon} />
      {item.label}
      {item.to === "/scans/new" && <span className="nav-plus">+</span>}
    </NavLink>
  );

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">Skip to content</a>
      {open && <button className="sidebar-scrim" aria-label="Close navigation" onClick={() => setOpen(false)} />}
      <aside className={`sidebar ${open ? "is-open" : ""}`}>
        <NavLink to="/dashboard" className="brand">
          <span className="brand-mark"><Icon size={25} /></span>
          <span className="brand-name">Web Vulnerability<br />Scanner</span>
        </NavLink>
        <nav className="sidebar-navigation" aria-label="Main navigation">
          {user?.role === "admin" && (
            <section className="sidebar-nav-group">
              <div className="nav-caption">ADMIN</div>
              {renderNavLink({ to: "/admin", label: "Administration", icon: "shield" })}
            </section>
          )}
          {NAV_GROUPS.map((group) => (
            <section className="sidebar-nav-group" key={group.label}>
              <div className="nav-caption">{group.label}</div>
              {group.items.map(renderNavLink)}
            </section>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="lab-note">
            <Icon name="lock" />
            <strong>A controlled environment</strong>
            <p>Built for authorised testing.<br />Designed for learning.</p>
          </div>
          <div className="user-profile">
            <span className="avatar" aria-hidden="true">{profileInitials}</span>
            <div className="user-profile-copy">
              <div className="user-profile-heading">
                <strong title={profileName}>{profileName}</strong>
                <span className="user-role">{user?.role === "admin" ? "ADMIN" : "USER"}</span>
              </div>
              <small title={user?.email || ""}>{user?.email || "Signed-in account"}</small>
            </div>
          </div>
          <button className="nav-item logout-button" title="Logout" aria-label="Logout" onClick={() => {
            logout();
            navigate("/login");
          }}>
            <Icon name="logout" size={18} />Logout
          </button>
        </div>
      </aside>
      <div className="workspace">
        <div className="topbar">
          <button className="icon-button mobile-menu" aria-label="Open navigation" aria-expanded={open} onClick={() => setOpen(true)}>
            <Icon name="menu" />
          </button>
          <div className="breadcrumb">
            Workspace <span>/</span>
            <strong>{navItems.find((item) => item.to === pathname)?.label || "Scan details"}</strong>
          </div>
          <div className="topbar-actions">
            <ThemeToggle />
            <span className="environment-tag"><i />Authorised lab workspace</span>
          </div>
        </div>
        <main id="main-content" tabIndex={-1} className="main-content">{children}</main>
        <footer className="workspace-footer">
          <span>Web Vulnerability Scanner</span>
          <span>Evidence before assumptions.</span>
        </footer>
      </div>
    </div>
  );
}

export default DashboardLayout;
