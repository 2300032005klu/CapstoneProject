import React from "react";
function StatusBadge({ status, className = "" }) {
  return <span className={`badge badge-${status?.toLowerCase()} ${className}`}>{status ? status[0] + status.slice(1).toLowerCase() : "Unknown"}</span>;
}
export {
  StatusBadge as default
};
