import React from "react";
function SeverityBadge({ severity, className = "" }) {
  return <span className={`badge badge-${severity?.toLowerCase()} ${className}`}>{severity}</span>;
}
export {
  SeverityBadge as default
};
