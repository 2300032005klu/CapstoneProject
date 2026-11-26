export function errorMessage(error, fallback = "Something went wrong. Please try again.") {
  const detail = error?.response?.data?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return detail.map((item) => `${item.loc?.slice(1).join(" \u203A ") || "Input"}: ${item.msg}`).join("; ");
  return error?.code === "ERR_NETWORK" ? "Cannot reach the scanner service. Check that the backend is running, then retry." : fallback;
}
export function formatDate(value) {
  if (!value) return "Not started";
  const utc = /Z$|[+-]\d\d:\d\d$/.test(value) ? value : `${value}Z`;
  return new Date(utc).toLocaleString(void 0, { dateStyle: "medium", timeStyle: "short" });
}
export function redact(value = "") {
  return String(value).replace(/((?:password|passwd|access_token|refresh_token|csrf_token|session(?:id)?|authorization|cookie|api[_-]?key)\s*[=:]\s*)(?:Bearer\s+)?[^\s;&"<>]+/gi, "$1[redacted]");
}
export function filterFindings(findings, severity, type) {
  return findings.filter((v) => (severity === "All" || v.severity === severity) && (type === "All" || v.type === type));
}
