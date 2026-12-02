import { fetchJSON, fetchURL } from "./utils";

function appendFilters(search: URLSearchParams, params: IAuditExportParams) {
  if (params.q) search.set("q", params.q);
  if (params.action) search.set("action", params.action);
  if (params.user) search.set("user", params.user);
  if (params.from) search.set("from", params.from);
  if (params.to) search.set("to", params.to);
}

export async function list(params: IAuditParams) {
  const search = new URLSearchParams();
  search.set("page", String(params.page));
  search.set("per_page", String(params.perPage));
  appendFilters(search, params);

  return fetchJSON<IAuditResponse>(`/api/audit?${search.toString()}`);
}

export function unread() {
  return fetchJSON<IAuditUnread>("/api/audit/unread");
}

export function markSeen() {
  return fetchJSON<IAuditUnread>("/api/audit/seen", { method: "POST" });
}

export async function exportCSV(params: IAuditExportParams) {
  const search = new URLSearchParams();
  appendFilters(search, params);

  const response = await fetchURL(`/api/audit/export?${search.toString()}`, {});
  const disposition = response.headers.get("Content-Disposition") || "";
  const match = /filename="?([^";]+)"?/i.exec(disposition);

  return {
    blob: await response.blob(),
    filename: match?.[1] || "audit-log.csv",
  };
}
