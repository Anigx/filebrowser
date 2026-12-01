import { fetchJSON } from "./utils";

export async function list(params: IAuditParams) {
  const search = new URLSearchParams();
  search.set("page", String(params.page));
  search.set("per_page", String(params.perPage));
  if (params.q) search.set("q", params.q);
  if (params.action) search.set("action", params.action);
  if (params.user) search.set("user", params.user);
  if (params.from) search.set("from", params.from);
  if (params.to) search.set("to", params.to);

  return fetchJSON<IAuditResponse>(`/api/audit?${search.toString()}`);
}
