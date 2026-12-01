import { fetchURL, fetchJSON } from "./utils";

export function get() {
  return fetchJSON<ISettings>(`/api/settings`, {});
}

export async function update(settings: ISettings, proof?: string) {
  await fetchURL(`/api/settings`, {
    method: "PUT",
    body: JSON.stringify({ ...settings, proof }),
  });
}
