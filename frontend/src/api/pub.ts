import { fetchURL, removePrefix, createURL } from "./utils";
import { baseURL } from "@/utils/constants";

export async function fetch(url: string, password: string = "") {
  url = removePrefix(url);

  const res = await fetchURL(
    `/api/public/share${url}`,
    {
      headers: { "X-SHARE-PASSWORD": encodeURIComponent(password) },
    },
    false
  );

  const data = (await res.json()) as Resource;
  data.url = `/share${url}`;

  if (data.isDir) {
    if (!data.url.endsWith("/")) data.url += "/";
    data.items = data.items.map((item: any, index: any) => {
      item.index = index;
      item.url = `${data.url}${encodeURIComponent(item.name)}`;

      if (item.isDir) {
        item.url += "/";
      }

      return item;
    });
  }

  return data;
}

export function getSelectionDownloadURL(
  format: DownloadFormat,
  hash: string,
  ...files: string[]
) {
  const path = files.length === 1 ? files[0] : "/";
  return createURL(`api/public/dl/${hash}${path}`, {
    ...(files.length > 1 && { files: files.map(encodeURIComponent).join(",") }),
    ...(format && { algo: format }),
  });
}

export function getDownloadURL(
  res: Pick<Resource, "hash" | "path">,
  inline = false
) {
  return createURL("api/public/dl/" + res.hash + res.path, {
    ...(inline && { inline: "true" }),
  });
}

export async function authorizeDownloadURL(
  url: string,
  password: string,
  signal?: AbortSignal
) {
  const target = new URL(url);
  const res = await fetchURL(
    target.pathname.slice(baseURL.length) + target.search,
    {
      method: "POST",
      headers: { "X-SHARE-PASSWORD": encodeURIComponent(password) },
      signal,
    },
    false
  );
  const { ticket } = await res.json();
  target.searchParams.set("ticket", ticket);
  return target.toString();
}
