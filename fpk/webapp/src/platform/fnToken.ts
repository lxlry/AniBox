// 飞牛登录凭据只留在当前浏览器：localStorage + 请求头。不写入 NAS。

const STORAGE_KEY = "anibox.fn-token";
const HEADER = "X-Anibox-Fn-Token";

let memoryToken = "";

export function readFnToken(): string {
  if (memoryToken) return memoryToken;
  try {
    memoryToken = (localStorage.getItem(STORAGE_KEY) || "").trim();
  } catch {
    memoryToken = "";
  }
  return memoryToken;
}

export function writeFnToken(token: string): void {
  const t = token.trim();
  memoryToken = t;
  try {
    if (t) localStorage.setItem(STORAGE_KEY, t);
    else localStorage.removeItem(STORAGE_KEY);
  } catch {
    /* 隐私模式等无法写本地存储时，内存里的凭据仍能完成本次登录 */
  }
  try {
    if (t) {
      document.cookie = `anibox-fn-token=${encodeURIComponent(t)}; Path=/; Max-Age=2592000; SameSite=Lax`;
    } else {
      document.cookie = "anibox-fn-token=; Path=/; Max-Age=0; SameSite=Lax";
    }
  } catch {
    /* ignore */
  }
}

export function takeFnToken(body: unknown): void {
  if (!body || typeof body !== "object") return;
  const rec = body as Record<string, unknown>;
  if (typeof rec.fnToken !== "string") return;
  writeFnToken(rec.fnToken);
  delete rec.fnToken;
}

function isSameOrigin(input: RequestInfo | URL): boolean {
  try {
    const raw = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    return new URL(raw, location.origin).origin === location.origin;
  } catch {
    return false;
  }
}

function shouldAttachBody(url: string): boolean {
  return /\/app\/anibox\/api\/bridge\/webapp\/(?:desktop\/)?invoke(?:\?|$)/.test(url);
}

const PATCHED = "__aniboxFnFetch";

function installFetchPatch(): void {
  const w = window as unknown as Record<string, unknown>;
  if (w[PATCHED]) return;
  w[PATCHED] = true;
  const orig = window.fetch.bind(window);
  window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
    if (!isSameOrigin(input)) return orig(input, init);
    const headers = new Headers(init?.headers);
    const token = readFnToken();
    let body = init?.body;
    if (token) {
      headers.set(HEADER, token);
      const rawUrl = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const ct = headers.get("Content-Type") || "";
      if (typeof body === "string" && ct.includes("application/json") && shouldAttachBody(rawUrl)) {
        try {
          const obj = JSON.parse(body) as Record<string, unknown>;
          if (obj && typeof obj === "object" && !Array.isArray(obj) && !obj.fnToken) {
            obj.fnToken = token;
            body = JSON.stringify(obj);
          }
        } catch {
          /* 非对象 JSON 保持原样 */
        }
      }
    }
    return orig(input, { ...init, headers, body }).then((r) => {
      const issued = r.headers.get(HEADER);
      if (issued === "-") writeFnToken("");
      else if (issued) writeFnToken(issued);
      return r;
    });
  };
}

installFetchPatch();
